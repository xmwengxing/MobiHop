//! D8-P1/P2/P3/P4：多网络实例清单、状态文件、热增删、动态 supervisor 与热加载。
//!
//! 实例的实际启动链仍由 `node::run_impl_scoped` 复用单节点路径；本模块负责
//! 清单解析/原子改写、状态跟踪、命令通道，以及把每个实例的 `InstanceScope`
//! 交给启动链（事件与指标因此按实例隔离）。设备名 / Alias / STUN 均按实例
//! 从各自的 TOML 读取，不再有进程级全局状态。
//!
//! P4 新增：清单文件 750 ms 轮询监听（BLAKE3 指纹，连续 3 次稳定后加载），
//! 外部编辑通过 supervisor actor 串行 reconcile；API 写回不触发自身热加载。
//! 非法清单保留现有实例并记录 `reload_error`。
//!
//! 边界：清单引用每实例独立的 TOML，未引入单文件多网络目录；无跨文件事务，
//! 热加载按“逐实例重启”收敛，不做滚动重启。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use mhop_rpc::multi::{
    MultiAddRequest, MultiControl, MultiControlError, MultiInstanceState, MultiInstanceStatus,
    MultiManagerState, MultiRemoveRequest, MultiStatus, MultiView, MULTI_STATUS_SCHEMA,
};
use serde::Deserialize;
use toml_edit::{value, DocumentMut, Item, Table};

use crate::config::Config;
use crate::node::{isolation_cidrs, validate_multi_instances};

/// 清单文件名约定（仅文档/CLI 提示；实际路径由 `--manifest` 决定）。
pub const DEFAULT_MANIFEST_NAME: &str = "multi-instance.toml";
/// 未显式配置 `status_file` 时，相对清单目录使用的状态文件名。
pub const DEFAULT_STATUS_NAME: &str = "multi-status.json";
/// 实例 id 最大长度。
const MAX_ID_LEN: usize = 64;
/// 实例显示名最大长度。
const MAX_LABEL_LEN: usize = 80;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    #[serde(default)]
    status_file: Option<PathBuf>,
    instances: Vec<ManifestEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    id: String,
    #[serde(default)]
    name: Option<String>,
    config: PathBuf,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
}

const fn enabled_by_default() -> bool {
    true
}

/// 已解析的清单（尚未加载配置）。
#[derive(Debug)]
pub(crate) struct ParsedManifest {
    pub manifest_path: PathBuf,
    pub status_path: PathBuf,
    entries: Vec<ParsedEntry>,
}

#[derive(Debug)]
struct ParsedEntry {
    id: String,
    label: String,
    config_path: PathBuf,
    enabled: bool,
}

/// 启动所需的清单：启用实例已加载配置并通过多实例静态校验。
#[derive(Debug)]
pub(crate) struct LoadedManifest {
    pub manifest_path: PathBuf,
    pub status_path: PathBuf,
    pub entries: Vec<LoadedEntry>,
}

#[derive(Debug)]
pub(crate) struct LoadedEntry {
    pub id: String,
    pub label: String,
    pub config_path: PathBuf,
    pub enabled: bool,
    pub config: Option<Config>,
    /// 配置文件字节指纹（融合别名/STUN 等所有字段）；用于热加载判断是否需重启。
    pub config_digest: Option<blake3::Hash>,
}

/// 解析清单并校验结构；不读取启用的配置文件。
pub(crate) fn parse_manifest(path: &Path) -> Result<ParsedManifest> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("读取多网络清单失败: {}", path.display()))?;
    let file: ManifestFile =
        toml::from_str(&text).with_context(|| format!("解析多网络清单失败: {}", path.display()))?;
    let manifest_path = fs::canonicalize(path)
        .with_context(|| format!("多网络清单路径不可用: {}", path.display()))?;
    let base = manifest_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("多网络清单没有父目录: {}", manifest_path.display()))?;

    if file.instances.is_empty() {
        bail!("多网络清单至少需要两个实例: {}", manifest_path.display());
    }

    let status_path = match &file.status_file {
        Some(path) if path.is_absolute() => path.clone(),
        Some(path) => base.join(path),
        None => base.join(DEFAULT_STATUS_NAME),
    };
    let normalized_status = fs::canonicalize(&status_path).unwrap_or_else(|_| status_path.clone());
    if normalized_status == manifest_path {
        bail!("status_file 不能与多网络清单是同一个文件");
    }

    let mut entries = Vec::with_capacity(file.instances.len());
    let mut ids = std::collections::HashSet::new();
    let mut configs = std::collections::HashSet::new();
    for (index, entry) in file.instances.into_iter().enumerate() {
        let id = entry.id.trim().to_string();
        if !valid_id(&id) {
            bail!(
                "第 {} 个实例 id 无效（仅允许小写字母/数字/'-'/'_'，首字符为字母或数字，最多 {} 字符）: {:?}",
                index + 1,
                MAX_ID_LEN,
                entry.id
            );
        }
        if !ids.insert(id.clone()) {
            bail!("多网络清单实例 id 重复: {id}");
        }
        let label = entry
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&id)
            .to_string();
        if label.chars().count() > MAX_LABEL_LEN {
            bail!("实例 {id} 的显示名过长（最多 {MAX_LABEL_LEN} 字符）");
        }
        let config_path = if entry.config.is_absolute() {
            entry.config.clone()
        } else {
            base.join(&entry.config)
        };
        // 状态查询不应因某个实例的配置文件临时缺失而失败；存在时仍按 canonical
        // path 去重/展示，真正启动时由 `load_manifest` 对启用项报出明确加载错误。
        let config_path = fs::canonicalize(&config_path).unwrap_or(config_path);
        if !configs.insert(config_path.clone()) {
            bail!("多网络清单引用了重复配置文件: {}", config_path.display());
        }
        entries.push(ParsedEntry {
            id,
            label,
            config_path,
            enabled: entry.enabled,
        });
    }

    if entries
        .iter()
        .any(|entry| entry.config_path == normalized_status)
    {
        bail!(
            "status_file 不能与任一实例配置文件相同: {}",
            status_path.display()
        );
    }

    let enabled_count = entries.iter().filter(|entry| entry.enabled).count();
    if enabled_count < 2 {
        bail!("多网络清单至少需要两个 enabled = true 的实例（当前 {enabled_count} 个）");
    }

    Ok(ParsedManifest {
        manifest_path,
        status_path,
        entries,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

/// 加载启用实例的配置并执行 D8 多实例静态校验。
pub(crate) fn load_manifest(path: &Path) -> Result<LoadedManifest> {
    let parsed = parse_manifest(path)?;
    let mut entries = Vec::with_capacity(parsed.entries.len());
    for entry in parsed.entries {
        let config = if entry.enabled {
            Some(Config::load(&entry.config_path).with_context(|| {
                format!(
                    "实例 {} 配置加载失败: {}",
                    entry.id,
                    entry.config_path.display()
                )
            })?)
        } else {
            None
        };
        let config_digest = fs::read(&entry.config_path)
            .ok()
            .map(|bytes| blake3::hash(&bytes));
        entries.push(LoadedEntry {
            id: entry.id,
            label: entry.label,
            config_path: entry.config_path,
            enabled: entry.enabled,
            config,
            config_digest,
        });
    }
    let configs: Vec<Config> = entries
        .iter()
        .filter_map(|entry| entry.config.clone())
        .collect();
    validate_multi_instances(&configs).context("多实例配置校验失败")?;
    Ok(LoadedManifest {
        manifest_path: parsed.manifest_path,
        status_path: parsed.status_path,
        entries,
    })
}

/// 清单 + 被引用配置文件的指纹（清单结构非法时只含清单字节）。
///
/// 用内容而不是 mtime：编辑器原子替换、时间分辨率不足和 `touch` 都不会漏掉；
/// 配置文件缺失也计入指纹，修复后能被发现。
fn manifest_fingerprint(path: &Path) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    let manifest = fs::read(path).unwrap_or_default();
    hasher.update(&(manifest.len() as u64).to_le_bytes());
    hasher.update(&manifest);
    match parse_manifest(path) {
        Ok(parsed) => {
            for entry in parsed.entries {
                let path = entry.config_path.to_string_lossy();
                hasher.update(&(path.len() as u64).to_le_bytes());
                hasher.update(path.as_bytes());
                match fs::read(&entry.config_path) {
                    Ok(bytes) => {
                        hasher.update(&[1]);
                        hasher.update(&(bytes.len() as u64).to_le_bytes());
                        hasher.update(&bytes);
                    }
                    Err(_) => {
                        hasher.update(&[0]);
                    }
                }
            }
        }
        Err(_) => {
            hasher.update(b"invalid-manifest");
        }
    }
    hasher.finalize()
}

/// 在文件不再变化的窗口内加载清单（最多重试 3 次）。
///
/// 避免「加载旧内容、记录新指纹」：只有加载前后指纹一致才把结果交给 supervisor。
fn load_stable_manifest(path: &Path) -> Result<(LoadedManifest, blake3::Hash)> {
    for _ in 0..3 {
        let before = manifest_fingerprint(path);
        let loaded = load_manifest(path)?;
        let after = manifest_fingerprint(path);
        if before == after {
            return Ok((loaded, after));
        }
    }
    bail!(
        "多网络清单在加载过程中持续变化，请稍后重试: {}",
        path.display()
    )
}

/// 由清单路径解析状态文件路径（`--status` 不需要加载配置）。
pub fn status_path_for(manifest: &Path) -> Result<PathBuf> {
    Ok(parse_manifest(manifest)?.status_path)
}

/// 读取并校验状态文件。
pub fn read_status(manifest: &Path) -> Result<MultiStatus> {
    let path = status_path_for(manifest)?;
    let text = fs::read_to_string(&path)
        .with_context(|| format!("读取多网络状态失败: {}", path.display()))?;
    let status: MultiStatus = serde_json::from_str(&text)
        .with_context(|| format!("解析多网络状态失败: {}", path.display()))?;
    if status.schema != MULTI_STATUS_SCHEMA {
        bail!(
            "多网络状态结构版本不支持: {}（期望 {}）",
            status.schema,
            MULTI_STATUS_SCHEMA
        );
    }
    Ok(status)
}

/// 通过清单启动多网络实例（D8-P4：动态 supervisor + 热增删 + 清单 watcher）。
pub async fn run_manifest(path: &Path) -> Result<()> {
    run_manifest_with_shutdown(path, crate::node::shutdown_signal()).await
}

/// 同 [`run_manifest`]，但由调用方提供停机信号（系统服务 / 外部包装用）。
pub async fn run_manifest_with_shutdown(
    path: &Path,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let (loaded, fingerprint) = load_stable_manifest(path)?;
    let status = initial_status(&loaded);
    let tracker = StatusTracker::create(loaded.status_path.clone(), status)?;
    tracing::info!(
        instances = loaded.entries.iter().filter(|entry| entry.enabled).count(),
        manifest = %loaded.manifest_path.display(),
        status = %loaded.status_path.display(),
        "多网络实例启动（D8-P4 清单模式）"
    );
    run_manifest_supervisor(loaded, tracker, fingerprint, shutdown).await
}

/// 一个清单条目的运行态（含已加载配置；禁用项不加载配置）。
#[derive(Clone)]
struct EntryState {
    id: String,
    label: String,
    config_path: PathBuf,
    config: Option<Config>,
    enabled: bool,
    config_digest: Option<blake3::Hash>,
}

impl EntryState {
    fn from_loaded(entry: LoadedEntry) -> Self {
        Self {
            id: entry.id,
            label: entry.label,
            config_path: entry.config_path,
            config: entry.config,
            enabled: entry.enabled,
            config_digest: entry.config_digest,
        }
    }

    fn status(&self, state: MultiInstanceState, now: u64) -> MultiInstanceStatus {
        let config = self.config.as_ref();
        MultiInstanceStatus {
            id: self.id.clone(),
            label: self.label.clone(),
            config_path: self.config_path.display().to_string(),
            network_name: config
                .map(|config| config.network_name.clone())
                .unwrap_or_default(),
            virtual_ipv4: config
                .and_then(|config| config.virtual_ipv4)
                .map(|cidr| cidr.to_string()),
            state,
            pid: None,
            error: None,
            started_at_ms: self.enabled.then_some(now),
            stopped_at_ms: None,
        }
    }
}

enum Command {
    /// 清单内容变化（watcher 只唤醒；actor 重新取当前指纹并稳定加载）。
    Reload { fingerprint: blake3::Hash },
    Add {
        request: MultiAddRequest,
        reply: tokio::sync::oneshot::Sender<std::result::Result<MultiStatus, MultiControlError>>,
    },
    Remove {
        id: String,
        request: MultiRemoveRequest,
        /// 正在服务本次请求的实例（控制 API 从自己的 `InstanceScope` 注入）。
        caller: Option<String>,
        reply: tokio::sync::oneshot::Sender<std::result::Result<MultiStatus, MultiControlError>>,
    },
}

/// 控制 API 持有的句柄：状态读取同步，写操作转发给 supervisor actor。
struct MultiManager {
    status: StatusTracker,
    tx: tokio::sync::mpsc::UnboundedSender<Command>,
}

impl MultiView for MultiManager {
    fn snapshot(&self) -> Option<MultiStatus> {
        self.status.current()
    }
}

#[async_trait]
impl MultiControl for MultiManager {
    async fn add_instance(
        &self,
        request: MultiAddRequest,
    ) -> std::result::Result<MultiStatus, MultiControlError> {
        if !request.confirm {
            return Err(MultiControlError::Invalid(
                "添加多网络实例需要 confirm = true".into(),
            ));
        }
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Command::Add { request, reply })
            .map_err(|_| MultiControlError::Unavailable("多网络 supervisor 已停止".into()))?;
        rx.await
            .map_err(|_| MultiControlError::Unavailable("多网络 supervisor 未返回结果".into()))?
    }

    async fn remove_instance(
        &self,
        id: &str,
        request: MultiRemoveRequest,
        caller: Option<&str>,
    ) -> std::result::Result<MultiStatus, MultiControlError> {
        if !request.confirm {
            return Err(MultiControlError::Invalid(
                "移除多网络实例需要 confirm = true".into(),
            ));
        }
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Command::Remove {
                id: id.to_string(),
                request,
                caller: caller.map(str::to_string),
                reply,
            })
            .map_err(|_| MultiControlError::Unavailable("多网络 supervisor 已停止".into()))?;
        match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
            Ok(reply) => reply.map_err(|_| {
                MultiControlError::Unavailable("多网络 supervisor 未返回结果".into())
            })?,
            Err(_) => Err(MultiControlError::Unavailable(
                "实例停止超时；supervisor 仍在后台等待其退出，请稍后查看状态".into(),
            )),
        }
    }
}

struct InstanceExit {
    id: String,
    label: String,
    result: Result<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingChange {
    /// 实例已从清单删除：退出后移除状态。
    Remove,
    /// 配置变化/重新启用：退出后按 `entries` 中的新配置启动。
    Restart,
    /// 已禁用：退出后标记 `disabled`。
    Disable,
}

struct Supervisor {
    status: StatusTracker,
    manifest_path: PathBuf,
    status_path: PathBuf,
    /// 所有承载控制 API 的实例 id（用于旧调用方的保守移除保护）。
    control_ids: std::collections::HashSet<String>,
    entries: Vec<EntryState>,
    active: std::collections::HashMap<String, tokio::sync::watch::Sender<bool>>,
    /// 已发出停止、但任务尚未退出的 id → 退出后的动作。
    pending: std::collections::HashMap<String, PendingChange>,
    /// 运行中（或正在退出）实例占用的配置路径，防止热增删撞上同一配置。
    active_paths: std::collections::HashMap<String, PathBuf>,
    pending_removes: std::collections::HashMap<
        String,
        Vec<tokio::sync::oneshot::Sender<std::result::Result<MultiStatus, MultiControlError>>>,
    >,
    /// 最近一次成功或失败加载所对应的指纹，用于抑制重复重载。
    last_reload_digest: Option<blake3::Hash>,
    tasks: tokio::task::JoinSet<InstanceExit>,
}

/// 当前进程内多网 supervisor 的全局停机通道（同一进程同一时间只有一份清单 supervisor）。
static PROCESS_SHUTDOWN: StdMutex<Option<(u64, tokio::sync::watch::Sender<bool>)>> =
    StdMutex::new(None);
static NEXT_PROCESS_SHUTDOWN_ID: AtomicU64 = AtomicU64::new(1);

/// 请求整个多网 supervisor 停机（控制 API 的「重启节点」在多网模式下必须停掉
/// 同进程所有实例，而不是只停响应请求的那一个实例）。没有 supervisor 时返回 false。
pub fn request_process_shutdown() -> bool {
    let guard = match PROCESS_SHUTDOWN.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    match guard.as_ref() {
        Some((_, tx)) => tx.send(true).is_ok(),
        None => false,
    }
}

async fn run_manifest_supervisor(
    loaded: LoadedManifest,
    tracker: StatusTracker,
    fingerprint: blake3::Hash,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let control_ids: std::collections::HashSet<String> = loaded
        .entries
        .iter()
        .filter(|entry| {
            entry.enabled
                && entry
                    .config
                    .as_ref()
                    .is_some_and(|config| config.local_api_listen.is_some())
        })
        .map(|entry| entry.id.clone())
        .collect();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let manager = Arc::new(MultiManager {
        status: tracker.clone(),
        tx: tx.clone(),
    });
    let mut supervisor = Supervisor {
        status: tracker.clone(),
        manifest_path: loaded.manifest_path.clone(),
        status_path: loaded.status_path,
        control_ids,
        entries: loaded
            .entries
            .into_iter()
            .map(EntryState::from_loaded)
            .collect(),
        active: std::collections::HashMap::new(),
        pending: std::collections::HashMap::new(),
        active_paths: std::collections::HashMap::new(),
        pending_removes: std::collections::HashMap::new(),
        last_reload_digest: Some(fingerprint),
        tasks: tokio::task::JoinSet::new(),
    };

    for entry in supervisor.entries.clone() {
        if entry.enabled {
            supervisor.launch(&entry, manager.clone());
        }
    }

    let watcher = spawn_manifest_watcher(supervisor.manifest_path.clone(), tx.clone());
    let (process_stop_tx, mut process_stop_rx) = tokio::sync::watch::channel(false);
    let process_stop_id = NEXT_PROCESS_SHUTDOWN_ID.fetch_add(1, AtomicOrdering::Relaxed);
    if let Ok(mut guard) = PROCESS_SHUTDOWN.lock() {
        *guard = Some((process_stop_id, process_stop_tx));
    }
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = async {
                while !*process_stop_rx.borrow() {
                    if process_stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => break,
            command = rx.recv() => {
                let Some(command) = command else { break };
                supervisor.handle_command(command, &manager);
            }
            joined = supervisor.tasks.join_next(), if !supervisor.tasks.is_empty() => {
                supervisor.handle_joined(joined, &manager);
            }
        }
    }
    if let Ok(mut guard) = PROCESS_SHUTDOWN.lock() {
        if guard.as_ref().is_some_and(|(id, _)| *id == process_stop_id) {
            *guard = None;
        }
    }
    watcher.abort();

    tracker.mark_stopping_all();
    for stop in supervisor.active.values() {
        let _ = stop.send(true);
    }
    while let Some(joined) = supervisor.tasks.join_next().await {
        supervisor.handle_joined(Some(joined), &manager);
    }
    tracker.finish(MultiManagerState::Stopped);
    Ok(())
}

/// 无新增依赖的清单 watcher：每 750ms 比较内容指纹，变化时唤醒 actor。
fn spawn_manifest_watcher(
    path: PathBuf,
    tx: tokio::sync::mpsc::UnboundedSender<Command>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last: Option<blake3::Hash> = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(750)).await;
            let fingerprint = manifest_fingerprint(&path);
            if last == Some(fingerprint) {
                continue;
            }
            last = Some(fingerprint);
            if tx.send(Command::Reload { fingerprint }).is_err() {
                break;
            }
        }
    })
}

impl Supervisor {
    fn launch(&mut self, entry: &EntryState, manager: Arc<MultiManager>) {
        let Some(config) = entry.config.clone() else {
            return;
        };
        let id = entry.id.clone();
        if self.active.contains_key(&id) {
            tracing::warn!(instance = %entry.label, "实例已在运行，忽略重复启动");
            return;
        }
        let label = entry.label.clone();
        let scope = mhop_rpc::InstanceScope::new(id.clone(), label.clone());
        let cidrs = isolation_cidrs(&config);
        let config_path = entry.config_path.clone();
        let tracker = self.status.clone();
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<Result<()>>();
        self.active.insert(id.clone(), stop_tx);
        self.active_paths
            .insert(id.clone(), entry.config_path.clone());
        // D8-P4：每个实例独立 Tokio runtime。退出时 drop runtime 会中止该实例内
        // 所有未显式 join 的后台任务（UDP demux / 打洞 / WSS 等），从而在重启
        // 前真正释放 UDP/TCP 监听；仅 abort 外层 future 会留下这些任务继续持锁。
        let thread_name = format!("mhop-instance-{id}");
        let runtime_name = thread_name.clone();
        let thread = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name(runtime_name)
                    .enable_all()
                    .build();
                let result = match runtime {
                    Ok(runtime) => {
                        let shutdown = async move {
                            while !*stop_rx.borrow() {
                                if stop_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        };
                        let result = runtime.block_on(crate::node::run_impl_scoped(
                            config,
                            Some(config_path),
                            shutdown,
                            None,
                            Some(cidrs),
                            Some(manager),
                            Some(scope),
                            crate::node::NodeLaunchOptions::default(),
                        ));
                        // 阻塞池任务无法 abort。给正常清理一个很短的时间窗；超时后
                        // 不再无限等待，避免一个卡住的系统调用把整个热重启钉死。
                        runtime.shutdown_timeout(std::time::Duration::from_secs(2));
                        tracing::info!("实例 runtime 关闭完成");
                        result
                    }
                    Err(error) => Err(anyhow::anyhow!("创建实例 runtime 失败: {error}")),
                };
                let _ = exit_tx.send(result);
            });
        self.tasks.spawn(async move {
            tracker.mark_running(&id, std::process::id());
            tracing::info!(instance = %label, "实例启动（独立 runtime）");
            let result = match exit_rx.await {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("实例运行线程异常终止")),
            };
            if thread.is_err() {
                tracing::error!(instance = %label, "实例运行线程启动失败");
            }
            let state = if result.is_ok() {
                MultiInstanceState::Stopped
            } else {
                MultiInstanceState::Failed
            };
            tracker.mark_terminal(
                &id,
                state,
                result.as_ref().err().map(|error| error.to_string()),
            );
            InstanceExit { id, label, result }
        });
    }

    fn handle_command(&mut self, command: Command, manager: &Arc<MultiManager>) {
        match command {
            Command::Reload { fingerprint } => self.reload(fingerprint, manager),
            Command::Add { request, reply } => {
                let result = self.add(request, manager);
                let _ = reply.send(result);
            }
            Command::Remove {
                id,
                request,
                caller,
                reply,
            } => {
                self.remove(id, request, caller, reply);
            }
        }
    }

    fn handle_joined(
        &mut self,
        joined: Option<std::result::Result<InstanceExit, tokio::task::JoinError>>,
        manager: &Arc<MultiManager>,
    ) {
        let Some(joined) = joined else {
            return;
        };
        match joined {
            Ok(exit) => self.finish_exit(exit, manager),
            Err(error) => {
                let reason = format!("多网络实例任务异常终止: {error}");
                tracing::error!(error = %error, "多网络实例任务异常终止");
                let active: Vec<String> = self.active.keys().cloned().collect();
                for id in active {
                    self.status.mark_terminal(
                        &id,
                        MultiInstanceState::Failed,
                        Some(reason.clone()),
                    );
                }
                self.active.clear();
                self.active_paths.clear();
                self.pending.clear();
                for (_, replies) in self.pending_removes.drain() {
                    for reply in replies {
                        let _ = reply.send(Err(MultiControlError::Internal(reason.clone())));
                    }
                }
                self.tasks.abort_all();
            }
        }
    }

    fn finish_exit(&mut self, exit: InstanceExit, manager: &Arc<MultiManager>) {
        self.active.remove(&exit.id);
        self.active_paths.remove(&exit.id);
        if let Err(error) = &exit.result {
            tracing::error!(instance = %exit.label, error = %error, "多网络实例异常退出；不影响其他实例");
        }
        if let Some(replies) = self.pending_removes.remove(&exit.id) {
            let result = self.finalize_remove(&exit.id);
            for reply in replies {
                let _ = reply.send(result.clone());
            }
            return;
        }
        match self.pending.remove(&exit.id) {
            Some(PendingChange::Remove) => {
                self.status.remove_instance(&exit.id);
                self.control_ids.remove(&exit.id);
            }
            Some(PendingChange::Disable) => {
                self.status.mark_disabled(&exit.id);
                self.control_ids.remove(&exit.id);
            }
            Some(PendingChange::Restart) => {
                if let Some(entry) = self
                    .entries
                    .iter()
                    .find(|entry| entry.id == exit.id)
                    .cloned()
                {
                    if entry.enabled {
                        self.status
                            .upsert_instance(entry.status(MultiInstanceState::Starting, now_ms()));
                        self.launch(&entry, manager.clone());
                    } else {
                        self.status.mark_disabled(&entry.id);
                    }
                } else {
                    self.status.remove_instance(&exit.id);
                    self.control_ids.remove(&exit.id);
                }
            }
            None => {}
        }
        self.refresh_control_ids();
    }

    fn reload(&mut self, _observed: blake3::Hash, manager: &Arc<MultiManager>) {
        let current = manifest_fingerprint(&self.manifest_path);
        if self.last_reload_digest == Some(current) {
            return;
        }
        match load_stable_manifest(&self.manifest_path) {
            Ok((loaded, digest)) => {
                self.last_reload_digest = Some(digest);
                self.apply_manifest(loaded, manager);
                self.status.set_reload_error(None);
                tracing::info!(
                    manifest = %self.manifest_path.display(),
                    "多网络清单热加载完成"
                );
            }
            Err(error) => {
                // 失败时**不**把 `current` 记成 last_reload_digest：失败可能是瞬时的
                // （Windows 杀毒/索引器短暂占用清单文件、写入尚未落稳），若把这次
                // 观测到的指纹当作「已加载」记下，watcher 下一次以同一指纹唤醒时
                // 会被去重逻辑永久跳过，合法清单再也不会被应用。
                // watcher 只在指纹变化时发消息，保持不变时仍不会刷屏重试。
                let message = format!("{error:#}");
                tracing::warn!(
                    manifest = %self.manifest_path.display(),
                    error = %message,
                    "多网络清单热加载失败；保留当前运行态"
                );
                self.status.set_reload_error(Some(message));
            }
        }
    }

    fn apply_manifest(&mut self, loaded: LoadedManifest, manager: &Arc<MultiManager>) {
        let desired: Vec<EntryState> = loaded
            .entries
            .into_iter()
            .map(EntryState::from_loaded)
            .collect();
        let desired_ids: std::collections::HashSet<String> =
            desired.iter().map(|entry| entry.id.clone()).collect();
        let mut old_map: std::collections::HashMap<String, EntryState> =
            std::mem::take(&mut self.entries)
                .into_iter()
                .map(|entry| (entry.id.clone(), entry))
                .collect();
        let mut new_entries = Vec::with_capacity(desired.len());
        for entry in desired {
            match old_map.remove(&entry.id) {
                Some(old) => self.reconcile_existing(old, entry, &mut new_entries, manager),
                None => self.start_desired(entry, &mut new_entries, manager),
            }
        }
        // 清单已删除、但任务可能仍在退出的条目。
        for id in old_map.keys() {
            if !desired_ids.contains(id) {
                self.retire_instance(id);
            }
        }
        self.entries = new_entries;
        self.refresh_control_ids();
    }

    fn start_desired(
        &mut self,
        entry: EntryState,
        new_entries: &mut Vec<EntryState>,
        manager: &Arc<MultiManager>,
    ) {
        let id = entry.id.clone();
        if let Some(slot) = self.pending.get_mut(&id) {
            // 旧任务还没退出：等它退出后再启动/标记，避免 TUN/端口冲突。
            *slot = if entry.enabled {
                PendingChange::Restart
            } else {
                PendingChange::Disable
            };
        } else if entry.enabled {
            self.status
                .upsert_instance(entry.status(MultiInstanceState::Starting, now_ms()));
            self.launch(&entry, manager.clone());
        } else {
            self.status
                .upsert_instance(entry.status(MultiInstanceState::Disabled, now_ms()));
        }
        new_entries.push(entry);
    }

    fn reconcile_existing(
        &mut self,
        old: EntryState,
        entry: EntryState,
        new_entries: &mut Vec<EntryState>,
        manager: &Arc<MultiManager>,
    ) {
        let runtime_same = old.config_digest == entry.config_digest
            && old.config_path == entry.config_path
            && old.enabled == entry.enabled;
        if runtime_same {
            if old.label != entry.label || old.config_path != entry.config_path {
                self.status.update_metadata(&entry);
            }
            new_entries.push(entry);
            return;
        }
        let id = entry.id.clone();
        if let Some(slot) = self.pending.get_mut(&id) {
            *slot = if entry.enabled {
                PendingChange::Restart
            } else {
                PendingChange::Disable
            };
            new_entries.push(entry);
            return;
        }
        if self.active.contains_key(&id) {
            let target = if entry.enabled {
                PendingChange::Restart
            } else {
                PendingChange::Disable
            };
            self.pending.insert(id.clone(), target);
            self.status.upsert_instance(if entry.enabled {
                entry.status(MultiInstanceState::Starting, now_ms())
            } else {
                entry.status(MultiInstanceState::Disabled, now_ms())
            });
            self.status.mark_stopping(&id);
            if let Some(stop) = self.active.remove(&id) {
                let _ = stop.send(true);
            }
        } else if entry.enabled {
            self.status
                .upsert_instance(entry.status(MultiInstanceState::Starting, now_ms()));
            self.launch(&entry, manager.clone());
        } else {
            self.status
                .upsert_instance(entry.status(MultiInstanceState::Disabled, now_ms()));
        }
        new_entries.push(entry);
    }

    fn retire_instance(&mut self, id: &str) {
        if self.pending.contains_key(id) {
            self.pending.insert(id.to_string(), PendingChange::Remove);
            return;
        }
        if self.active.contains_key(id) {
            self.pending.insert(id.to_string(), PendingChange::Remove);
            self.status.mark_stopping(id);
            if let Some(stop) = self.active.remove(id) {
                let _ = stop.send(true);
            }
        } else {
            self.status.remove_instance(id);
            self.control_ids.remove(id);
            self.active_paths.remove(id);
        }
    }

    fn refresh_control_ids(&mut self) {
        self.control_ids = self
            .entries
            .iter()
            .filter(|entry| {
                entry.enabled
                    && entry
                        .config
                        .as_ref()
                        .is_some_and(|config| config.local_api_listen.is_some())
            })
            .map(|entry| entry.id.clone())
            .collect();
    }

    fn add(
        &mut self,
        request: MultiAddRequest,
        manager: &Arc<MultiManager>,
    ) -> std::result::Result<MultiStatus, MultiControlError> {
        if !request.confirm {
            return Err(MultiControlError::Invalid(
                "添加多网络实例需要 confirm = true".into(),
            ));
        }
        let id = request.id.trim().to_string();
        if !valid_id(&id) {
            return Err(MultiControlError::Invalid(
                "实例 id 只能包含小写字母、数字、- 和 _，且以字母或数字开头（最长 64）".into(),
            ));
        }
        if self.entries.iter().any(|entry| entry.id == id) {
            return Err(MultiControlError::Conflict(format!("实例 {id} 已存在")));
        }
        if self.pending.contains_key(&id) {
            return Err(MultiControlError::Conflict(format!("实例 {id} 正在停止")));
        }
        let label = request
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&id)
            .to_string();
        if label.chars().count() > 80 {
            return Err(MultiControlError::Invalid("实例名称最长 80 个字符".into()));
        }
        let config_path = resolve_config_path(&self.manifest_path, &request.config)?;
        let status_path =
            fs::canonicalize(&self.status_path).unwrap_or_else(|_| self.status_path.clone());
        if config_path == self.manifest_path {
            return Err(MultiControlError::Invalid(
                "实例配置不能与多网络清单是同一个文件".into(),
            ));
        }
        if config_path == status_path {
            return Err(MultiControlError::Invalid(
                "实例配置不能与多网络状态文件是同一个文件".into(),
            ));
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.config_path == config_path)
            || self.active_paths.values().any(|path| path == &config_path)
        {
            return Err(MultiControlError::Conflict(format!(
                "配置 {} 已被另一个实例使用",
                config_path.display()
            )));
        }
        let config = Config::load(&config_path).map_err(|error| {
            MultiControlError::Invalid(format!(
                "加载实例配置 {} 失败: {error}",
                config_path.display()
            ))
        })?;
        let mut configs = self.enabled_configs()?;
        configs.push(config.clone());
        validate_multi_instances(&configs)
            .map_err(|error| MultiControlError::Invalid(error.to_string()))?;
        let config_digest = fs::read(&config_path)
            .ok()
            .map(|bytes| blake3::hash(&bytes));
        let entry = EntryState {
            id: id.clone(),
            label,
            config_path,
            config: Some(config.clone()),
            enabled: true,
            config_digest,
        };
        add_manifest_entry(&self.manifest_path, &entry)
            .map_err(|error| MultiControlError::Internal(format!("写入多网络清单失败: {error}")))?;
        self.status
            .add_instance(entry.status(MultiInstanceState::Starting, now_ms()));
        if config.local_api_listen.is_some() {
            self.control_ids.insert(id.clone());
        }
        self.entries.push(entry.clone());
        self.launch(&entry, manager.clone());
        self.snapshot_status()
    }

    fn remove(
        &mut self,
        id: String,
        request: MultiRemoveRequest,
        caller: Option<String>,
        reply: tokio::sync::oneshot::Sender<std::result::Result<MultiStatus, MultiControlError>>,
    ) {
        if !request.confirm {
            let _ = reply.send(Err(MultiControlError::Invalid(
                "移除多网络实例需要 confirm = true".into(),
            )));
            return;
        }
        let id = id.trim().to_string();
        let Some(index) = self.entries.iter().position(|entry| entry.id == id) else {
            let _ = reply.send(Err(MultiControlError::NotFound(format!(
                "实例 {id} 不存在"
            ))));
            return;
        };
        if let Some(reason) = control_removal_conflict(&id, caller.as_deref(), &self.control_ids) {
            let _ = reply.send(Err(MultiControlError::Conflict(reason.into())));
            return;
        }
        let enabled = self.entries[index].enabled;
        let enabled_count = self.entries.iter().filter(|entry| entry.enabled).count();
        if enabled && enabled_count <= 2 {
            let _ = reply.send(Err(MultiControlError::Conflict(
                "多网络至少需要两个启用实例；请先添加新实例".into(),
            )));
            return;
        }
        if self.pending_removes.contains_key(&id) {
            let _ = reply.send(Err(MultiControlError::Conflict(format!(
                "实例 {id} 正在停止"
            ))));
            return;
        }
        if !enabled || !self.active.contains_key(&id) {
            let result = self.finalize_remove(&id);
            let _ = reply.send(result);
            return;
        }
        if let Some(stop) = self.active.remove(&id) {
            self.status.mark_stopping(&id);
            let _ = stop.send(true);
            self.pending_removes.entry(id).or_default().push(reply);
        }
    }

    fn finalize_remove(&mut self, id: &str) -> std::result::Result<MultiStatus, MultiControlError> {
        let Some(index) = self.entries.iter().position(|entry| entry.id == id) else {
            return Err(MultiControlError::NotFound(format!("实例 {id} 不存在")));
        };
        remove_manifest_entry(&self.manifest_path, id)
            .map_err(|error| MultiControlError::Internal(format!("写入多网络清单失败: {error}")))?;
        self.entries.remove(index);
        self.control_ids.remove(id);
        self.status.remove_instance(id);
        self.snapshot_status()
    }

    fn enabled_configs(&self) -> std::result::Result<Vec<Config>, MultiControlError> {
        self.entries
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| {
                entry.config.clone().ok_or_else(|| {
                    MultiControlError::Internal(format!("实例 {} 缺少已加载配置", entry.id))
                })
            })
            .collect()
    }

    fn snapshot_status(&self) -> std::result::Result<MultiStatus, MultiControlError> {
        self.status
            .current()
            .ok_or_else(|| MultiControlError::Unavailable("多网络状态尚不可用".into()))
    }
}

fn resolve_config_path(
    manifest_path: &Path,
    raw: &str,
) -> std::result::Result<PathBuf, MultiControlError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(MultiControlError::Invalid("config 不能为空".into()));
    }
    let path = Path::new(raw);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    };
    fs::canonicalize(&path).map_err(|error| {
        MultiControlError::Invalid(format!("实例配置 {} 不可用: {error}", path.display()))
    })
}

fn add_manifest_entry(path: &Path, entry: &EntryState) -> Result<()> {
    let mut doc = read_manifest_doc(path)?;
    let instances = doc
        .get_mut("instances")
        .and_then(Item::as_array_of_tables_mut)
        .context("多网络清单缺少 [[instances]]")?;
    let mut table = Table::new();
    let _ = table.insert("id", value(entry.id.clone()));
    if entry.label != entry.id {
        let _ = table.insert("name", value(entry.label.clone()));
    }
    let _ = table.insert(
        "config",
        value(entry.config_path.to_string_lossy().into_owned()),
    );
    let _ = table.insert("enabled", value(true));
    instances.push(table);
    write_manifest_doc(path, &doc)
}

/// 移除前的保护判据；返回冲突原因。
///
/// 正在服务本次请求的实例不能移除自己：响应还没写回，进程内的 API 就会消失。
/// 调用方身份来自服务端 `InstanceScope`，比旧的「全局唯一控制实例」更精确：
/// 从实例 A 的 API 移除实例 B 的 API 是合法的（B 停掉，A 继续服务）。
/// 旧调用方（单节点 / 未标注作用域）不知道调用方是谁，保守拒绝移除任何承载
/// 控制 API 的实例，避免把用户正在使用的控制台一起关掉。
fn control_removal_conflict(
    id: &str,
    caller: Option<&str>,
    control_ids: &std::collections::HashSet<String>,
) -> Option<&'static str> {
    if caller == Some(id) {
        return Some("不能移除正在服务本次请求的实例");
    }
    if caller.is_none() && control_ids.contains(id) {
        return Some("不能移除承载控制 API 的实例（请从另一个实例的控制台操作）");
    }
    None
}

fn remove_manifest_entry(path: &Path, id: &str) -> Result<()> {
    let mut doc = read_manifest_doc(path)?;
    let instances = doc
        .get_mut("instances")
        .and_then(Item::as_array_of_tables_mut)
        .context("多网络清单缺少 [[instances]]")?;
    let index = instances
        .iter()
        .position(|table| table.get("id").and_then(Item::as_str) == Some(id))
        .with_context(|| format!("多网络清单缺少实例 {id}"))?;
    instances.remove(index);
    write_manifest_doc(path, &doc)
}

fn read_manifest_doc(path: &Path) -> Result<DocumentMut> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("读取多网络清单失败: {}", path.display()))?;
    text.parse::<DocumentMut>()
        .with_context(|| format!("解析多网络清单失败: {}", path.display()))
}

fn write_manifest_doc(path: &Path, doc: &DocumentMut) -> Result<()> {
    crate::config_store::atomic_write(path, doc.to_string().as_bytes())
        .with_context(|| format!("原子写入多网络清单失败: {}", path.display()))
}

fn initial_status(loaded: &LoadedManifest) -> MultiStatus {
    let now = now_ms();
    MultiStatus {
        schema: MULTI_STATUS_SCHEMA,
        manifest: loaded.manifest_path.display().to_string(),
        manager_pid: std::process::id(),
        manager_state: MultiManagerState::Running,
        started_at_ms: now,
        updated_at_ms: now,
        instances: loaded
            .entries
            .iter()
            .map(|entry| {
                let config = entry.config.as_ref();
                MultiInstanceStatus {
                    id: entry.id.clone(),
                    label: entry.label.clone(),
                    config_path: entry.config_path.display().to_string(),
                    network_name: config
                        .map(|config| config.network_name.clone())
                        .unwrap_or_default(),
                    virtual_ipv4: config
                        .and_then(|config| config.virtual_ipv4)
                        .map(|cidr| cidr.to_string()),
                    state: if entry.enabled {
                        MultiInstanceState::Starting
                    } else {
                        MultiInstanceState::Disabled
                    },
                    pid: None,
                    error: None,
                    started_at_ms: entry.enabled.then_some(now),
                    stopped_at_ms: None,
                }
            })
            .collect(),
        reload_error: None,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// supervisor 状态写入器。
///
/// 所有更新在锁内完成；落盘失败只在启动阶段上抛，运行中记录日志而不让
/// 一个只读状态文件拖垮数据面。
#[derive(Clone)]
pub(crate) struct StatusTracker {
    path: PathBuf,
    status: Arc<StdMutex<MultiStatus>>,
}

impl StatusTracker {
    fn create(path: PathBuf, status: MultiStatus) -> Result<Self> {
        let tracker = Self {
            path,
            status: Arc::new(StdMutex::new(status)),
        };
        tracker.persist_current().context("写入多网络状态失败")?;
        Ok(tracker)
    }

    fn persist_current(&self) -> Result<()> {
        let status = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("多网络状态锁已损坏"))?
            .clone();
        let mut bytes = serde_json::to_vec_pretty(&status).context("序列化多网络状态失败")?;
        bytes.push(b'\n');
        crate::config_store::atomic_write(&self.path, &bytes)
            .with_context(|| format!("写入多网络状态失败: {}", self.path.display()))
    }

    fn update(&self, edit: impl FnOnce(&mut MultiStatus)) {
        let result = (|| -> Result<()> {
            let mut status = self
                .status
                .lock()
                .map_err(|_| anyhow::anyhow!("多网络状态锁已损坏"))?;
            edit(&mut status);
            status.updated_at_ms = now_ms();
            let mut bytes = serde_json::to_vec_pretty(&*status).context("序列化多网络状态失败")?;
            bytes.push(b'\n');
            crate::config_store::atomic_write(&self.path, &bytes)
                .with_context(|| format!("写入多网络状态失败: {}", self.path.display()))
        })();
        if let Err(error) = result {
            tracing::error!(error = %error, "多网络状态落盘失败");
        }
    }

    pub(crate) fn mark_running(&self, id: &str, pid: u32) {
        self.update(|status| {
            if let Some(instance) = status.instances.iter_mut().find(|item| item.id == id) {
                instance.state = MultiInstanceState::Running;
                instance.pid = Some(pid);
                instance.started_at_ms.get_or_insert_with(now_ms);
                instance.error = None;
            }
        });
    }

    pub(crate) fn add_instance(&self, instance: MultiInstanceStatus) {
        self.update(|status| {
            if status.instances.iter().all(|item| item.id != instance.id) {
                status.instances.push(instance);
            }
        });
    }

    pub(crate) fn remove_instance(&self, id: &str) {
        self.update(|status| status.instances.retain(|item| item.id != id));
    }

    /// 替换或插入一条实例状态（配置变化/重新启用时用）。
    pub(crate) fn upsert_instance(&self, instance: MultiInstanceStatus) {
        self.update(|status| {
            if let Some(existing) = status
                .instances
                .iter_mut()
                .find(|item| item.id == instance.id)
            {
                *existing = instance;
            } else {
                status.instances.push(instance);
            }
        });
    }

    /// 只更新展示元数据（label/网络名/地址/配置路径），保留运行态与 PID。
    fn update_metadata(&self, entry: &EntryState) {
        self.update(|status| {
            if let Some(instance) = status.instances.iter_mut().find(|item| item.id == entry.id) {
                instance.label = entry.label.clone();
                instance.config_path = entry.config_path.display().to_string();
                instance.network_name = entry
                    .config
                    .as_ref()
                    .map(|config| config.network_name.clone())
                    .unwrap_or_default();
                instance.virtual_ipv4 = entry
                    .config
                    .as_ref()
                    .and_then(|config| config.virtual_ipv4)
                    .map(|cidr| cidr.to_string());
            }
        });
    }

    pub(crate) fn mark_disabled(&self, id: &str) {
        self.update(|status| {
            if let Some(instance) = status.instances.iter_mut().find(|item| item.id == id) {
                instance.state = MultiInstanceState::Disabled;
                instance.pid = None;
                instance.error = None;
                instance.stopped_at_ms = Some(now_ms());
            }
        });
    }

    /// 记录最近一次清单热加载错误；`None` 表示已成功恢复。
    pub(crate) fn set_reload_error(&self, error: Option<String>) {
        self.update(|status| status.reload_error = error);
    }

    pub(crate) fn mark_stopping(&self, id: &str) {
        self.update(|status| {
            if let Some(instance) = status.instances.iter_mut().find(|item| item.id == id) {
                instance.state = MultiInstanceState::Stopping;
            }
        });
    }

    pub(crate) fn mark_terminal(&self, id: &str, state: MultiInstanceState, error: Option<String>) {
        self.update(|status| {
            if let Some(instance) = status.instances.iter_mut().find(|item| item.id == id) {
                instance.state = state;
                instance.error = error;
                instance.stopped_at_ms = Some(now_ms());
            }
        });
    }

    pub(crate) fn mark_stopping_all(&self) {
        self.update(|status| {
            for instance in &mut status.instances {
                if matches!(
                    instance.state,
                    MultiInstanceState::Starting | MultiInstanceState::Running
                ) {
                    instance.state = MultiInstanceState::Stopping;
                }
            }
        });
    }

    pub(crate) fn fail_all_unfinished(&self, message: &str) {
        self.update(|status| {
            for instance in &mut status.instances {
                if matches!(
                    instance.state,
                    MultiInstanceState::Starting
                        | MultiInstanceState::Running
                        | MultiInstanceState::Stopping
                ) {
                    instance.state = MultiInstanceState::Failed;
                    instance.error = Some(message.to_string());
                    instance.stopped_at_ms = Some(now_ms());
                }
            }
        });
    }

    pub(crate) fn finish(&self, manager_state: MultiManagerState) {
        self.update(|status| {
            for instance in &mut status.instances {
                if matches!(
                    instance.state,
                    MultiInstanceState::Starting
                        | MultiInstanceState::Running
                        | MultiInstanceState::Stopping
                ) {
                    instance.state = MultiInstanceState::Stopped;
                    instance.stopped_at_ms = Some(now_ms());
                }
            }
            status.manager_state = manager_state;
        });
    }

    fn current(&self) -> Option<MultiStatus> {
        self.status.lock().ok().map(|status| status.clone())
    }
}

impl MultiView for StatusTracker {
    fn snapshot(&self) -> Option<MultiStatus> {
        self.current()
    }
}

/// 旧的 `-c` 兼容入口没有热管理通道：保留只读能力，写操作明确返回 503。
#[async_trait]
impl MultiControl for StatusTracker {
    async fn add_instance(
        &self,
        _request: MultiAddRequest,
    ) -> std::result::Result<MultiStatus, MultiControlError> {
        Err(MultiControlError::Unavailable(
            "当前 supervisor 没有热增删控制通道；请用 --manifest 启动".into(),
        ))
    }

    async fn remove_instance(
        &self,
        _id: &str,
        _request: MultiRemoveRequest,
        _caller_instance: Option<&str>,
    ) -> std::result::Result<MultiStatus, MultiControlError> {
        Err(MultiControlError::Unavailable(
            "当前 supervisor 没有热增删控制通道；请用 --manifest 启动".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn workspace_tmp(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/mh-tmp")
            .join(format!("d8p1-{tag}-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("测试目录");
        dir
    }

    fn write_config(path: &Path, tag: &str, network: &str, listen: u16, cidr: &str) {
        let data_dir = path.parent().expect("父目录").join(format!("data-{tag}"));
        let text = format!(
            "network_name = \"{network}\"\npsk = \"{}\"\ninterface_name = \"mh{tag}\"\ndata_dir = {data_dir:?}\nlisten = \"127.0.0.1:{listen}\"\nvirtual_ipv4 = \"{cidr}\"\nnode_alias = \"d8p1-test\"\nstun_servers = []\nport_mapping = \"off\"\n",
            "22".repeat(32)
        );
        let mut file = fs::File::create(path).expect("配置写入");
        file.write_all(text.as_bytes()).expect("配置写入");
    }

    fn base_manifest(dir: &Path, extra: &str) -> PathBuf {
        write_config(&dir.join("a.toml"), "a", "net-a", 32101, "10.93.1.1/24");
        write_config(&dir.join("b.toml"), "b", "net-b", 32102, "10.93.2.1/24");
        let text = format!(
            "status_file = \"status.json\"\n\n[[instances]]\nid = \"home\"\nname = \"家庭网络\"\nconfig = \"a.toml\"\n\n[[instances]]\nid = \"office\"\nconfig = \"b.toml\"\n{extra}"
        );
        let path = dir.join("multi.toml");
        fs::write(&path, text).expect("清单写入");
        path
    }

    #[test]
    fn parses_relative_paths_and_status_location() {
        let dir = workspace_tmp("parse");
        let path = base_manifest(&dir, "");
        let parsed = parse_manifest(&path).expect("清单应通过");
        assert_eq!(
            parsed.status_path,
            dir.canonicalize().unwrap().join("status.json")
        );
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].label, "家庭网络");
        assert!(parsed.entries[0].config_path.ends_with("a.toml"));
    }

    #[test]
    fn rejects_duplicate_ids_and_too_few_enabled_instances() {
        let dir = workspace_tmp("invalid");
        let path = base_manifest(
            &dir,
            "\n[[instances]]\nid = \"home\"\nconfig = \"b.toml\"\n",
        );
        let error = parse_manifest(&path).unwrap_err().to_string();
        assert!(error.contains("id 重复"), "{error}");

        let dir = workspace_tmp("disabled");
        let path = base_manifest(
            &dir,
            "\n[[instances]]\nid = \"lab\"\nconfig = \"a.toml\"\nenabled = false\n",
        );
        // 第三项引用了重复配置，应优先报配置重复；这里改为有效的第三个配置。
        write_config(&dir.join("c.toml"), "c", "net-c", 32103, "10.93.3.1/24");
        let text = fs::read_to_string(&path).unwrap().replace(
            "config = \"a.toml\"\nenabled = false",
            "config = \"c.toml\"\nenabled = false",
        );
        fs::write(&path, text).expect("清单写入");
        let loaded = load_manifest(&path).expect("两个启用实例应通过");
        assert_eq!(loaded.entries.iter().filter(|e| e.enabled).count(), 2);
        assert!(loaded.entries.iter().any(|e| e.id == "lab" && !e.enabled));
    }

    #[test]
    fn rejects_single_enabled_instance() {
        let dir = workspace_tmp("single");
        write_config(&dir.join("a.toml"), "a", "net-a", 32111, "10.93.11.1/24");
        write_config(&dir.join("b.toml"), "b", "net-b", 32112, "10.93.12.1/24");
        let path = dir.join("multi.toml");
        fs::write(
            &path,
            "[[instances]]\nid = \"a\"\nconfig = \"a.toml\"\n\n[[instances]]\nid = \"b\"\nconfig = \"b.toml\"\nenabled = false\n",
        )
        .unwrap();
        let error = parse_manifest(&path).unwrap_err().to_string();
        assert!(error.contains("至少需要两个"), "{error}");
    }

    #[test]
    fn fingerprint_tracks_manifest_and_config_bytes() {
        let dir = workspace_tmp("fingerprint");
        let path = base_manifest(&dir, "");
        let first = manifest_fingerprint(&path);
        assert_eq!(first, manifest_fingerprint(&path), "未改动时指纹必须稳定");

        // 只改别名（配置内容变化，清单不变）也必须触发。
        let config = std::fs::read_to_string(dir.join("a.toml")).expect("读配置");
        std::fs::write(
            dir.join("a.toml"),
            config.replace("node_alias = \"d8p1-test\"", "node_alias = \"home-box\""),
        )
        .expect("写配置");
        let second = manifest_fingerprint(&path);
        assert_ne!(first, second, "实例配置字节变化必须改变指纹");

        // 只给清单加注释（不改变解析结果）也要触发一次重载。
        let mut manifest = std::fs::read_to_string(&path).expect("读清单");
        manifest.push_str("\n# touched\n");
        std::fs::write(&path, manifest).expect("写清单");
        let third = manifest_fingerprint(&path);
        assert_ne!(second, third, "清单字节变化必须改变指纹");
    }

    #[test]
    fn stable_load_rejects_invalid_manifest_without_touching_files() {
        let dir = workspace_tmp("stable-load");
        let path = base_manifest(&dir, "");
        let (loaded, digest) = load_stable_manifest(&path).expect("合法清单应加载");
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(digest, manifest_fingerprint(&path));

        // 只剩一个启用实例：解析/校验失败，必须返回错误而不是部分应用。
        let text = std::fs::read_to_string(&path).expect("读清单");
        let broken = text.replace(
            "config = \"b.toml\"\n",
            "config = \"b.toml\"\nenabled = false\n",
        );
        std::fs::write(&path, &broken).expect("写非法清单");
        let error = load_stable_manifest(&path).expect_err("少于两个启用实例必须失败");
        assert!(error.to_string().contains("至少需要两个"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            broken,
            "加载失败不得改写清单"
        );
    }

    #[tokio::test]
    async fn watcher_notifies_on_manifest_and_config_changes() {
        let dir = workspace_tmp("watcher");
        let path = base_manifest(&dir, "");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let watcher = spawn_manifest_watcher(path.clone(), tx);
        let first = tokio::time::timeout(std::time::Duration::from_secs(4), rx.recv())
            .await
            .expect("watcher 应在首轮上报")
            .expect("通道未关闭");
        let Command::Reload { fingerprint: first } = first else {
            panic!("只应收到 Reload");
        };

        let config = std::fs::read_to_string(dir.join("b.toml")).expect("读配置");
        std::fs::write(
            dir.join("b.toml"),
            config.replace("stun_servers = []", "stun_servers = [\"203.0.113.9:3478\"]"),
        )
        .expect("改配置");
        let second = tokio::time::timeout(std::time::Duration::from_secs(4), rx.recv())
            .await
            .expect("配置变化应唤醒 watcher")
            .expect("通道未关闭");
        let Command::Reload {
            fingerprint: second,
        } = second
        else {
            panic!("只应收到 Reload");
        };
        assert_ne!(first, second, "配置变化后指纹必须不同");
        assert_eq!(second, manifest_fingerprint(&path));
        watcher.abort();
    }

    #[test]
    fn rejects_status_file_colliding_with_manifest_path() {
        let dir = workspace_tmp("manifest-collision");
        let path = base_manifest(&dir, "");
        let text = fs::read_to_string(&path).unwrap().replace(
            "status_file = \"status.json\"",
            "status_file = \"./multi.toml\"",
        );
        fs::write(&path, text).unwrap();
        let error = parse_manifest(&path).unwrap_err().to_string();
        assert!(error.contains("不能与多网络清单是同一个文件"), "{error}");
    }

    #[test]
    fn rejects_status_file_colliding_with_instance_config() {
        let dir = workspace_tmp("status-collision");
        let path = base_manifest(&dir, "");
        let text = fs::read_to_string(&path)
            .unwrap()
            .replace("status_file = \"status.json\"", "status_file = \"a.toml\"");
        fs::write(&path, text).unwrap();
        let error = parse_manifest(&path).unwrap_err().to_string();
        assert!(error.contains("不能与任一实例配置文件相同"), "{error}");
    }

    #[test]
    fn status_read_does_not_require_instance_configs() {
        let dir = workspace_tmp("status-missing-config");
        let path = base_manifest(&dir, "");
        let loaded = load_manifest(&path).expect("清单应通过");
        let tracker = StatusTracker::create(loaded.status_path.clone(), initial_status(&loaded))
            .expect("状态写入");
        tracker.mark_running("home", 1234);
        // 实例配置被移走/删除时，`mhop multi --status` 仍应能读取已有状态。
        fs::remove_file(dir.join("a.toml")).expect("删除配置");
        let status = read_status(&path).expect("状态解析不应依赖实例配置");
        assert_eq!(status.instances.len(), 2);
        assert_eq!(status.instances[0].state, MultiInstanceState::Running);
    }

    #[test]
    fn status_covers_starting_running_stopping_stopped_failed_and_disabled() {
        let dir = workspace_tmp("status-states");
        let path = base_manifest(
            &dir,
            "\n[[instances]]\nid = \"lab\"\nconfig = \"c.toml\"\nenabled = false\n",
        );
        write_config(&dir.join("c.toml"), "c", "net-c", 32103, "10.93.3.1/24");
        let loaded = load_manifest(&path).expect("清单应通过");
        let tracker = StatusTracker::create(loaded.status_path.clone(), initial_status(&loaded))
            .expect("状态写入");
        let initial = tracker.current().expect("初始快照");
        assert_eq!(initial.instances[0].state, MultiInstanceState::Starting);
        assert_eq!(initial.instances[1].state, MultiInstanceState::Starting);
        assert_eq!(initial.instances[2].state, MultiInstanceState::Disabled);
        tracker.mark_running("home", 1234);
        tracker.mark_stopping_all();
        tracker.mark_terminal("home", MultiInstanceState::Stopped, None);
        tracker.mark_terminal(
            "office",
            MultiInstanceState::Failed,
            Some("启动失败（测试）".into()),
        );
        tracker.finish(MultiManagerState::Failed);
        let status = read_status(&path).expect("状态解析");
        assert_eq!(status.manager_state, MultiManagerState::Failed);
        assert_eq!(status.instances[0].state, MultiInstanceState::Stopped);
        assert_eq!(status.instances[1].state, MultiInstanceState::Failed);
        assert_eq!(status.instances[2].state, MultiInstanceState::Disabled);
        assert_eq!(
            status.instances[1].error.as_deref(),
            Some("启动失败（测试）")
        );
    }

    #[test]
    fn status_file_has_no_secrets_and_round_trips() {
        let dir = workspace_tmp("status");
        let path = base_manifest(&dir, "");
        let loaded = load_manifest(&path).expect("清单应通过");
        let tracker = StatusTracker::create(loaded.status_path.clone(), initial_status(&loaded))
            .expect("状态写入");
        tracker.mark_running("home", 1234);
        tracker.mark_stopping_all();
        tracker.mark_terminal("home", MultiInstanceState::Stopped, None);
        tracker.finish(MultiManagerState::Stopped);
        let raw = fs::read_to_string(&loaded.status_path).expect("状态读取");
        assert!(!raw.contains(&"22".repeat(32)));
        assert!(!raw.to_ascii_lowercase().contains("psk"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&loaded.status_path)
                .expect("状态元数据")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "状态文件应仅所有者可读写");
        }
        let status = read_status(&path).expect("状态解析");
        assert_eq!(status.manager_state, MultiManagerState::Stopped);
        let home = status
            .instances
            .iter()
            .find(|item| item.id == "home")
            .unwrap();
        assert_eq!(home.state, MultiInstanceState::Stopped);
        assert_eq!(home.pid, Some(1234));
    }

    #[test]
    fn reload_error_is_visible_and_clears_after_success() {
        let dir = workspace_tmp("reload-error");
        let path = base_manifest(&dir, "");
        let loaded = load_manifest(&path).expect("清单应通过");
        let tracker = StatusTracker::create(loaded.status_path.clone(), initial_status(&loaded))
            .expect("状态写入");
        assert_eq!(tracker.current().unwrap().reload_error, None);
        tracker.set_reload_error(Some("parse error".into()));
        assert_eq!(
            read_status(&path).unwrap().reload_error.as_deref(),
            Some("parse error")
        );
        tracker.set_reload_error(None);
        let status = read_status(&path).unwrap();
        assert_eq!(status.reload_error, None);
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("reloadError"), "成功时不应写空字段: {raw}");
    }

    #[test]
    fn manifest_edit_adds_and_removes_without_losing_comments() {
        let dir = workspace_tmp("manifest-edit");
        let path = base_manifest(&dir, "\n# keep-me\n");
        write_config(&dir.join("c.toml"), "c", "net-c", 32103, "10.93.3.1/24");
        let entry = EntryState {
            id: "lab".into(),
            label: "实验室".into(),
            config_path: fs::canonicalize(dir.join("c.toml")).unwrap(),
            config: Some(Config::load(&dir.join("c.toml")).unwrap()),
            enabled: true,
            config_digest: None,
        };
        add_manifest_entry(&path, &entry).expect("热添加应写入清单");
        let raw = fs::read_to_string(&path).expect("清单读取");
        assert!(raw.contains("# keep-me"), "注释必须保留");
        let parsed = parse_manifest(&path).expect("添加后清单应合法");
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[2].id, "lab");
        assert_eq!(parsed.entries[2].label, "实验室");
        assert_eq!(parsed.entries[2].config_path, entry.config_path);
        remove_manifest_entry(&path, "lab").expect("热移除应写入清单");
        let raw = fs::read_to_string(&path).expect("清单读取");
        assert!(raw.contains("# keep-me"), "移除后注释仍应保留");
        assert!(!raw.contains("id = \"lab\""));
        let parsed = parse_manifest(&path).expect("移除后清单应合法");
        assert_eq!(parsed.entries.len(), 2);
    }

    #[test]
    fn status_tracker_add_and_remove_is_idempotent() {
        let dir = workspace_tmp("status-add-remove");
        let path = base_manifest(&dir, "");
        let loaded = load_manifest(&path).expect("清单应通过");
        let tracker = StatusTracker::create(loaded.status_path.clone(), initial_status(&loaded))
            .expect("状态写入");
        let entry = EntryState {
            id: "lab".into(),
            label: "实验室".into(),
            config_path: dir.join("c.toml"),
            config: None,
            enabled: true,
            config_digest: None,
        };
        tracker.add_instance(entry.status(MultiInstanceState::Starting, now_ms()));
        tracker.add_instance(entry.status(MultiInstanceState::Starting, now_ms()));
        assert_eq!(tracker.current().unwrap().instances.len(), 3);
        tracker.remove_instance("lab");
        tracker.remove_instance("lab");
        assert_eq!(tracker.current().unwrap().instances.len(), 2);
        assert_eq!(read_status(&path).unwrap().instances.len(), 2);
    }

    #[test]
    fn control_api_removal_guard_uses_caller_scope() {
        let ids: std::collections::HashSet<String> = ["home".to_string()].into_iter().collect();
        assert!(control_removal_conflict("home", Some("home"), &ids)
            .unwrap()
            .contains("正在服务"));
        assert!(control_removal_conflict("lab", Some("home"), &ids).is_none());
        assert!(control_removal_conflict("home", None, &ids)
            .unwrap()
            .contains("另一个实例"));
        assert!(control_removal_conflict("lab", None, &ids).is_none());
    }
}
