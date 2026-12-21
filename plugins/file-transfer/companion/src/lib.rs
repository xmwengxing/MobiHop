//! D5-P1：文件传输插件的可测试数据面。
//!
//! 传输只使用现有 E2E 虚拟网络上的 TCP：接收端绑定用户指定的虚拟 IP，
//! 发送端连接对端虚拟 IP。用户必须显式点击“开始接收”，每个 offer 还必须
//! 在本地面板中显式接受；本模块不接触 Core 配置或数据面内部状态。

use axum::{
    body::Body,
    extract::{FromRequestParts, Query, Request, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::timeout,
};

pub const DEFAULT_PORT: u16 = 47821;
pub const MAX_FILE_SIZE: u64 = 8 * 1024 * 1024 * 1024;
/// S-06：控制帧上限提高到 512 KiB，配合 list 分页（默认 200 项）避免大目录直接失败。
const MAX_CONTROL_BYTES: usize = 512 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const DECISION_TIMEOUT: Duration = Duration::from_secs(60);
const RESULT_TIMEOUT: Duration = Duration::from_secs(600);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const COPY_BUFFER: usize = 256 * 1024;
const MAGIC: &[u8; 4] = b"MHF1";
const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_INCOMING: usize = 32;
const LIST_PAGE_DEFAULT: usize = 200;
const LIST_PAGE_MAX: usize = 500;
const COMPLETED_CACHE_MAX: usize = 64;
const COMPLETED_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerInfo {
    pub node_id: Option<String>,
    pub alias: Option<String>,
    pub virtual_ip: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Offer {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub rel_path: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoAcceptMode {
    Off,
    /// 兼容旧版 settings.json 的 `pair` 值；新版本按“信任组网内设备”处理为 All。
    Pair,
    #[default]
    All,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSettings {
    pub enabled: bool,
    pub folder: String,
    pub peer_ip: String,
    pub peer_port: u16,
    pub interval_secs: u64,
}

impl Default for SyncSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            folder: String::new(),
            peer_ip: String::new(),
            peer_port: DEFAULT_PORT,
            interval_secs: 5,
        }
    }
}

/// 对端可浏览/读写的根目录（盘符或文件夹）。未在此列表中的路径对网内设备不可见。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct AccessRoot {
    pub id: String,
    pub name: String,
    pub path: String,
    pub read: bool,
    pub write: bool,
    /// 允许远端删除/重命名（删除进入回收站）。
    pub delete: bool,
    pub enabled: bool,
}

impl Default for AccessRoot {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            path: String::new(),
            read: true,
            write: false,
            delete: false,
            enabled: true,
        }
    }
}

/// 远端访问策略：总开关、允许的设备与别名（空表示组网内全部设备）、写/删总闸与冲突策略。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct RemoteAccess {
    pub allow_browse: bool,
    pub allow_write: bool,
    pub allow_delete: bool,
    /// 允许访问的设备虚拟 IP 或节点 ID；为空表示信任组网内全部设备。
    pub allowed_peers: Vec<String>,
}

impl Default for RemoteAccess {
    fn default() -> Self {
        Self {
            allow_browse: true,
            allow_write: true,
            allow_delete: false,
            allowed_peers: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub self_ip: String,
    pub port: u16,
    pub download_dir: String,
    pub auto_accept: AutoAcceptMode,
    pub panel_port: u16,
    pub panel_token: String,
    pub peers: Vec<PeerInfo>,
    pub sync: SyncSettings,
    /// 最近一次显式设置的监听 IP（空表示跟随 self_ip）。仅允许回环或 self_ip。
    pub listen_ip: String,
    pub roots: Vec<AccessRoot>,
    pub remote_access: RemoteAccess,
    /// rename（保留副本，默认）| overwrite（覆盖）| skip（跳过已存在）
    pub conflict_policy: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            self_ip: String::new(),
            port: DEFAULT_PORT,
            download_dir: String::new(),
            auto_accept: AutoAcceptMode::All,
            // 0 = 系统分配（动态面板端口）；旧配置里保存的 47820 仍会优先尝试，冲突时自动回退。
            panel_port: 0,
            panel_token: String::new(),
            peers: Vec::new(),
            sync: SyncSettings::default(),
            listen_ip: String::new(),
            roots: Vec::new(),
            remote_access: RemoteAccess::default(),
            conflict_policy: "rename".into(),
        }
    }
}

impl Settings {
    /// 读取设置。JSON 损坏时**先备份再恢复**，并尽量保留面板令牌，避免静默轮换本机凭据。
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("settings.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(mut settings) => {
                if settings.auto_accept == AutoAcceptMode::Pair {
                    settings.auto_accept = AutoAcceptMode::All;
                }
                settings
            }
            Err(error) => {
                let backup = dir.join(format!("settings.json.corrupt-{}", now_ms()));
                let _ = std::fs::copy(&path, &backup);
                let mut settings = Self::default();
                if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                    let salvage = |key: &str| {
                        value
                            .get(key)
                            .and_then(Value::as_str)
                            .filter(|text| !text.is_empty())
                            .map(str::to_string)
                    };
                    if let Some(token) = salvage("panelToken") {
                        settings.panel_token = token;
                    }
                    if let Some(ip) = salvage("selfIp") {
                        settings.self_ip = ip;
                    }
                    if let Some(ip) = salvage("listenIp") {
                        settings.listen_ip = ip;
                    }
                    if let Some(port) = value.get("port").and_then(Value::as_u64) {
                        if port > 0 && port <= u16::MAX as u64 {
                            settings.port = port as u16;
                        }
                    }
                }
                log_event(
                    dir,
                    &format!(
                        "settings.json 解析失败（{error}），已备份为 {} 并恢复默认设置",
                        backup
                            .file_name()
                            .map(|name| name.to_string_lossy().to_string())
                            .unwrap_or_else(|| "settings.json.corrupt".into())
                    ),
                );
                settings
            }
        }
    }

    fn ensure_secrets(&mut self) {
        if self.panel_token.is_empty() {
            self.panel_token = random_hex(16);
        }
        if self.port == 0 {
            self.port = DEFAULT_PORT;
        }
        if self.sync.interval_secs < 2 {
            self.sync.interval_secs = 2;
        }
        if !matches!(
            self.conflict_policy.as_str(),
            "rename" | "overwrite" | "skip"
        ) {
            self.conflict_policy = "rename".into();
        }
        self.normalize_roots();
    }

    /// 保证内置共享目录根（id=share）始终存在且路径与数据目录一致。
    fn normalize_roots(&mut self) {
        let share_path = self.download_dir.clone();
        if share_path.is_empty() {
            return;
        }
        let mut seen = std::collections::HashSet::new();
        self.roots.retain(|root| {
            if root.id.is_empty() || !seen.insert(root.id.clone()) {
                return false;
            }
            true
        });
        if let Some(share) = self.roots.iter_mut().find(|root| root.id == "share") {
            share.path = share_path;
            share.name = if share.name.is_empty() {
                "共享目录".into()
            } else {
                share.name.clone()
            };
            share.enabled = true;
            share.delete = false;
        } else {
            self.roots.insert(
                0,
                AccessRoot {
                    id: "share".into(),
                    name: "共享目录".into(),
                    path: share_path,
                    read: true,
                    write: true,
                    delete: false,
                    enabled: true,
                },
            );
        }
        for root in self.roots.iter_mut() {
            if root.path.trim().is_empty() {
                root.enabled = false;
            }
            if root.write {
                root.read = true;
            }
            if root.delete {
                root.write = true;
                root.read = true;
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Decision {
    accept: bool,
    offset: u64,
    reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferResult {
    ok: bool,
    error: Option<String>,
    sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: String,
    pub direction: String,
    pub peer: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub status: String,
    pub error: Option<String>,
    pub at_ms: u64,
    pub path: Option<String>,
}

struct IncomingEntry {
    id: String,
    name: String,
    size: u64,
    sha256: String,
    peer: String,
    created_at_ms: u64,
    decision: Option<oneshot::Sender<bool>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncomingView {
    id: String,
    name: String,
    size: u64,
    sha256: String,
    peer: String,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncStatus {
    last_run_ms: u64,
    last_sent: usize,
    last_skipped: usize,
    last_failed: usize,
    last_error: Option<String>,
}

struct ListenerState {
    bind: String,
    abort: AbortHandle,
}

#[derive(Clone)]
struct CompletedTransfer {
    size: u64,
    sha256: String,
    path: PathBuf,
    at: Instant,
}

pub struct AppState {
    instance_id: String,
    token: String,
    download_dir: PathBuf,
    settings_path: PathBuf,
    settings: Mutex<Settings>,
    self_ip: Mutex<String>,
    listener: Mutex<Option<ListenerState>>,
    incoming: Mutex<Vec<IncomingEntry>>,
    history: Mutex<Vec<HistoryEntry>>,
    history_write: Mutex<()>,
    sync_running: Mutex<bool>,
    sync_status: Mutex<SyncStatus>,
    shutdown_flag: std::sync::atomic::AtomicBool,
    shutdown_notify: tokio::sync::Notify,
    conn_limit: Arc<Semaphore>,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    ip_rates: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    active_ids: Mutex<HashSet<String>>,
    completed: Mutex<HashMap<String, CompletedTransfer>>,
    panel_port: std::sync::atomic::AtomicU16,
    // Phase 3：任务表/进度/取消、同步立即可触发、历史防抖、同步 hash 缓存。
    tasks: Mutex<Vec<TransferTask>>,
    cancelled_tasks: Mutex<HashSet<String>>,
    sync_notify: tokio::sync::Notify,
    sync_hash_cache: Mutex<HashMap<String, (String, String)>>,
    history_dirty: std::sync::atomic::AtomicBool,
    history_notify: tokio::sync::Notify,
    bytes_sent: std::sync::atomic::AtomicU64,
    bytes_received: std::sync::atomic::AtomicU64,
    transfers_ok: std::sync::atomic::AtomicU64,
    transfers_failed: std::sync::atomic::AtomicU64,
    retries: std::sync::atomic::AtomicU64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TransferTask {
    id: String,
    kind: String,
    peer: String,
    name: String,
    size: u64,
    transferred: u64,
    status: String,
    error: Option<String>,
    started_ms: u64,
    updated_ms: u64,
}

impl AppState {
    pub fn new(download_dir: PathBuf, peers: Vec<PeerInfo>, auto_accept: bool) -> Arc<Self> {
        let mut settings = Settings::load(&download_dir);
        settings.download_dir = download_dir.to_string_lossy().to_string();
        if auto_accept {
            settings.auto_accept = AutoAcceptMode::All;
        }
        if settings.auto_accept == AutoAcceptMode::Pair {
            settings.auto_accept = AutoAcceptMode::All;
        }
        settings.peers = peers;
        Self::with_settings(download_dir, settings)
    }

    pub fn with_settings(download_dir: PathBuf, mut settings: Settings) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&download_dir);
        settings.download_dir = download_dir.to_string_lossy().to_string();
        settings.ensure_secrets();
        let token = settings.panel_token.clone();
        let settings_path = download_dir.join("settings.json");
        let instance_id = random_hex(8);
        let state = Arc::new(Self {
            instance_id,
            token,
            download_dir,
            settings_path,
            settings: Mutex::new(settings),
            self_ip: Mutex::new(String::new()),
            listener: Mutex::new(None),
            incoming: Mutex::new(Vec::new()),
            history: Mutex::new(Vec::new()),
            history_write: Mutex::new(()),
            sync_running: Mutex::new(false),
            sync_status: Mutex::new(SyncStatus::default()),
            shutdown_flag: std::sync::atomic::AtomicBool::new(false),
            shutdown_notify: tokio::sync::Notify::new(),
            conn_limit: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            per_ip: Mutex::new(HashMap::new()),
            ip_rates: Mutex::new(HashMap::new()),
            active_ids: Mutex::new(HashSet::new()),
            completed: Mutex::new(HashMap::new()),
            panel_port: std::sync::atomic::AtomicU16::new(0),
            tasks: Mutex::new(Vec::new()),
            cancelled_tasks: Mutex::new(HashSet::new()),
            sync_notify: tokio::sync::Notify::new(),
            sync_hash_cache: Mutex::new(HashMap::new()),
            history_dirty: std::sync::atomic::AtomicBool::new(false),
            history_notify: tokio::sync::Notify::new(),
            bytes_sent: std::sync::atomic::AtomicU64::new(0),
            bytes_received: std::sync::atomic::AtomicU64::new(0),
            transfers_ok: std::sync::atomic::AtomicU64::new(0),
            transfers_failed: std::sync::atomic::AtomicU64::new(0),
            retries: std::sync::atomic::AtomicU64::new(0),
        });
        state.load_history();
        if let Ok(guard) = state.settings.lock() {
            if let Ok(mut ip) = state.self_ip.lock() {
                *ip = guard.self_ip.clone();
            }
            state.save_settings_locked(&guard);
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let worker_state = state.clone();
            handle.spawn(async move {
                loop {
                    worker_state.history_notify.notified().await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    worker_state.flush_history_async().await;
                }
            });
        }
        state
    }

    fn save_settings_locked(&self, settings: &Settings) {
        if let Ok(bytes) = serde_json::to_vec_pretty(settings) {
            let _ = write_atomic_private(&self.settings_path, &bytes);
        }
    }

    pub fn settings_snapshot(&self) -> Settings {
        self.settings
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn auto_accept_mode(&self) -> AutoAcceptMode {
        self.settings
            .lock()
            .map(|guard| guard.auto_accept)
            .unwrap_or_default()
    }

    pub fn sync_settings(&self) -> SyncSettings {
        self.settings
            .lock()
            .map(|guard| guard.sync.clone())
            .unwrap_or_default()
    }

    fn sync_status_snapshot(&self) -> SyncStatus {
        self.sync_status
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn record_sync_detail(
        &self,
        sent: usize,
        skipped: usize,
        failed: usize,
        error: Option<String>,
    ) {
        if let Ok(mut guard) = self.sync_status.lock() {
            guard.last_run_ms = now_ms();
            guard.last_sent = sent;
            guard.last_skipped = skipped;
            guard.last_failed = failed;
            guard.last_error = error;
        }
    }

    fn sync_hash_for(&self, relative: &str, fingerprint: &str) -> Option<String> {
        self.sync_hash_cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(relative).cloned())
            .filter(|(cached_fp, _)| cached_fp == fingerprint)
            .map(|(_, hash)| hash)
    }

    fn cache_sync_hash(&self, relative: &str, fingerprint: &str, hash: &str) {
        if let Ok(mut cache) = self.sync_hash_cache.lock() {
            cache.insert(
                relative.to_string(),
                (fingerprint.to_string(), hash.to_string()),
            );
            if cache.len() > 4096 {
                cache.clear();
            }
        }
    }

    fn begin_task(&self, kind: &str, peer: &str, name: &str, size: u64) -> String {
        let id = random_hex(12);
        let now = now_ms();
        let task = TransferTask {
            id: id.clone(),
            kind: kind.to_string(),
            peer: peer.to_string(),
            name: name.to_string(),
            size,
            transferred: 0,
            status: "running".into(),
            error: None,
            started_ms: now,
            updated_ms: now,
        };
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.insert(0, task);
            tasks.truncate(64);
        }
        id
    }

    fn update_task_progress(&self, id: &str, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Some(task) = tasks.iter_mut().find(|task| task.id == id) {
                task.transferred = task.transferred.saturating_add(delta);
                task.updated_ms = now_ms();
            }
        }
    }

    fn finish_task(&self, id: &str, status: &str, error: Option<String>) {
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Some(task) = tasks.iter_mut().find(|task| task.id == id) {
                if status == "completed" {
                    task.transferred = task.size.max(task.transferred);
                }
                task.status = status.to_string();
                task.error = error;
                task.updated_ms = now_ms();
            }
        }
        if let Ok(mut cancelled) = self.cancelled_tasks.lock() {
            if status != "running" {
                cancelled.remove(id);
            }
        }
    }

    fn task_cancelled(&self, id: &str) -> bool {
        self.cancelled_tasks
            .lock()
            .map(|guard| guard.contains(id))
            .unwrap_or(false)
    }

    fn cancel_task(&self, id: &str) -> bool {
        if let Ok(tasks) = self.tasks.lock() {
            if !tasks
                .iter()
                .any(|task| task.id == id && task.status == "running")
            {
                return false;
            }
        }
        if let Ok(mut cancelled) = self.cancelled_tasks.lock() {
            cancelled.insert(id.to_string());
        }
        true
    }

    fn tasks_snapshot(&self) -> Vec<TransferTask> {
        self.tasks
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn metrics_snapshot(&self) -> Value {
        let ordering = std::sync::atomic::Ordering::Relaxed;
        serde_json::json!({
            "bytesSent": self.bytes_sent.load(ordering),
            "bytesReceived": self.bytes_received.load(ordering),
            "transfersOk": self.transfers_ok.load(ordering),
            "transfersFailed": self.transfers_failed.load(ordering),
            "retries": self.retries.load(ordering),
            "activeTasks": self.tasks_snapshot().iter().filter(|t| t.status == "running").count(),
        })
    }

    pub fn set_peers(&self, peers: Vec<PeerInfo>) {
        if let Ok(mut guard) = self.settings.lock() {
            guard.peers = peers;
            self.save_settings_locked(&guard);
        }
    }

    pub fn update_settings(&self, mut next: Settings) -> Result<(), String> {
        next.ensure_secrets();
        if next.port == 0 {
            return Err("端口不能为 0".into());
        }
        if next.sync.enabled {
            let folder = Path::new(&next.sync.folder);
            if !folder.is_absolute() || !folder.is_dir() {
                return Err("同步源目录必须是已存在的绝对目录".into());
            }
            if next.sync.peer_ip.trim().is_empty() || next.sync.peer_port == 0 {
                return Err("同步对端地址不能为空".into());
            }
        }
        {
            let mut guard = self.settings.lock().map_err(|_| "设置锁失败")?;
            next.download_dir = guard.download_dir.clone();
            next.self_ip = guard.self_ip.clone();
            *guard = next;
            self.save_settings_locked(&guard);
            if let Ok(mut ip) = self.self_ip.lock() {
                *ip = guard.self_ip.clone();
            }
        }
        // 同步配置修改后立即唤醒同步 worker，不必等旧间隔到期。
        self.sync_notify.notify_one();
        Ok(())
    }

    /// Phase 4：立即触发一次同步（配置必须已启用；不影响定时循环）。
    pub fn request_sync_now(&self) -> Result<(), String> {
        let enabled = self
            .settings
            .lock()
            .map(|guard| guard.sync.enabled)
            .map_err(|_| "设置锁失败")?;
        if !enabled {
            return Err("请先启用并保存文件夹同步设置".into());
        }
        self.sync_notify.notify_one();
        Ok(())
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    fn access_roots(&self) -> Vec<AccessRoot> {
        self.settings_snapshot().roots
    }

    /// 解析根 ID；空 ID 兼容旧客户端，指向内置共享目录。
    fn resolve_access_root(&self, root_id: &str) -> Result<AccessRoot, String> {
        let id = if root_id.trim().is_empty() {
            "share"
        } else {
            root_id.trim()
        };
        self.access_roots()
            .into_iter()
            .find(|root| root.id == id)
            .ok_or_else(|| "授权根目录不存在".to_string())
            .and_then(|root| {
                if !root.enabled {
                    return Err("授权根目录已停用".into());
                }
                let path = Path::new(&root.path);
                if !path.is_dir() {
                    return Err(format!("根目录不可用：{}", root.path));
                }
                Ok(root)
            })
    }

    /// 判断请求设备是否在“允许访问的设备”名单内；名单为空表示信任组网内全部设备。
    fn peer_access_allowed(&self, peer_ip: &str) -> bool {
        let settings = self.settings_snapshot();
        if !settings.remote_access.allow_browse {
            return false;
        }
        let list: Vec<String> = settings
            .remote_access
            .allowed_peers
            .iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect();
        if list.is_empty() {
            return true;
        }
        if list.iter().any(|item| item == peer_ip) {
            return true;
        }
        settings
            .peers
            .iter()
            .filter(|peer| peer.virtual_ip == peer_ip)
            .filter_map(|peer| peer.node_id.as_deref())
            .any(|node_id| list.iter().any(|item| item == node_id))
    }

    fn audit_event(&self, action: &str, peer: &str, root: &str, path: &str, outcome: &str) {
        let line = serde_json::json!({
            "atMs": now_ms(),
            "action": action,
            "peer": peer,
            "root": root,
            "path": path,
            "outcome": outcome,
        });
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.download_dir.join(".mhft-audit.jsonl"))
        {
            use std::io::Write as _;
            let _ = writeln!(file, "{line}");
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn self_ip_value(&self) -> String {
        self.self_ip.lock().map(|ip| ip.clone()).unwrap_or_default()
    }

    /// 请求后台服务优雅退出（`/api/daemon/stop` 与宿主停机共用同一路径）。
    pub fn request_shutdown(&self) {
        self.shutdown_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // notify_one 会保留许可，避免唤醒发生在等待方注册之前而丢失信号。
        self.shutdown_notify.notify_one();
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 等待内部停机信号（已请求时立即返回）。
    pub async fn shutdown_wait(&self) {
        loop {
            let notified = self.shutdown_notify.notified();
            if self.shutdown_requested() {
                return;
            }
            notified.await;
        }
    }

    pub fn incoming_count(&self) -> usize {
        self.incoming.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    pub fn listening(&self) -> bool {
        self.listener_snapshot().0
    }

    pub fn peer_list(&self) -> Vec<PeerInfo> {
        self.settings
            .lock()
            .map(|guard| guard.peers.clone())
            .unwrap_or_default()
    }

    pub fn set_self_ip(&self, ip: &str) {
        if let Ok(mut guard) = self.settings.lock() {
            guard.self_ip = ip.to_string();
            self.save_settings_locked(&guard);
        }
        if let Ok(mut guard) = self.self_ip.lock() {
            *guard = ip.to_string();
        }
    }

    /// 持久化监听配置（A-09）：记录实际绑定 IP 与端口，重启/复用后按保存值恢复。
    pub fn record_listen_config(&self, ip: &str, port: u16) {
        if let Ok(mut guard) = self.settings.lock() {
            guard.listen_ip = ip.to_string();
            if port > 0 {
                guard.port = port;
            }
            self.save_settings_locked(&guard);
        }
    }

    pub fn listen_config(&self) -> (String, u16) {
        self.settings
            .lock()
            .map(|guard| (guard.listen_ip.clone(), guard.port))
            .unwrap_or_default()
    }

    /// 复用已有 daemon 时更新虚拟 IP 与对端列表（A-08）；若监听绑定跟随旧虚拟 IP，
    /// 在新 IP 上按原端口重新监听。
    pub async fn apply_runtime(
        self: &Arc<Self>,
        self_ip: &str,
        peers: Vec<PeerInfo>,
    ) -> Result<(), String> {
        let old_self_ip = self.self_ip_value();
        let (listen_ip, port) = self.listen_config();
        {
            let mut guard = self.settings.lock().map_err(|_| "设置锁失败")?;
            guard.self_ip = self_ip.to_string();
            guard.peers = peers;
            self.save_settings_locked(&guard);
        }
        if let Ok(mut guard) = self.self_ip.lock() {
            *guard = self_ip.to_string();
        }
        let following = listen_ip.is_empty() || listen_ip == old_self_ip;
        if self.listening() && following && old_self_ip != self_ip {
            let bind_ip = if self_ip.trim().is_empty() {
                old_self_ip.as_str()
            } else {
                self_ip
            };
            if !bind_ip.is_empty() {
                start_listener(self.clone(), bind_ip, port).await?;
            }
        }
        Ok(())
    }

    fn load_history(&self) {
        let path = self.download_dir.join("history.json");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(mut entries) = serde_json::from_str::<Vec<HistoryEntry>>(&raw) else {
            return;
        };
        entries.truncate(200);
        if let Ok(mut guard) = self.history.lock() {
            *guard = entries;
        }
    }

    fn push_history(&self, entry: HistoryEntry) {
        {
            let Ok(mut guard) = self.history.lock() else {
                return;
            };
            guard.insert(0, entry);
            guard.truncate(200);
        }
        // Phase 3：内存立即更新，磁盘写入由后台 worker 防抖合并（250ms）。
        self.history_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.history_notify.notify_one();
    }

    pub fn flush_history(&self) {
        if !self
            .history_dirty
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let _write_guard = self.history_write.lock();
        let serialized = {
            let Ok(guard) = self.history.lock() else {
                return;
            };
            serde_json::to_vec_pretty(&*guard).ok()
        };
        if let Some(bytes) = serialized {
            let _ = write_atomic_private(&self.download_dir.join("history.json"), &bytes);
        }
    }

    async fn flush_history_async(self: &Arc<Self>) {
        if !self
            .history_dirty
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let state = self.clone();
        let _ = tokio::task::spawn_blocking(move || state.flush_history()).await;
    }

    fn history_snapshot(&self) -> Vec<HistoryEntry> {
        self.history
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn listener_snapshot(&self) -> (bool, Option<String>) {
        match self.listener.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(listener) => (true, Some(listener.bind.clone())),
                None => (false, None),
            },
            Err(_) => (false, None),
        }
    }

    fn incoming_snapshot(&self) -> Vec<IncomingView> {
        self.incoming
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .map(|entry| IncomingView {
                        id: entry.id.clone(),
                        name: entry.name.clone(),
                        size: entry.size,
                        sha256: entry.sha256.clone(),
                        peer: entry.peer.clone(),
                        created_at_ms: entry.created_at_ms,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// S-04：全局连接信号量 + 每 IP 并发上限；超过上限直接丢弃连接。
    fn acquire_connection(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        // 每 IP 速率限制：10 秒窗口内最多 2000 个新连接（足够 1000 文件同步突发，仍可挡连接洪水）。
        {
            let mut rates = self.ip_rates.lock().ok()?;
            let now = Instant::now();
            let window = Duration::from_secs(10);
            let entries = rates.entry(ip).or_default();
            while entries
                .front()
                .map(|at| now.duration_since(*at) > window)
                .unwrap_or(false)
            {
                entries.pop_front();
            }
            if entries.len() >= 2000 {
                return None;
            }
            entries.push_back(now);
            if rates.len() > 1024 {
                rates.retain(|_, entries| {
                    entries
                        .back()
                        .map(|at| now.duration_since(*at) <= window)
                        .unwrap_or(false)
                });
            }
        }
        let permit = self.conn_limit.clone().try_acquire_owned().ok()?;
        let mut guard = self.per_ip.lock().ok()?;
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *count += 1;
        Some(ConnectionGuard {
            state: self.clone(),
            ip,
            _permit: permit,
        })
    }

    fn acquire_active_id(self: &Arc<Self>, id: &str) -> Option<ActiveIdGuard> {
        let mut guard = self.active_ids.lock().ok()?;
        if !guard.insert(id.to_string()) {
            return None;
        }
        Some(ActiveIdGuard {
            state: self.clone(),
            id: id.to_string(),
        })
    }

    fn completed_lookup(&self, id: &str, size: u64, sha256: &str) -> Option<CompletedTransfer> {
        let mut guard = self.completed.lock().ok()?;
        guard.retain(|_, value| value.at.elapsed() <= COMPLETED_CACHE_TTL);
        let found = guard.get(id).filter(|value| {
            value.size == size && constant_time_eq(&value.sha256, &sha256.to_lowercase())
        })?;
        Some(found.clone())
    }

    fn completed_record(&self, id: &str, size: u64, sha256: &str, path: &Path) {
        if let Ok(mut guard) = self.completed.lock() {
            if guard.len() >= COMPLETED_CACHE_MAX {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, value)| value.at)
                    .map(|(key, _)| key.clone())
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(
                id.to_string(),
                CompletedTransfer {
                    size,
                    sha256: sha256.to_lowercase(),
                    path: path.to_path_buf(),
                    at: Instant::now(),
                },
            );
        }
    }
}

struct ConnectionGuard {
    state: Arc<AppState>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.per_ip.lock() {
            if let Some(count) = guard.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&self.ip);
                }
            }
        }
    }
}

struct ActiveIdGuard {
    state: Arc<AppState>,
    id: String,
}

impl Drop for ActiveIdGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_ids.lock() {
            guard.remove(&self.id);
        }
    }
}

/// 临时文件 RAII guard：未显式 `disarm` 时在 Drop 中清理（S-07）。
struct TempPart {
    path: PathBuf,
    armed: bool,
}

impl TempPart {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPart {
    fn drop(&mut self) {
        if self.armed {
            discard_file(&self.path);
        }
    }
}

fn discard_file(path: &Path) {
    if !path.exists() {
        return;
    }
    if std::fs::remove_file(path).is_ok() && !path.exists() {
        return;
    }
    if path.exists() {
        let aside = path.with_file_name(format!(".mhft-deleted-{}.part", random_hex(8)));
        if std::fs::rename(path, &aside).is_ok() {
            let _ = std::fs::remove_file(&aside);
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, path)
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        use std::io::Write;
        file.write_all(bytes)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)?;
    }
    std::fs::rename(tmp, path)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 数据目录内 `daemon.log` 的滚动上限（超过后轮转为 `daemon.log.1`）。
const LOG_MAX_BYTES: u64 = 512 * 1024;
const LOG_MAX_BYTES_ROTATED: u64 = 512 * 1024;
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// 向 `<dir>/daemon.log` 追加一行诊断日志（自动截断/滚动，**绝不写令牌**）。
pub fn log_event(dir: &Path, message: &str) {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join("daemon.log");
    let line = format!(
        "[{}][pid {}] {}\n",
        now_ms(),
        std::process::id(),
        message.replace(['\r', '\n'], " ")
    );
    let size = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    if size > LOG_MAX_BYTES {
        let rotated = dir.join("daemon.log.1");
        if std::fs::metadata(&rotated)
            .map(|meta| meta.len())
            .unwrap_or(0)
            > LOG_MAX_BYTES_ROTATED
        {
            let _ = std::fs::remove_file(&rotated);
        }
        let _ = std::fs::rename(&path, &rotated);
    }
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

/// 读取 `<dir>/daemon.log` 末尾若干行（供 `open_ui`/`status` 返回可行动诊断）。
pub fn daemon_log_tail(dir: &Path, max_lines: usize, max_chars: usize) -> String {
    let raw = std::fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
    let tail: Vec<&str> = raw
        .lines()
        .rev()
        .take(max_lines.max(1))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let joined = tail.join("\n");
    if joined.chars().count() > max_chars {
        let skip = joined.chars().count() - max_chars;
        joined.chars().skip(skip).collect()
    } else {
        joined
    }
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut out = String::with_capacity(bytes * 2);
    for byte in raw {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 只接受单段 basename；拒绝路径、控制字符和 Windows 保留名。
pub fn safe_file_name(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > 200 {
        return Err("文件名长度非法".into());
    }
    if name == "." || name == ".." {
        return Err("文件名非法".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("文件名不得包含路径分隔符".into());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("文件名不得包含控制字符".into());
    }
    if name
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err("文件名包含 Windows 不允许的字符".into());
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("文件名不得以点或空格结尾".into());
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err("文件名是 Windows 保留名".into());
    }
    Ok(name.to_string())
}

/// 只接受相对路径：逐段复用 safe_file_name，拒绝绝对路径、盘符和 ..。
pub fn safe_rel_path(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 512 {
        return Err("相对路径长度非法".into());
    }
    if value.starts_with('/') || value.starts_with('\\') || value.contains(':') {
        return Err("相对路径不得是绝对路径".into());
    }
    let mut parts = Vec::new();
    for part in value.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("相对路径包含非法段".into());
        }
        parts.push(safe_file_name(part)?);
    }
    let joined = parts.join("/");
    let path = Path::new(&joined);
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err("相对路径包含非法段".into());
    }
    Ok(joined)
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn receive_destination(root: &Path, offer: &Offer) -> Result<PathBuf, String> {
    let name = safe_share_file_name(&offer.name)?;
    let relative = match offer.rel_path.as_deref() {
        Some(value) if !value.is_empty() => Some(safe_share_rel_path(value, false)?),
        _ => None,
    };
    let parent = match relative.as_deref() {
        Some(relative) => {
            let rel = Path::new(relative);
            let Some(parent) = rel.parent() else {
                return Err("目标目录非法".into());
            };
            let parent = parent.to_string_lossy().replace('\\', "/");
            ensure_share_dir(root, &parent)?
        }
        None => walk_share_path(root, "", true)?,
    };
    Ok(unique_destination(&parent, &name))
}

fn part_meta_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!(".mhft-{id}.meta"))
}

#[derive(Serialize, Deserialize)]
struct PartMeta {
    id: String,
    size: u64,
    sha256: String,
}

/// S-05：续传前校验 `.meta`；元数据缺失或与当前 offer 不一致时丢弃旧 part，避免串文件。
fn resume_offset(dir: &Path, offer: &Offer) -> u64 {
    let part = part_path(dir, &offer.id);
    let meta_path = part_meta_path(dir, &offer.id);
    let Ok(length) = std::fs::metadata(&part).map(|meta| meta.len()) else {
        return 0;
    };
    let meta = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<PartMeta>(&raw).ok());
    let matches = meta
        .map(|meta| {
            meta.id == offer.id
                && meta.size == offer.size
                && constant_time_eq(&meta.sha256, &offer.sha256.to_lowercase())
        })
        .unwrap_or(false);
    if matches && length <= offer.size {
        length
    } else {
        discard_file(&part);
        discard_file(&meta_path);
        0
    }
}

fn write_part_meta(dir: &Path, offer: &Offer) {
    let bytes = serde_json::to_vec(&PartMeta {
        id: offer.id.clone(),
        size: offer.size,
        sha256: offer.sha256.to_lowercase(),
    })
    .unwrap_or_default();
    let _ = std::fs::write(part_meta_path(dir, &offer.id), bytes);
}

/// 内部文件名/目录名（大小写不敏感比较，S-01）。同时覆盖 Windows 8.3 短名形态。
fn reserved_share_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "settings.json"
            | "history.json"
            | "daemon.json"
            | "daemon.log"
            | "daemon.log.1"
            | "daemon.lock"
            | ".sync-state.json"
    ) || lower.starts_with("settings.json.corrupt-")
        || lower.starts_with(".mhft-")
        || lower.starts_with(".upload-")
        || lower.starts_with(".browse-")
        // 8.3 短名通配：SETTIN~1.JSON / DAEMON~1.JSO 等一律拒绝
        || lower.contains('~')
}

fn has_reserved_share_component(relative: &str) -> bool {
    relative
        .replace('\\', "/")
        .split('/')
        .any(|part| !part.is_empty() && reserved_share_name(part))
}

/// 共享目录内的可写/可读文件名校验：基础白名单 + 保留名拒绝。
pub fn safe_share_file_name(name: &str) -> Result<String, String> {
    let name = safe_file_name(name)?;
    if reserved_share_name(&name) {
        return Err("文件名是内部保留名或 8.3 短名".into());
    }
    Ok(name)
}

/// 共享目录内的相对路径校验（允许为空表示根目录）：逐段校验并拒绝保留名。
pub fn safe_share_rel_path(value: &str, allow_empty: bool) -> Result<String, String> {
    if value.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err("相对路径不能为空".into())
        };
    }
    let joined = safe_rel_path(value)?;
    if has_reserved_share_component(&joined) {
        return Err("路径包含内部保留名或 8.3 短名".into());
    }
    Ok(joined)
}

fn reject_symlink(meta: &std::fs::Metadata, label: &str) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!("共享路径不得包含符号链接: {label}"));
    }
    Ok(())
}

/// 逐段解析根目录内路径（S-03）：不跟随符号链接，逐段 canonicalize 并检查仍在根内。
/// `create = true` 时按段创建缺失目录（不使用 `create_dir_all`）。
/// `protect` 为 true 时套用共享目录的保留名/内部文件规则（用于内置共享目录）。
fn walk_root_path(
    root: &Path,
    relative: &str,
    create: bool,
    protect: bool,
) -> Result<PathBuf, String> {
    let safe = if relative.is_empty() {
        String::new()
    } else if protect {
        safe_share_rel_path(relative, true)?
    } else {
        safe_rel_path(relative)?
    };
    let root_canon = std::fs::canonicalize(root).map_err(|e| format!("目录不可用: {e}"))?;
    let mut current = root_canon.clone();
    for segment in safe.split('/').filter(|part| !part.is_empty()) {
        if is_temp_artifact(segment) {
            return Err("路径包含内部临时文件".into());
        }
        let next = current.join(segment);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                reject_symlink(&meta, segment)?;
                if create && !meta.is_dir() {
                    return Err(format!("路径不是目录: {segment}"));
                }
                let resolved =
                    std::fs::canonicalize(&next).map_err(|e| format!("路径不可用: {e}"))?;
                if !resolved.starts_with(&root_canon) {
                    return Err("路径超出授权根目录".into());
                }
                current = resolved;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Err("路径不存在或不可读".into());
                }
                std::fs::create_dir(&next).map_err(|e| format!("创建子目录失败: {e}"))?;
                let meta =
                    std::fs::symlink_metadata(&next).map_err(|e| format!("子目录不可用: {e}"))?;
                reject_symlink(&meta, segment)?;
                if !meta.is_dir() {
                    return Err("路径不是目录".into());
                }
                let resolved =
                    std::fs::canonicalize(&next).map_err(|e| format!("子目录不可用: {e}"))?;
                if !resolved.starts_with(&root_canon) {
                    return Err("路径超出授权根目录".into());
                }
                current = resolved;
            }
            Err(error) => return Err(format!("读取路径失败: {error}")),
        }
    }
    // S-01：canonicalize 之后再按解析后的相对路径做一次保留名检查，防止短名/大小写绕过。
    if protect && current != root_canon {
        let resolved_relative = relative_to(&root_canon, &current)?;
        if has_reserved_share_component(&resolved_relative) {
            return Err("路径是内部保留路径".into());
        }
    }
    Ok(current)
}

fn walk_share_path(root: &Path, relative: &str, create: bool) -> Result<PathBuf, String> {
    walk_root_path(root, relative, create, true)
}

fn is_temp_artifact(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".mhft-") || lower.starts_with(".upload-") || lower.starts_with(".browse-")
}

fn ensure_share_dir(root: &Path, relative: &str) -> Result<PathBuf, String> {
    walk_share_path(root, relative, true)
}

fn relative_to(root: &Path, path: &Path) -> Result<String, String> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| "路径超出共享目录".to_string())?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(value) => parts.push(value.to_string_lossy().to_string()),
            _ => return Err("路径包含非法段".into()),
        }
    }
    if parts.is_empty() {
        return Err("路径为空".into());
    }
    Ok(parts.join("/"))
}

fn part_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!(".mhft-{id}.part"))
}

/// 显式关闭 `tokio::fs::File`。在 Windows 上直接 `drop` 可能推迟到底层阻塞任务
/// 回收句柄，导致紧随其后的 `remove_file` 只是 delete-pending（路径仍可见）、
/// `rename` 报占用；`into_std()` 会等待在途操作并拿回 `std::fs::File`，同步 drop 即关闭。
async fn close_file(file: File) {
    let std_file = file.into_std().await;
    drop(std_file);
}

/// 删除续传临时文件；Windows 上刚关闭的文件句柄/杀毒扫描可能短暂占用（delete-pending），
/// 重试等待路径真正消失；若系统返回成功但路径仍可见（异常文件系统过滤驱动），改名挪走
/// 以保证原路径不再被当成可续传的残片，再尽力清理。
async fn remove_part_with_retry(path: &Path) {
    for attempt in 0..20 {
        match fs::remove_file(path).await {
            Ok(()) => {
                for _ in 0..40 {
                    if !path.exists() {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                let aside = path.with_file_name(format!(".mhft-deleted-{}.part", random_hex(8)));
                if fs::rename(path, &aside).await.is_ok() {
                    let _ = fs::remove_file(&aside).await;
                }
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 19 => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            Err(_) => return,
        }
    }
}

fn suffixed_name(name: &str, index: u64) -> String {
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str());
    let suffix = format!(" ({index})");
    let budget = 200usize.saturating_sub(suffix.len() + ext.map(|e| e.len() + 1).unwrap_or(0));
    let mut stem_chars: String = stem.chars().take(budget.max(1)).collect();
    while stem_chars.len() > budget.max(1) {
        stem_chars.pop();
    }
    match ext {
        Some(ext) => format!("{stem_chars}{suffix}.{ext}"),
        None => format!("{stem_chars}{suffix}"),
    }
}

fn unique_destination(dir: &Path, name: &str) -> PathBuf {
    let initial = dir.join(name);
    if !initial.exists() {
        return initial;
    }
    for index in 1..1000 {
        let candidate = dir.join(suffixed_name(name, index));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{}-{}", suffixed_name(name, 0), random_hex(8)))
}

/// S-02：原子无覆盖落盘。先用 `hard_link` 把已校验的临时文件链接到不存在的目标名
/// （目标已存在时原子失败，不覆盖竞态出现的同名文件），再移除临时文件。
fn persist_unique(part: &Path, dir: &Path, name: &str) -> Result<PathBuf, String> {
    for index in 0..2000u64 {
        let candidate_name = if index == 0 {
            name.to_string()
        } else {
            suffixed_name(name, index)
        };
        let candidate = dir.join(&candidate_name);
        match std::fs::hard_link(part, &candidate) {
            Ok(()) => {
                discard_file(part);
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                // 某些文件系统不支持硬链接：仅在目标不存在时退回 rename。
                if candidate.exists() {
                    continue;
                }
                std::fs::rename(part, &candidate).map_err(|e| format!("保存文件失败: {e}"))?;
                return Ok(candidate);
            }
        }
    }
    Err("无法生成唯一的目标文件名".into())
}

/// Phase 3：流式校验的续传前缀哈希状态，仅读取前 `offset` 字节。
async fn hash_file_prefix(path: &Path, offset: u64) -> Result<Sha256, String> {
    if offset == 0 {
        return Ok(Sha256::new());
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut remaining = offset;
        let mut buf = vec![0u8; COPY_BUFFER];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want]).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("续传文件比记录的前缀短".into());
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        Ok(hasher)
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn hash_file(path: &Path) -> Result<String, String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(format!("{:x}", hasher.finalize()))
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn write_json(stream: &mut TcpStream, value: &impl Serialize) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_CONTROL_BYTES {
        return Err("控制消息过大".into());
    }
    // Phase 3：MAGIC + 长度 + JSON 合并成单次 write_all，减少控制帧小包。
    let mut frame = Vec::with_capacity(8 + bytes.len());
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&bytes);
    stream.write_all(&frame).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_json<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T, String> {
    read_json_timeout(stream, HANDSHAKE_TIMEOUT).await
}

async fn read_json_timeout<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
    limit: Duration,
) -> Result<T, String> {
    let mut magic = [0u8; 4];
    timeout(limit, stream.read_exact(&mut magic))
        .await
        .map_err(|_| "控制消息读取超时".to_string())?
        .map_err(|e| e.to_string())?;
    if &magic != MAGIC {
        return Err("协议魔数不匹配".into());
    }
    let mut len = [0u8; 4];
    timeout(limit, stream.read_exact(&mut len))
        .await
        .map_err(|_| "控制消息读取超时".to_string())?
        .map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_CONTROL_BYTES {
        return Err("控制消息长度非法".into());
    }
    let mut buf = vec![0u8; len];
    timeout(limit, stream.read_exact(&mut buf))
        .await
        .map_err(|_| "控制消息读取超时".to_string())?
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| format!("控制消息 JSON 非法: {e}"))
}
fn format_addr(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

pub async fn start_listener(state: Arc<AppState>, ip: &str, port: u16) -> Result<String, String> {
    let addr = format_addr(ip, port);
    if ip.trim().is_empty() {
        return Err("监听 IP 不能为空".into());
    }
    // A-12：先绑定新 listener 成功后再替换旧 listener；失败时保留旧监听。
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("监听 {addr} 失败: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("读取监听地址失败: {e}"))?;
    let bind = local.to_string();
    let task = tokio::spawn(accept_loop(state.clone(), listener));
    let previous = if let Ok(mut guard) = state.listener.lock() {
        guard.replace(ListenerState {
            bind: bind.clone(),
            abort: task.abort_handle(),
        })
    } else {
        task.abort();
        return Err("监听状态锁失败".into());
    };
    if let Some(previous) = previous {
        previous.abort.abort();
    }
    log_event(&state.download_dir, &format!("listener bound on {bind}"));
    Ok(bind)
}

pub fn stop_listener(state: &Arc<AppState>) {
    let stopped = if let Ok(mut guard) = state.listener.lock() {
        guard.take().map(|listener| {
            listener.abort.abort();
            listener.bind
        })
    } else {
        None
    };
    if let Some(bind) = stopped {
        log_event(&state.download_dir, &format!("listener stopped ({bind})"));
    }
    if let Ok(mut guard) = state.incoming.lock() {
        for mut entry in guard.drain(..) {
            if let Some(decision) = entry.decision.take() {
                let _ = decision.send(false);
            }
        }
    }
}

async fn accept_loop(state: Arc<AppState>, listener: TcpListener) {
    while let Ok((stream, peer)) = listener.accept().await {
        let Some(guard) = state.acquire_connection(peer.ip()) else {
            log_event(
                &state.download_dir,
                "connection limit reached; dropped incoming",
            );
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let state = state.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let _ = handle_receiver_conn(state, stream, peer).await;
        });
    }
}

fn remove_incoming(state: &Arc<AppState>, id: &str) {
    if let Ok(mut guard) = state.incoming.lock() {
        guard.retain(|entry| entry.id != id);
    }
}

async fn handle_receiver_conn(
    state: Arc<AppState>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let frame: Value = match read_json(&mut stream).await {
        Ok(frame) => frame,
        Err(error) => {
            let _ = write_json(
                &mut stream,
                &Decision {
                    accept: false,
                    offset: 0,
                    reason: Some(error),
                },
            )
            .await;
            return Err("读取 offer 失败".into());
        }
    };
    if frame.get("type").and_then(Value::as_str).is_some() {
        return handle_browse_conn(state, stream, frame, &peer.ip().to_string()).await;
    }
    let offer: Offer = match serde_json::from_value(frame) {
        Ok(offer) => offer,
        Err(error) => {
            let _ = write_json(
                &mut stream,
                &Decision {
                    accept: false,
                    offset: 0,
                    reason: Some(format!("offer 字段非法: {error}")),
                },
            )
            .await;
            return Err("offer 字段非法".into());
        }
    };

    let validation = validate_offer(&offer);
    if let Err(reason) = validation {
        let _ = write_json(
            &mut stream,
            &Decision {
                accept: false,
                offset: 0,
                reason: Some(reason.clone()),
            },
        )
        .await;
        state.push_history(HistoryEntry {
            id: offer.id,
            direction: "receive".into(),
            peer: peer.to_string(),
            name: offer.name,
            size: offer.size,
            sha256: offer.sha256,
            status: "rejected".into(),
            error: Some(reason),
            at_ms: now_ms(),
            path: None,
        });
        return Ok(());
    }

    if let Some(done) = state.completed_lookup(&offer.id, offer.size, &offer.sha256) {
        // S-05：同一 offer.id 已完成但发送端没收到结果而重试时，直接返回已有结果，不重复落盘。
        let _ = done.path;
        let _ = write_json(
            &mut stream,
            &Decision {
                accept: true,
                offset: offer.size,
                reason: Some("duplicate_completed".into()),
            },
        )
        .await;
        let _ = write_json(
            &mut stream,
            &TransferResult {
                ok: true,
                error: None,
                sha256: Some(done.sha256),
            },
        )
        .await;
        return Ok(());
    }
    let Some(_active) = state.acquire_active_id(&offer.id) else {
        let reason = "同一传输 ID 正在处理中，已拒绝并发连接".to_string();
        let _ = write_json(
            &mut stream,
            &Decision {
                accept: false,
                offset: 0,
                reason: Some(reason.clone()),
            },
        )
        .await;
        return Ok(());
    };
    let part = part_path(&state.download_dir, &offer.id);
    let part_meta = part_meta_path(&state.download_dir, &offer.id);
    let offset = resume_offset(&state.download_dir, &offer);

    let accepted = match state.auto_accept_mode() {
        // 官方内置插件默认信任已通过 MobiHop 组网密钥认证的网内设备。
        AutoAcceptMode::All | AutoAcceptMode::Pair => true,
        AutoAcceptMode::Off => {
            let queued = state.incoming.lock().map(|guard| guard.len()).unwrap_or(0);
            if queued >= MAX_INCOMING {
                let reason = "待接收队列已满，请稍后重试".to_string();
                let _ = write_json(
                    &mut stream,
                    &Decision {
                        accept: false,
                        offset: 0,
                        reason: Some(reason.clone()),
                    },
                )
                .await;
                state.push_history(HistoryEntry {
                    id: offer.id,
                    direction: "receive".into(),
                    peer: peer.to_string(),
                    name: offer.name,
                    size: offer.size,
                    sha256: offer.sha256,
                    status: "rejected".into(),
                    error: Some(reason),
                    at_ms: now_ms(),
                    path: None,
                });
                return Ok(());
            }
            let (tx, rx) = oneshot::channel();
            if let Ok(mut guard) = state.incoming.lock() {
                guard.push(IncomingEntry {
                    id: offer.id.clone(),
                    name: offer.name.clone(),
                    size: offer.size,
                    sha256: offer.sha256.clone(),
                    peer: peer.to_string(),
                    created_at_ms: now_ms(),
                    decision: Some(tx),
                });
            }
            match timeout(DECISION_TIMEOUT, rx).await {
                Ok(Ok(value)) => value,
                _ => {
                    remove_incoming(&state, &offer.id);
                    false
                }
            }
        }
    };

    if !accepted {
        let _ = write_json(
            &mut stream,
            &Decision {
                accept: false,
                offset: 0,
                reason: Some("接收方已拒绝或超时".into()),
            },
        )
        .await;
        state.push_history(HistoryEntry {
            id: offer.id,
            direction: "receive".into(),
            peer: peer.to_string(),
            name: offer.name,
            size: offer.size,
            sha256: offer.sha256,
            status: "rejected".into(),
            error: Some("接收方拒绝或超时".into()),
            at_ms: now_ms(),
            path: None,
        });
        return Ok(());
    }

    if let Err(error) = write_json(
        &mut stream,
        &Decision {
            accept: true,
            offset,
            reason: None,
        },
    )
    .await
    {
        return Err(format!("写入接收决定失败: {error}"));
    }
    write_part_meta(&state.download_dir, &offer);

    let mut file = match OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&part)
        .await
    {
        Ok(file) => file,
        Err(error) => {
            let _ = write_json(
                &mut stream,
                &TransferResult {
                    ok: false,
                    error: Some(format!("无法创建接收文件: {error}")),
                    sha256: None,
                },
            )
            .await;
            return Err(error.to_string());
        }
    };
    if let Err(error) = file.set_len(offset).await {
        let _ = write_json(
            &mut stream,
            &TransferResult {
                ok: false,
                error: Some(format!("无法截断续传文件: {error}")),
                sha256: None,
            },
        )
        .await;
        return Err(error.to_string());
    }
    if let Err(error) = file.seek(std::io::SeekFrom::Start(offset)).await {
        let _ = write_json(
            &mut stream,
            &TransferResult {
                ok: false,
                error: Some(format!("无法定位续传文件: {error}")),
                sha256: None,
            },
        )
        .await;
        return Err(error.to_string());
    }

    let mut remaining = offer.size - offset;
    let mut buf = vec![0u8; COPY_BUFFER];
    let mut hasher = match hash_file_prefix(&part, offset).await {
        Ok(hasher) => hasher,
        Err(error) => {
            let _ = write_json(
                &mut stream,
                &TransferResult {
                    ok: false,
                    error: Some(format!("读取续传前缀失败: {error}")),
                    sha256: None,
                },
            )
            .await;
            return Err(error);
        }
    };
    while remaining > 0 {
        let n = match timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let _ = file.flush().await;
                let _ = write_json(
                    &mut stream,
                    &TransferResult {
                        ok: false,
                        error: Some("发送端提前断开".into()),
                        sha256: None,
                    },
                )
                .await;
                return Err("发送端提前断开".into());
            }
            Ok(Ok(n)) => n,
            Ok(Err(error)) => return Err(error.to_string()),
            Err(_) => return Err("接收数据超时".into()),
        };
        let take = n.min(remaining as usize);
        if let Err(error) = file.write_all(&buf[..take]).await {
            return Err(error.to_string());
        }
        hasher.update(&buf[..take]);
        state
            .bytes_received
            .fetch_add(take as u64, std::sync::atomic::Ordering::Relaxed);
        remaining -= take as u64;
    }
    if let Err(error) = file.flush().await {
        return Err(error.to_string());
    }
    close_file(file).await;

    let actual_hash = format!("{:x}", hasher.finalize());
    if actual_hash != offer.sha256.to_lowercase() {
        state
            .transfers_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        remove_part_with_retry(&part).await;
        discard_file(&part_meta);
        let error = "SHA-256 校验失败，已删除未完成文件".to_string();
        let _ = write_json(
            &mut stream,
            &TransferResult {
                ok: false,
                error: Some(error.clone()),
                sha256: Some(actual_hash),
            },
        )
        .await;
        state.push_history(HistoryEntry {
            id: offer.id,
            direction: "receive".into(),
            peer: peer.to_string(),
            name: offer.name,
            size: offer.size,
            sha256: offer.sha256,
            status: "failed".into(),
            error: Some(error),
            at_ms: now_ms(),
            path: None,
        });
        return Ok(());
    }

    let destination = match receive_destination(&state.download_dir, &offer) {
        Ok(path) => path,
        Err(error) => {
            let _ = write_json(
                &mut stream,
                &TransferResult {
                    ok: false,
                    error: Some(error.clone()),
                    sha256: Some(actual_hash.clone()),
                },
            )
            .await;
            remove_part_with_retry(&part).await;
            discard_file(&part_meta);
            return Err(error);
        }
    };
    let part_for_persist = part.clone();
    let dir_for_persist = state.download_dir.clone();
    let name_for_persist = offer.name.clone();
    let persisted = tokio::task::spawn_blocking(move || {
        let parent = destination
            .parent()
            .map(|path| path.to_path_buf())
            .unwrap_or_else(|| dir_for_persist.clone());
        // destination 已由 receive_destination 计算；按其目录 + 文件名落盘。
        let file_name = destination
            .file_name()
            .and_then(|value| value.to_str())
            .map(str::to_string)
            .unwrap_or(name_for_persist);
        persist_unique(&part_for_persist, &parent, &file_name)
    })
    .await
    .map_err(|e| e.to_string())?;
    let destination = match persisted {
        Ok(path) => path,
        Err(error) => {
            discard_file(&part_meta);
            let _ = write_json(
                &mut stream,
                &TransferResult {
                    ok: false,
                    error: Some(error.clone()),
                    sha256: Some(actual_hash),
                },
            )
            .await;
            return Err(error);
        }
    };
    discard_file(&part_meta);
    let _ = write_json(
        &mut stream,
        &TransferResult {
            ok: true,
            error: None,
            sha256: Some(actual_hash.clone()),
        },
    )
    .await;
    state.completed_record(&offer.id, offer.size, &actual_hash, &destination);
    state
        .transfers_ok
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log_event(
        &state.download_dir,
        &format!(
            "received {} ({} bytes) sha256={}...",
            offer.name,
            offer.size,
            &actual_hash[..12.min(actual_hash.len())]
        ),
    );
    state.push_history(HistoryEntry {
        id: offer.id,
        direction: "receive".into(),
        peer: peer.to_string(),
        name: offer.name.clone(),
        size: offer.size,
        sha256: actual_hash,
        status: "completed".into(),
        error: None,
        at_ms: now_ms(),
        path: Some(destination.to_string_lossy().to_string()),
    });
    Ok(())
}

fn validate_offer(offer: &Offer) -> Result<(), String> {
    if !is_hex(&offer.id, 32) {
        return Err("传输 ID 非法".into());
    }
    safe_share_file_name(&offer.name)?;
    if offer.size > MAX_FILE_SIZE {
        return Err(format!(
            "文件超过 {} GiB 上限",
            MAX_FILE_SIZE / 1024 / 1024 / 1024
        ));
    }
    if !is_hex(&offer.sha256, 64) {
        return Err("SHA-256 非法".into());
    }
    if let Some(relative) = offer.rel_path.as_deref() {
        if !relative.is_empty() {
            safe_share_rel_path(relative, false)?;
        }
    }
    Ok(())
}

pub async fn send_file(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    path: &Path,
    display_name: &str,
) -> Result<HistoryEntry, String> {
    send_file_relative(state, peer_ip, peer_port, path, display_name, None).await
}

/// Phase 3：/api/send 与浏览拉取/推送使用的进度/取消回调句柄。
#[derive(Clone)]
struct ProgressSink {
    state: Arc<AppState>,
    task_id: String,
}

impl ProgressSink {
    fn check(&self) -> Result<(), String> {
        if self.state.task_cancelled(&self.task_id) {
            Err("任务已取消".into())
        } else {
            Ok(())
        }
    }

    fn advance(&self, delta: u64) -> Result<(), String> {
        self.check()?;
        self.state.update_task_progress(&self.task_id, delta);
        Ok(())
    }
}

impl AppState {
    fn update_task_size_reset(&self, id: &str, size: u64) {
        if let Ok(mut tasks) = self.tasks.lock() {
            if let Some(task) = tasks.iter_mut().find(|task| task.id == id) {
                task.size = size;
                task.transferred = 0;
                task.updated_ms = now_ms();
            }
        }
    }

    fn finish_task_from_error(&self, id: &str, error: &str) {
        let status = if error.contains("已取消") {
            "cancelled"
        } else {
            "failed"
        };
        self.finish_task(id, status, Some(error.to_string()));
    }
}

pub async fn send_file_relative(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    path: &Path,
    display_name: &str,
    rel_path: Option<&str>,
) -> Result<HistoryEntry, String> {
    send_file_relative_core(
        state,
        peer_ip,
        peer_port,
        path,
        display_name,
        rel_path,
        None,
        None,
    )
    .await
}

/// 同步/API 可传入已计算的 SHA-256 与大小，避免同一文件重复整文件哈希。
#[allow(clippy::too_many_arguments)]
async fn send_file_relative_prehashed(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    path: &Path,
    display_name: &str,
    rel_path: Option<&str>,
    size: u64,
    hash: String,
    progress: Option<ProgressSink>,
) -> Result<HistoryEntry, String> {
    send_file_relative_core(
        state,
        peer_ip,
        peer_port,
        path,
        display_name,
        rel_path,
        Some((size, hash)),
        progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_file_relative_core(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    path: &Path,
    display_name: &str,
    rel_path: Option<&str>,
    prehashed: Option<(u64, String)>,
    progress: Option<ProgressSink>,
) -> Result<HistoryEntry, String> {
    let name = safe_share_file_name(display_name)?;
    let rel_path = rel_path.map(safe_rel_path).transpose()?;
    let meta = fs::metadata(path)
        .await
        .map_err(|e| format!("读取待发送文件失败: {e}"))?;
    if !meta.is_file() {
        return Err("只能发送普通文件".into());
    }
    if meta.len() > MAX_FILE_SIZE {
        return Err(format!(
            "文件超过 {} GiB 上限",
            MAX_FILE_SIZE / 1024 / 1024 / 1024
        ));
    }
    let (size, hash) = match prehashed {
        Some((size, hash)) => (size, hash),
        None => (meta.len(), hash_file(path).await?),
    };
    let id = random_hex(16);
    let peer = format_addr(peer_ip, peer_port);
    let mut entry = HistoryEntry {
        id: id.clone(),
        direction: "send".into(),
        peer: peer.clone(),
        name: name.clone(),
        size,
        sha256: hash.clone(),
        status: "failed".into(),
        error: None,
        at_ms: now_ms(),
        path: None,
    };

    let result = send_file_inner(
        state,
        &id,
        &name,
        size,
        &hash,
        &peer,
        path,
        SendMeta {
            rel_path: rel_path.as_deref(),
        },
        progress.as_ref(),
    )
    .await;
    match result {
        Ok((_offset, _actual_hash)) => {
            entry.status = "completed".into();
            entry.error = None;
            entry.path = Some(path.to_string_lossy().to_string());
            state
                .bytes_sent
                .fetch_add(size, std::sync::atomic::Ordering::Relaxed);
            state
                .transfers_ok
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.push_history(entry.clone());
            Ok(entry)
        }
        Err(error) => {
            state
                .transfers_failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            entry.error = Some(error.clone());
            state.push_history(entry);
            Err(error)
        }
    }
}

struct SendFailure {
    message: String,
    retryable: bool,
}

impl SendFailure {
    fn retry(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }

    fn fatal(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
}

#[derive(Clone, Copy)]
struct SendMeta<'a> {
    rel_path: Option<&'a str>,
}

#[allow(clippy::too_many_arguments)]
async fn send_file_inner(
    state: &Arc<AppState>,
    id: &str,
    name: &str,
    size: u64,
    hash: &str,
    peer: &str,
    path: &Path,
    meta: SendMeta<'_>,
    progress: Option<&ProgressSink>,
) -> Result<(u64, String), String> {
    let mut last_error = String::new();
    for attempt in 0..3 {
        match send_file_attempt(id, name, size, hash, peer, path, meta, progress).await {
            Ok(result) => return Ok(result),
            Err(error) if error.retryable && attempt < 2 => {
                last_error = error.message;
                state
                    .retries
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(error) => return Err(error.message),
        }
    }
    Err(format!("{last_error}（已重试 3 次）"))
}

#[allow(clippy::too_many_arguments)]
async fn send_file_attempt(
    id: &str,
    name: &str,
    size: u64,
    hash: &str,
    peer: &str,
    path: &Path,
    meta: SendMeta<'_>,
    progress: Option<&ProgressSink>,
) -> Result<(u64, String), SendFailure> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(peer))
        .await
        .map_err(|_| SendFailure::retry(format!("连接 {peer} 超时")))?
        .map_err(|e| SendFailure::retry(format!("连接 {peer} 失败: {e}")))?;
    let _ = stream.set_nodelay(true);
    let offer = Offer {
        id: id.to_string(),
        name: name.to_string(),
        size,
        sha256: hash.to_string(),
        rel_path: meta.rel_path.map(str::to_string),
    };
    write_json(&mut stream, &offer)
        .await
        .map_err(SendFailure::retry)?;
    let decision: Decision = read_json_timeout(&mut stream, DECISION_TIMEOUT)
        .await
        .map_err(|error| SendFailure::fatal(format!("等待接收方决定失败: {error}")))?;
    if !decision.accept {
        return Err(SendFailure::fatal(
            decision.reason.unwrap_or_else(|| "接收方拒绝".into()),
        ));
    }
    if decision.offset > size {
        return Err(SendFailure::fatal("接收方返回的续传 offset 超过文件大小"));
    }

    let mut file = File::open(path)
        .await
        .map_err(|e| SendFailure::fatal(format!("打开待发送文件失败: {e}")))?;
    file.seek(std::io::SeekFrom::Start(decision.offset))
        .await
        .map_err(|e| SendFailure::fatal(format!("定位待发送文件失败: {e}")))?;
    let mut remaining = size - decision.offset;
    let mut buf = vec![0u8; COPY_BUFFER];
    while remaining > 0 {
        if let Some(sink) = progress {
            sink.check().map_err(SendFailure::fatal)?;
        }
        let want = (remaining as usize).min(COPY_BUFFER);
        let n = file
            .read(&mut buf[..want])
            .await
            .map_err(|e| SendFailure::fatal(format!("读取待发送文件失败: {e}")))?;
        if n == 0 {
            return Err(SendFailure::fatal("待发送文件在传输中被截断"));
        }
        timeout(IO_TIMEOUT, stream.write_all(&buf[..n]))
            .await
            .map_err(|_| SendFailure::retry("发送数据超时"))?
            .map_err(|e| SendFailure::retry(format!("发送数据失败: {e}")))?;
        if let Some(sink) = progress {
            sink.advance(n as u64).map_err(SendFailure::fatal)?;
        }
        remaining -= n as u64;
    }
    stream
        .flush()
        .await
        .map_err(|e| SendFailure::fatal(format!("刷新发送缓冲失败: {e}")))?;
    let _ = stream.shutdown().await;
    let result: TransferResult = read_json_timeout(&mut stream, RESULT_TIMEOUT)
        .await
        .map_err(|error| SendFailure::fatal(format!("等待接收方校验结果失败: {error}")))?;
    if !result.ok {
        return Err(SendFailure::fatal(
            result.error.unwrap_or_else(|| "接收方校验失败".into()),
        ));
    }
    let Some(actual) = result.sha256 else {
        return Err(SendFailure::fatal("接收方未返回 SHA-256"));
    };
    if actual.to_lowercase() != hash.to_lowercase() {
        return Err(SendFailure::fatal("接收方校验和与发送端不一致"));
    }
    Ok((decision.offset, hash.to_string()))
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncFile {
    pub relative: String,
    pub path: PathBuf,
    pub size: u64,
    pub fingerprint: String,
}

fn collect_sync_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<SyncFile>,
    skipped: &mut usize,
) -> Result<(), String> {
    if out.len() >= 2000 {
        return Ok(());
    }
    let read_dir = std::fs::read_dir(dir).map_err(|e| format!("读取同步目录失败: {e}"))?;
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // Phase 3：跳过内部文件与不可传输文件名（大小写不敏感），逐项计数不阻塞其他文件。
        if reserved_share_name(&name) || safe_share_file_name(&name).is_err() {
            *skipped += 1;
            continue;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            *skipped += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            *skipped += 1;
            continue;
        }
        if meta.is_dir() {
            if let Err(error) = collect_sync_files(root, &path, out, skipped) {
                eprintln!("sync scan skipped dir {}: {error}", path.display());
                *skipped += 1;
            }
        } else if meta.is_file() && meta.len() <= MAX_FILE_SIZE {
            let relative = relative_to(root, &path)?;
            if safe_share_rel_path(&relative, false).is_err() {
                *skipped += 1;
                continue;
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
                .map(|value| value.as_millis() as u64)
                .unwrap_or(0);
            out.push(SyncFile {
                relative,
                path,
                size: meta.len(),
                fingerprint: format!("{}-{modified}", meta.len()),
            });
        }
        if out.len() >= 2000 {
            break;
        }
    }
    Ok(())
}

fn scan_sync_files_detail(root: &Path) -> Result<(Vec<SyncFile>, usize), String> {
    if !root.is_absolute() || !root.is_dir() {
        return Err("同步源目录必须是已存在的绝对目录".into());
    }
    let mut files = Vec::new();
    let mut skipped = 0usize;
    collect_sync_files(root, root, &mut files, &mut skipped)?;
    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok((files, skipped))
}

pub fn scan_sync_files(root: &Path) -> Result<Vec<SyncFile>, String> {
    scan_sync_files_detail(root).map(|(files, _)| files)
}

fn load_sync_state(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_sync_state(path: &Path, state: &BTreeMap<String, String>) {
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = write_atomic(path, &bytes);
    }
}

struct SyncRun {
    sent: usize,
    skipped: usize,
    failed: usize,
    errors: Vec<String>,
}

async fn sync_once_detailed(state: &Arc<AppState>) -> Result<SyncRun, String> {
    let sync = state.sync_settings();
    if !sync.enabled {
        return Ok(SyncRun {
            sent: 0,
            skipped: 0,
            failed: 0,
            errors: Vec::new(),
        });
    }
    let folder = PathBuf::from(&sync.folder);
    let (files, skipped) = tokio::task::spawn_blocking(move || scan_sync_files_detail(&folder))
        .await
        .map_err(|e| e.to_string())??;
    let state_path = state.download_dir.join(".sync-state.json");
    let state_path_load = state_path.clone();
    let mut known = tokio::task::spawn_blocking(move || load_sync_state(&state_path_load))
        .await
        .map_err(|e| e.to_string())?;
    let mut run = SyncRun {
        sent: 0,
        skipped,
        failed: 0,
        errors: Vec::new(),
    };
    for file in files {
        if known.get(&file.relative) == Some(&file.fingerprint) {
            continue;
        }
        let name = match file
            .path
            .file_name()
            .and_then(|value| value.to_str())
            .map(safe_share_file_name)
            .transpose()
        {
            Ok(Some(name)) => name,
            _ => {
                run.skipped += 1;
                continue;
            }
        };
        let hash = match state.sync_hash_for(&file.relative, &file.fingerprint) {
            Some(hash) => hash,
            None => match hash_file(&file.path).await {
                Ok(hash) => {
                    state.cache_sync_hash(&file.relative, &file.fingerprint, &hash);
                    hash
                }
                Err(error) => {
                    run.failed += 1;
                    run.errors.push(format!("{}: {error}", file.relative));
                    continue;
                }
            },
        };
        match send_file_relative_prehashed(
            state,
            &sync.peer_ip,
            sync.peer_port,
            &file.path,
            &name,
            Some(&file.relative),
            file.size,
            hash,
            None,
        )
        .await
        {
            Ok(_) => {
                known.insert(file.relative.clone(), file.fingerprint.clone());
                let path_for_save = state_path.clone();
                let known_for_save = known.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    save_sync_state(&path_for_save, &known_for_save);
                })
                .await;
                run.sent += 1;
            }
            Err(error) => {
                // 逐文件错误隔离：一个文件失败不影响后续文件。
                run.failed += 1;
                run.errors.push(format!("{}: {error}", file.relative));
            }
        }
    }
    Ok(run)
}

pub async fn sync_once(state: &Arc<AppState>) -> Result<usize, String> {
    sync_once_detailed(state).await.map(|run| run.sent)
}

pub fn spawn_sync_worker(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            let settings = state.sync_settings();
            if settings.enabled {
                let busy = state
                    .sync_running
                    .lock()
                    .map(|mut guard| {
                        if *guard {
                            true
                        } else {
                            *guard = true;
                            false
                        }
                    })
                    .unwrap_or(true);
                if !busy {
                    match sync_once_detailed(&state).await {
                        Ok(run) => {
                            let error = if run.errors.is_empty() {
                                None
                            } else {
                                Some(run.errors.join("; "))
                            };
                            state.record_sync_detail(run.sent, run.skipped, run.failed, error);
                        }
                        Err(error) => {
                            eprintln!("sync failed: {error}");
                            state.record_sync_detail(0, 0, 0, Some(error));
                        }
                    }
                    if let Ok(mut guard) = state.sync_running.lock() {
                        *guard = false;
                    }
                }
            }
            let wait = if settings.enabled {
                Duration::from_secs(settings.interval_secs.clamp(2, 3600))
            } else {
                Duration::from_secs(60)
            };
            // Phase 3：配置保存/立即同步请求用 Notify 唤醒，无需等待完整间隔。
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = state.sync_notify.notified() => {}
            }
        }
    });
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowseEntry {
    name: String,
    is_dir: bool,
    size: u64,
    modified_ms: u64,
}

fn list_root(
    root: &Path,
    relative: &str,
    offset: usize,
    limit: usize,
    protect: bool,
) -> Result<(Vec<BrowseEntry>, usize, Option<usize>), String> {
    let dir = walk_root_path(root, relative, false, protect)?;
    if !dir.is_dir() {
        return Err("不是目录".into());
    }
    let limit = if limit == 0 {
        LIST_PAGE_DEFAULT
    } else {
        limit.min(LIST_PAGE_MAX)
    };
    let offset = offset.min(1_000_000);
    let mut entries = Vec::new();
    let read_dir = std::fs::read_dir(&dir).map_err(|e| format!("读取目录失败: {e}"))?;
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_temp_artifact(&name) || (protect && reserved_share_name(&name)) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // S-09：不显示符号链接，避免泄露共享目录之外的文件名/大小。
        if file_type.is_symlink() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
            .map(|value| value.as_millis() as u64)
            .unwrap_or(0);
        entries.push(BrowseEntry {
            name,
            is_dir: meta.is_dir(),
            size: if meta.is_file() { meta.len() } else { 0 },
            modified_ms,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let total = entries.len();
    let page: Vec<BrowseEntry> = entries.into_iter().skip(offset).take(limit).collect();
    let next = offset + page.len();
    let next_offset = if next < total { Some(next) } else { None };
    Ok((page, total, next_offset))
}

#[cfg(test)]
fn list_share(
    root: &Path,
    relative: &str,
    offset: usize,
    limit: usize,
) -> Result<(Vec<BrowseEntry>, usize, Option<usize>), String> {
    list_root(root, relative, offset, limit, true)
}

// Phase 3：大目录扫描/列表放到阻塞线程池，避免卡住 tokio worker。
async fn list_share_blocking(
    root: PathBuf,
    relative: String,
    offset: usize,
    limit: usize,
    protect: bool,
) -> Result<(Vec<BrowseEntry>, usize, Option<usize>), String> {
    tokio::task::spawn_blocking(move || list_root(&root, &relative, offset, limit, protect))
        .await
        .map_err(|e| e.to_string())?
}

/// 冲突策略落盘：rename（保留副本）/ overwrite（覆盖）/ skip（跳过已存在）。
fn persist_with_policy(
    temp: &Path,
    parent: &Path,
    name: &str,
    policy: &str,
) -> Result<PathBuf, String> {
    match policy {
        "skip" => {
            if parent.join(name).exists() {
                return Err("目标已存在（冲突策略：跳过）".into());
            }
            persist_unique(temp, parent, name)
        }
        "overwrite" => {
            let destination = parent.join(name);
            if !destination.exists() {
                return std::fs::rename(temp, &destination)
                    .map(|_| destination)
                    .map_err(|e| format!("保存文件失败: {e}"));
            }
            let meta = std::fs::symlink_metadata(&destination)
                .map_err(|e| format!("读取目标失败: {e}"))?;
            reject_symlink(&meta, name)?;
            if meta.is_dir() {
                return Err("目标同名项是目录，无法覆盖".into());
            }
            let backup = parent.join(format!(".mhft-old-{}.bak", random_hex(8)));
            std::fs::rename(&destination, &backup).map_err(|e| format!("备份旧文件失败: {e}"))?;
            match std::fs::rename(temp, &destination) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&backup);
                    Ok(destination)
                }
                Err(error) => {
                    let _ = std::fs::rename(&backup, &destination);
                    Err(format!("覆盖文件失败: {error}"))
                }
            }
        }
        _ => persist_unique(temp, parent, name),
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(from).map_err(|e| format!("读取失败: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("不处理符号链接".into());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(to).map_err(|e| format!("创建目录失败: {e}"))?;
        for entry in std::fs::read_dir(from)
            .map_err(|e| format!("读取目录失败: {e}"))?
            .flatten()
        {
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else if meta.is_file() {
        std::fs::copy(from, to).map_err(|e| format!("复制失败: {e}"))?;
    }
    Ok(())
}

/// 删除不是真的抹掉：优先移动到插件数据目录下的 `.mhft-trash` 回收站。
fn move_to_trash(download_dir: &Path, source: &Path) -> Result<PathBuf, String> {
    let trash = download_dir.join(".mhft-trash");
    std::fs::create_dir_all(&trash).map_err(|e| format!("创建回收站失败: {e}"))?;
    let name = source
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("item");
    let destination = trash.join(format!("{}-{name}", now_ms()));
    if std::fs::rename(source, &destination).is_ok() {
        return Ok(destination);
    }
    // 跨盘符时 rename 会失败：复制后删除原项。
    copy_tree(source, &destination)?;
    let meta = std::fs::symlink_metadata(source).map_err(|e| format!("读取待删除项失败: {e}"))?;
    if meta.is_dir() {
        std::fs::remove_dir_all(source).map_err(|e| format!("删除目录失败: {e}"))?;
    } else {
        std::fs::remove_file(source).map_err(|e| format!("删除文件失败: {e}"))?;
    }
    Ok(destination)
}

fn root_protect(root: &AccessRoot) -> bool {
    root.id == "share"
}

async fn handle_browse_conn(
    state: Arc<AppState>,
    mut stream: TcpStream,
    frame: Value,
    peer_ip: &str,
) -> Result<(), String> {
    let kind = frame
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let root_id = frame
        .get("root")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let reject = |message: &str| serde_json::json!({ "ok": false, "error": message });
    match kind {
        "roots" => {
            if !state.peer_access_allowed(peer_ip) {
                write_json(&mut stream, &reject("对端未允许远程访问")).await?;
                return Ok(());
            }
            let settings = state.settings_snapshot();
            let roots: Vec<Value> = settings
                .roots
                .iter()
                .filter(|root| root.enabled && Path::new(&root.path).is_dir())
                .map(|root| {
                    serde_json::json!({
                        "id": root.id,
                        "name": root.name,
                        "path": root.path,
                        "read": root.read,
                        "write": root.write,
                        "delete": root.delete,
                    })
                })
                .collect();
            write_json(
                &mut stream,
                &serde_json::json!({ "ok": true, "roots": roots }),
            )
            .await?;
        }
        "list" => {
            if !state.peer_access_allowed(peer_ip) {
                write_json(&mut stream, &reject("对端未允许远程访问")).await?;
                return Ok(());
            }
            let root = match state.resolve_access_root(root_id) {
                Ok(root) => root,
                Err(error) => {
                    write_json(&mut stream, &reject(&error)).await?;
                    return Ok(());
                }
            };
            if !root.read && !root.write {
                write_json(&mut stream, &reject("该目录未授权读取")).await?;
                return Ok(());
            }
            let relative = frame
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let offset = frame.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = frame
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(LIST_PAGE_DEFAULT as u64) as usize;
            let result = list_share_blocking(
                PathBuf::from(&root.path),
                relative.to_string(),
                offset,
                limit,
                root_protect(&root),
            )
            .await;
            let payload = match result {
                Ok((entries, total, next_offset)) => serde_json::json!({
                    "ok": true,
                    "root": root.id,
                    "path": relative,
                    "entries": entries,
                    "total": total,
                    "nextOffset": next_offset
                }),
                Err(error) => serde_json::json!({ "ok": false, "error": error }),
            };
            write_json(&mut stream, &payload).await?;
        }
        "get" => {
            if !state.peer_access_allowed(peer_ip) {
                write_json(&mut stream, &reject("对端未允许远程访问")).await?;
                return Ok(());
            }
            let root = match state.resolve_access_root(root_id) {
                Ok(root) => root,
                Err(error) => {
                    write_json(&mut stream, &reject(&error)).await?;
                    return Ok(());
                }
            };
            if !root.read {
                write_json(&mut stream, &reject("该目录未授权读取")).await?;
                return Ok(());
            }
            let relative = frame
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let path =
                match walk_root_path(Path::new(&root.path), relative, false, root_protect(&root)) {
                    Ok(path) if path.is_file() => path,
                    Ok(_) => {
                        write_json(
                            &mut stream,
                            &serde_json::json!({ "ok": false, "error": "不是普通文件" }),
                        )
                        .await?;
                        return Ok(());
                    }
                    Err(error) => {
                        write_json(
                            &mut stream,
                            &serde_json::json!({ "ok": false, "error": error }),
                        )
                        .await?;
                        return Ok(());
                    }
                };
            let before = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if before.len() > MAX_FILE_SIZE {
                write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "文件超过上限" }),
                )
                .await?;
                return Ok(());
            }
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("download");
            let size = before.len();
            let modified = before.modified().ok();
            let Some(hash) = hash_file(&path).await.ok() else {
                write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "读取共享文件失败" }),
                )
                .await?;
                return Ok(());
            };
            let after = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if after.len() != size || after.modified().ok() != modified {
                write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "文件在读取期间发生变化，请重试" }),
                )
                .await?;
                return Ok(());
            }
            // S-07：get 响应头携带 SHA-256，拉取端校验后再落盘。
            write_json(
                &mut stream,
                &serde_json::json!({
                    "ok": true,
                    "size": size,
                    "name": name,
                    "sha256": hash
                }),
            )
            .await?;
            let mut file = File::open(&path)
                .await
                .map_err(|e| format!("打开共享文件失败: {e}"))?;
            let mut remaining = size;
            let mut buf = vec![0u8; COPY_BUFFER];
            while remaining > 0 {
                let want = (remaining as usize).min(COPY_BUFFER);
                let n = file
                    .read(&mut buf[..want])
                    .await
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("共享文件在发送期间被截断".into());
                }
                timeout(IO_TIMEOUT, stream.write_all(&buf[..n]))
                    .await
                    .map_err(|_| "发送浏览文件超时".to_string())?
                    .map_err(|e| e.to_string())?;
                remaining -= n as u64;
            }
            stream.flush().await.map_err(|e| e.to_string())?;
        }
        "put" => {
            if !state.peer_access_allowed(peer_ip) {
                write_json(&mut stream, &reject("对端未允许远程访问")).await?;
                return Ok(());
            }
            let root = match state.resolve_access_root(root_id) {
                Ok(root) => root,
                Err(error) => {
                    write_json(&mut stream, &reject(&error)).await?;
                    return Ok(());
                }
            };
            let allow_write = state.settings_snapshot().remote_access.allow_write;
            if !allow_write || !root.write {
                write_json(&mut stream, &reject("该目录未授权写入")).await?;
                return Ok(());
            }
            let protect = root_protect(&root);
            let name = match frame
                .get("name")
                .and_then(Value::as_str)
                .map(|raw| {
                    if protect {
                        safe_share_file_name(raw)
                    } else {
                        safe_file_name(raw)
                    }
                })
                .transpose()
            {
                Ok(Some(name)) if !is_temp_artifact(&name) => name,
                Ok(_) | Err(_) => {
                    write_json(
                        &mut stream,
                        &serde_json::json!({ "ok": false, "error": "文件名非法或为内部保留名" }),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let expected_hash = frame
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_lowercase();
            if !is_hex(&expected_hash, 64) {
                write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "缺少或非法的 sha256 校验值" }),
                )
                .await?;
                return Ok(());
            }
            let relative_dir = frame.get("dir").and_then(Value::as_str).unwrap_or_default();
            if protect
                && !relative_dir.is_empty()
                && safe_share_rel_path(relative_dir, true).is_err()
            {
                write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "目标目录非法或包含内部保留名" }),
                )
                .await?;
                return Ok(());
            }
            let parent = match walk_root_path(Path::new(&root.path), relative_dir, true, protect) {
                Ok(parent) => parent,
                Err(error) => {
                    write_json(
                        &mut stream,
                        &serde_json::json!({ "ok": false, "error": error }),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let size = frame.get("size").and_then(Value::as_u64).unwrap_or(0);
            if size > MAX_FILE_SIZE {
                let _ = write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "文件超过上限" }),
                )
                .await;
                return Ok(());
            }
            let temp_path = parent.join(format!(".upload-{}.part", random_hex(8)));
            let temp_guard = TempPart::new(temp_path.clone());
            let mut file: File = match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temp_path)
                .await
            {
                Ok(file) => file,
                Err(error) => {
                    let _ = write_json(
                        &mut stream,
                        &serde_json::json!({ "ok": false, "error": format!("创建文件失败: {error}") }),
                    )
                    .await;
                    return Ok(());
                }
            };
            write_json(&mut stream, &serde_json::json!({ "ok": true, "offset": 0 })).await?;
            let mut remaining = size;
            let mut buf = vec![0u8; COPY_BUFFER];
            let mut hasher = Sha256::new();
            let mut receive_error: Option<String> = None;
            while remaining > 0 {
                match timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        receive_error = Some("浏览上传提前断开".into());
                        break;
                    }
                    Ok(Ok(n)) => {
                        let take = n.min(remaining as usize);
                        if let Err(error) = file.write_all(&buf[..take]).await {
                            receive_error = Some(format!("写入上传文件失败: {error}"));
                            break;
                        }
                        hasher.update(&buf[..take]);
                        remaining -= take as u64;
                    }
                    Ok(Err(error)) => {
                        receive_error = Some(format!("读取上传数据失败: {error}"));
                        break;
                    }
                    Err(_) => {
                        receive_error = Some("浏览上传超时".into());
                        break;
                    }
                }
            }
            if let Some(error) = receive_error {
                let _ = file.flush().await;
                close_file(file).await;
                drop(temp_guard);
                let _ = write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": error }),
                )
                .await;
                return Ok(());
            }
            if let Err(error) = file.flush().await {
                close_file(file).await;
                drop(temp_guard);
                let _ = write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": format!("刷新上传文件失败: {error}") }),
                )
                .await;
                return Ok(());
            }
            close_file(file).await;
            let hash = format!("{:x}", hasher.finalize());
            if !constant_time_eq(&hash, &expected_hash) {
                drop(temp_guard);
                let _ = write_json(
                    &mut stream,
                    &serde_json::json!({ "ok": false, "error": "SHA-256 校验失败，已丢弃上传文件" }),
                )
                .await;
                return Ok(());
            }
            let name_for_persist = name.clone();
            let temp_for_persist = temp_path.clone();
            let parent_for_persist = parent.clone();
            let policy = frame
                .get("conflict")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| state.settings_snapshot().conflict_policy);
            let persisted = tokio::task::spawn_blocking(move || {
                persist_with_policy(
                    &temp_for_persist,
                    &parent_for_persist,
                    &name_for_persist,
                    &policy,
                )
            })
            .await
            .map_err(|e| e.to_string())?;
            let destination = match persisted {
                Ok(path) => path,
                Err(error) => {
                    drop(temp_guard);
                    let _ = write_json(
                        &mut stream,
                        &serde_json::json!({ "ok": false, "error": error }),
                    )
                    .await;
                    return Ok(());
                }
            };
            let mut temp_guard = temp_guard;
            temp_guard.disarm();
            state.audit_event("put", peer_ip, &root.id, relative_dir, "ok");
            let shown = destination.to_string_lossy().to_string();
            write_json(
                &mut stream,
                &serde_json::json!({
                    "ok": true,
                    "size": size,
                    "name": destination.file_name().and_then(|v| v.to_str()).unwrap_or(&name),
                    "path": shown,
                    "sha256": hash
                }),
            )
            .await?;
        }
        "mkdir" => {
            let reply = async {
                if !state.peer_access_allowed(peer_ip) {
                    return Err("对端未允许远程访问".to_string());
                }
                let root = state.resolve_access_root(root_id)?;
                let settings = state.settings_snapshot();
                if !settings.remote_access.allow_write || !root.write {
                    return Err("该目录未授权写入".into());
                }
                let relative = frame
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if relative.trim().is_empty() {
                    return Err("目录名不能为空".into());
                }
                let created = walk_root_path(
                    Path::new(&root.path),
                    relative,
                    true,
                    root_protect(&root),
                )?;
                state.audit_event("mkdir", peer_ip, &root.id, relative, "ok");
                Ok::<_, String>(serde_json::json!({ "ok": true, "path": relative, "abs": created.to_string_lossy() }))
            }
            .await;
            let payload = match reply {
                Ok(payload) => payload,
                Err(error) => {
                    state.audit_event("mkdir", peer_ip, root_id, "", &error);
                    reject(&error)
                }
            };
            write_json(&mut stream, &payload).await?;
        }
        "rename" => {
            let reply = async {
                if !state.peer_access_allowed(peer_ip) {
                    return Err("对端未允许远程访问".to_string());
                }
                let root = state.resolve_access_root(root_id)?;
                let settings = state.settings_snapshot();
                if !settings.remote_access.allow_write || !root.write {
                    return Err("该目录未授权写入".into());
                }
                let from = frame
                    .get("from")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let to = frame.get("to").and_then(Value::as_str).unwrap_or_default();
                if from.trim().is_empty() || to.trim().is_empty() {
                    return Err("重命名路径不能为空".into());
                }
                let protect = root_protect(&root);
                let source = walk_root_path(Path::new(&root.path), from, false, protect)?;
                let safe_to = if protect {
                    safe_share_rel_path(to, false)?
                } else {
                    safe_rel_path(to)?
                };
                let (parent_rel, leaf) = match safe_to.rsplit_once('/') {
                    Some((parent, leaf)) => (parent, leaf),
                    None => ("", safe_to.as_str()),
                };
                if leaf.is_empty() || is_temp_artifact(leaf) {
                    return Err("目标名称非法".into());
                }
                let parent = walk_root_path(Path::new(&root.path), parent_rel, false, protect)?;
                let destination = parent.join(leaf);
                if destination.exists() {
                    return Err("目标已存在".into());
                }
                std::fs::rename(&source, &destination).map_err(|e| format!("重命名失败: {e}"))?;
                state.audit_event("rename", peer_ip, &root.id, from, "ok");
                Ok::<_, String>(serde_json::json!({ "ok": true, "from": from, "to": to }))
            }
            .await;
            let payload = match reply {
                Ok(payload) => payload,
                Err(error) => {
                    state.audit_event("rename", peer_ip, root_id, "", &error);
                    reject(&error)
                }
            };
            write_json(&mut stream, &payload).await?;
        }
        "delete" => {
            let reply = async {
                if !state.peer_access_allowed(peer_ip) {
                    return Err("对端未允许远程访问".to_string());
                }
                let root = state.resolve_access_root(root_id)?;
                let settings = state.settings_snapshot();
                if !settings.remote_access.allow_delete || !root.delete {
                    return Err("该目录未授权删除".into());
                }
                let relative = frame
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if relative.trim().is_empty() {
                    return Err("不能删除根目录".into());
                }
                let protect = root_protect(&root);
                let source = walk_root_path(Path::new(&root.path), relative, false, protect)?;
                let trash = move_to_trash(&state.download_dir, &source)?;
                state.audit_event("delete", peer_ip, &root.id, relative, "trashed");
                Ok::<_, String>(serde_json::json!({ "ok": true, "trash": trash.to_string_lossy() }))
            }
            .await;
            let payload = match reply {
                Ok(payload) => payload,
                Err(error) => {
                    state.audit_event("delete", peer_ip, root_id, "", &error);
                    reject(&error)
                }
            };
            write_json(&mut stream, &payload).await?;
        }
        other => {
            write_json(
                &mut stream,
                &serde_json::json!({ "ok": false, "error": format!("未知浏览请求: {other}") }),
            )
            .await?;
        }
    }
    Ok(())
}

async fn browse_connect(peer_ip: &str, peer_port: u16) -> Result<TcpStream, String> {
    let peer = format_addr(peer_ip, peer_port);
    let stream = timeout(Duration::from_secs(8), TcpStream::connect(&peer))
        .await
        .map_err(|_| format!("连接 {peer} 超时"))?
        .map_err(|e| format!("连接 {peer} 失败: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn browse_roots(peer_ip: &str, peer_port: u16) -> Result<Vec<Value>, String> {
    let mut stream = browse_connect(peer_ip, peer_port).await?;
    write_json(&mut stream, &serde_json::json!({ "type": "roots" })).await?;
    let response: Value = read_json(&mut stream).await?;
    if !response.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("远端未返回可访问目录")
            .to_string());
    }
    Ok(response
        .get("roots")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

async fn browse_list_page(
    peer_ip: &str,
    peer_port: u16,
    root: &str,
    path: &str,
    offset: usize,
    limit: usize,
) -> Result<(Vec<BrowseEntry>, usize, Option<usize>), String> {
    let mut stream = browse_connect(peer_ip, peer_port).await?;
    write_json(
        &mut stream,
        &serde_json::json!({
            "type": "list",
            "root": root,
            "path": path,
            "offset": offset,
            "limit": limit
        }),
    )
    .await?;
    let response: Value = read_json(&mut stream).await?;
    if !response.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("远端目录读取失败")
            .to_string());
    }
    let entries = response
        .get("entries")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let entries: Vec<BrowseEntry> =
        serde_json::from_value(entries).map_err(|e| format!("远端目录格式非法: {e}"))?;
    let total = response
        .get("total")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(entries.len());
    let next_offset = response
        .get("nextOffset")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    Ok((entries, total, next_offset))
}

#[cfg(test)]
async fn browse_list(
    peer_ip: &str,
    peer_port: u16,
    path: &str,
) -> Result<Vec<BrowseEntry>, String> {
    browse_list_page(peer_ip, peer_port, "share", path, 0, LIST_PAGE_DEFAULT)
        .await
        .map(|(entries, _, _)| entries)
}

#[allow(clippy::too_many_arguments)]
async fn browse_pull(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    remote_root: &str,
    path: &str,
    local_root: &str,
    local_dir: &str,
    conflict: &str,
) -> Result<HistoryEntry, String> {
    let target_root = state.resolve_access_root(local_root)?;
    if !target_root.write {
        return Err("本机目标目录未授权写入".into());
    }
    let protect_local = root_protect(&target_root);
    let target_dir = walk_root_path(Path::new(&target_root.path), local_dir, true, protect_local)?;
    let mut stream = browse_connect(peer_ip, peer_port).await?;
    write_json(
        &mut stream,
        &serde_json::json!({ "type": "get", "root": remote_root, "path": path }),
    )
    .await?;
    let response: Value = read_json(&mut stream).await?;
    if !response.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("远端文件读取失败")
            .to_string());
    }
    let size = response.get("size").and_then(Value::as_u64).unwrap_or(0);
    let expected_hash = response
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_lowercase();
    if !is_hex(&expected_hash, 64) {
        return Err("远端未返回有效的 SHA-256 校验值".into());
    }
    let name = response
        .get("name")
        .and_then(Value::as_str)
        .map(|raw| {
            if protect_local {
                safe_share_file_name(raw)
            } else {
                safe_file_name(raw)
            }
        })
        .transpose()?
        .ok_or_else(|| "远端未返回文件名".to_string())?;
    if size > MAX_FILE_SIZE {
        return Err("文件超过上限".into());
    }
    let task_id = state.begin_task("browse-pull", &format_addr(peer_ip, peer_port), &name, size);
    let sink = ProgressSink {
        state: state.clone(),
        task_id: task_id.clone(),
    };
    let outcome: Result<HistoryEntry, String> = async {
        let temp = target_dir.join(format!(".browse-{}.part", random_hex(8)));
        let temp_guard = TempPart::new(temp.clone());
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .await
            .map_err(|e| format!("创建下载临时文件失败: {e}"))?;
        let mut hasher = Sha256::new();
        let mut remaining = size;
        let mut buf = vec![0u8; COPY_BUFFER];
        while remaining > 0 {
            if let Err(error) = sink.check() {
                close_file(file).await;
                drop(temp_guard);
                return Err(error);
            }
            match timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    let _ = file.flush().await;
                    close_file(file).await;
                    drop(temp_guard);
                    return Err("远端文件提前结束".into());
                }
                Ok(Ok(n)) => {
                    let take = n.min(remaining as usize);
                    if let Err(error) = file.write_all(&buf[..take]).await {
                        close_file(file).await;
                        drop(temp_guard);
                        return Err(format!("写入下载文件失败: {error}"));
                    }
                    if let Err(error) = sink.advance(take as u64) {
                        close_file(file).await;
                        drop(temp_guard);
                        return Err(error);
                    }
                    hasher.update(&buf[..take]);
                    remaining -= take as u64;
                }
                Ok(Err(error)) => {
                    close_file(file).await;
                    drop(temp_guard);
                    return Err(error.to_string());
                }
                Err(_) => {
                    close_file(file).await;
                    drop(temp_guard);
                    return Err("下载远端文件超时".into());
                }
            }
        }
        if let Err(error) = file.flush().await {
            close_file(file).await;
            drop(temp_guard);
            return Err(format!("刷新下载文件失败: {error}"));
        }
        close_file(file).await;
        let hash = format!("{:x}", hasher.finalize());
        if !constant_time_eq(&hash, &expected_hash) {
            drop(temp_guard);
            return Err("下载文件 SHA-256 校验失败，已丢弃".into());
        }
        let temp_path = temp.clone();
        let dir = target_dir.clone();
        let name_for_persist = name.clone();
        let policy = conflict.to_string();
        let destination = tokio::task::spawn_blocking(move || {
            persist_with_policy(&temp_path, &dir, &name_for_persist, &policy)
        })
        .await
        .map_err(|e| e.to_string())??;
        let mut temp_guard = temp_guard;
        temp_guard.disarm();
        let saved_name = destination
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(&name);
        let relative_dest = if local_dir.is_empty() {
            saved_name.to_string()
        } else {
            format!("{}/{}", local_dir.trim_end_matches('/'), saved_name)
        };
        state.audit_event("pull", peer_ip, &target_root.id, &relative_dest, "ok");
        let entry = HistoryEntry {
            id: random_hex(16),
            direction: "receive".into(),
            peer: format_addr(peer_ip, peer_port),
            name,
            size,
            sha256: hash,
            status: "completed".into(),
            error: None,
            at_ms: now_ms(),
            path: Some(destination.to_string_lossy().to_string()),
        };
        state.push_history(entry.clone());
        Ok(entry)
    }
    .await;
    match outcome {
        Ok(entry) => {
            state.finish_task(&task_id, "completed", None);
            Ok(entry)
        }
        Err(error) => {
            state.finish_task_from_error(&task_id, &error);
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn browse_push(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    local_root: &str,
    path: &str,
    remote_root: &str,
    dir: &str,
    conflict: &str,
) -> Result<Value, String> {
    let source_root = state.resolve_access_root(local_root)?;
    if !source_root.read {
        return Err("本机源目录未授权读取".into());
    }
    let protect_local = root_protect(&source_root);
    let source = walk_root_path(Path::new(&source_root.path), path, false, protect_local)?;
    if !source.is_file() {
        return Err("只能推送普通文件".into());
    }
    if remote_root.trim().is_empty() && !dir.is_empty() {
        safe_share_rel_path(dir, true)?;
    }
    let name = source
        .file_name()
        .and_then(|value| value.to_str())
        .map(|raw| {
            if protect_local {
                safe_share_file_name(raw)
            } else {
                safe_file_name(raw)
            }
        })
        .transpose()?
        .ok_or_else(|| "文件名非法".to_string())?;
    let before = std::fs::metadata(&source).map_err(|e| e.to_string())?;
    if before.len() > MAX_FILE_SIZE {
        return Err("文件超过上限".into());
    }
    let modified = before.modified().ok();
    let sha256 = hash_file(&source).await?;
    let mut file = File::open(&source)
        .await
        .map_err(|e| format!("打开本地文件失败: {e}"))?;
    let after = std::fs::metadata(&source).map_err(|e| e.to_string())?;
    if after.len() != before.len() || after.modified().ok() != modified {
        return Err("本地文件在推送前发生变化，请重试".into());
    }
    let size = before.len();
    let task_id = state.begin_task("browse-push", &format_addr(peer_ip, peer_port), &name, size);
    let sink = ProgressSink {
        state: state.clone(),
        task_id: task_id.clone(),
    };
    let outcome: Result<Value, String> = async {
        let mut stream = browse_connect(peer_ip, peer_port).await?;
        write_json(
            &mut stream,
            &serde_json::json!({
                "type": "put",
                "root": remote_root,
                "dir": dir,
                "name": name,
                "size": size,
                "sha256": sha256,
                "conflict": conflict
            }),
        )
        .await?;
        let response: Value = read_json(&mut stream).await?;
        if !response.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("远端拒绝上传")
                .to_string());
        }
        let mut remaining = size;
        let mut buf = vec![0u8; COPY_BUFFER];
        while remaining > 0 {
            sink.check()?;
            let want = (remaining as usize).min(COPY_BUFFER);
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("本地文件在推送中被截断".into());
            }
            timeout(IO_TIMEOUT, stream.write_all(&buf[..n]))
                .await
                .map_err(|_| "推送数据超时".to_string())?
                .map_err(|e| e.to_string())?;
            sink.advance(n as u64)?;
            remaining -= n as u64;
        }
        stream.flush().await.map_err(|e| e.to_string())?;
        let after_stream = std::fs::metadata(&source).map_err(|e| e.to_string())?;
        if after_stream.len() != size || after_stream.modified().ok() != modified {
            return Err("本地文件在推送期间发生变化，远端已按校验拒绝".into());
        }
        let result: Value = read_json_timeout(&mut stream, IO_TIMEOUT).await?;
        if !result.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("远端保存失败")
                .to_string());
        }
        Ok(result)
    }
    .await;
    match outcome {
        Ok(result) => {
            state.finish_task(&task_id, "completed", None);
            state.audit_event("push", peer_ip, remote_root, dir, "ok");
            Ok(result)
        }
        Err(error) => {
            state.finish_task_from_error(&task_id, &error);
            state.audit_event("push", peer_ip, remote_root, dir, &error);
            Err(error)
        }
    }
}

/// 远端文件操作（mkdir/rename/delete）的通用请求。
async fn browse_remote_op(peer_ip: &str, peer_port: u16, payload: Value) -> Result<Value, String> {
    let mut stream = browse_connect(peer_ip, peer_port).await?;
    write_json(&mut stream, &payload).await?;
    let response: Value = read_json(&mut stream).await?;
    if !response.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("远端操作失败")
            .to_string());
    }
    Ok(response)
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn ensure_local_subdir(state: &Arc<AppState>, root_id: &str, relative: &str) -> Result<(), String> {
    let root = state.resolve_access_root(root_id)?;
    if !root.write {
        return Err("本机目标目录未授权写入".into());
    }
    walk_root_path(Path::new(&root.path), relative, true, root_protect(&root)).map(|_| ())
}

/// 拉取文件或整个文件夹到本机当前目录；文件夹递归处理（限制深度，拒绝符号链接）。
#[allow(clippy::too_many_arguments)]
async fn browse_pull_any(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    remote_root: &str,
    path: &str,
    local_root: &str,
    local_dir: &str,
    conflict: &str,
) -> Result<Value, String> {
    #[allow(clippy::too_many_arguments)]
    async fn pull_dir(
        state: &Arc<AppState>,
        peer_ip: &str,
        peer_port: u16,
        remote_root: &str,
        remote_path: &str,
        local_root: &str,
        local_dir: &str,
        conflict: &str,
        depth: usize,
    ) -> Result<usize, String> {
        if depth > 32 {
            return Err("目录层级过深".into());
        }
        ensure_local_subdir(state, local_root, local_dir)?;
        let mut offset = 0usize;
        let mut count = 0usize;
        let mut guard_items = 0usize;
        loop {
            let (entries, total, next) = browse_list_page(
                peer_ip,
                peer_port,
                remote_root,
                remote_path,
                offset,
                LIST_PAGE_MAX,
            )
            .await?;
            for entry in entries {
                guard_items += 1;
                if guard_items > 20000 {
                    return Err("目录项目过多，已停止递归拉取".into());
                }
                let child_remote = join_rel(remote_path, &entry.name);
                let child_local = join_rel(local_dir, &entry.name);
                if entry.is_dir {
                    std::fs::create_dir_all(walk_root_path(
                        Path::new(&state.resolve_access_root(local_root)?.path),
                        &child_local,
                        true,
                        local_root == "share",
                    )?)
                    .map_err(|e| format!("创建本机目录失败: {e}"))?;
                    count += Box::pin(pull_dir(
                        state,
                        peer_ip,
                        peer_port,
                        remote_root,
                        &child_remote,
                        local_root,
                        &child_local,
                        conflict,
                        depth + 1,
                    ))
                    .await?;
                } else {
                    browse_pull(
                        state,
                        peer_ip,
                        peer_port,
                        remote_root,
                        &child_remote,
                        local_root,
                        local_dir,
                        conflict,
                    )
                    .await?;
                    count += 1;
                }
            }
            if next.is_none() || offset + LIST_PAGE_MAX >= total {
                break;
            }
            offset += LIST_PAGE_MAX;
        }
        Ok(count)
    }

    let base_name = path.rsplit('/').next().unwrap_or_default().to_string();
    let is_dir = match browse_list_page(peer_ip, peer_port, remote_root, path, 0, 1).await {
        Ok(_) => true,
        Err(error) if error.contains("不是目录") => false,
        Err(error) => return Err(error),
    };
    if !is_dir {
        browse_pull(
            state,
            peer_ip,
            peer_port,
            remote_root,
            path,
            local_root,
            local_dir,
            conflict,
        )
        .await?;
        return Ok(serde_json::json!({ "ok": true, "count": 1, "path": local_dir }));
    }
    let target_local = if base_name.is_empty() {
        local_dir.to_string()
    } else {
        join_rel(local_dir, &base_name)
    };
    let count = Box::pin(pull_dir(
        state,
        peer_ip,
        peer_port,
        remote_root,
        path,
        local_root,
        &target_local,
        conflict,
        0,
    ))
    .await?;
    Ok(serde_json::json!({ "ok": true, "count": count, "path": target_local }))
}

/// 推送文件或整个文件夹到对端当前目录；文件夹逐层创建并递归推送文件。
#[allow(clippy::too_many_arguments)]
async fn browse_push_any(
    state: &Arc<AppState>,
    peer_ip: &str,
    peer_port: u16,
    local_root: &str,
    path: &str,
    remote_root: &str,
    dir: &str,
    conflict: &str,
) -> Result<Value, String> {
    let source_root = state.resolve_access_root(local_root)?;
    let protect = root_protect(&source_root);
    let source = walk_root_path(Path::new(&source_root.path), path, false, protect)?;
    if source.is_file() {
        return browse_push(
            state,
            peer_ip,
            peer_port,
            local_root,
            path,
            remote_root,
            dir,
            conflict,
        )
        .await;
    }
    if !source.is_dir() {
        return Err("只能推送普通文件或文件夹".into());
    }
    #[allow(clippy::too_many_arguments)]
    async fn push_dir(
        state: &Arc<AppState>,
        peer_ip: &str,
        peer_port: u16,
        local_root: &str,
        local_rel: &str,
        remote_root: &str,
        remote_dir: &str,
        conflict: &str,
        depth: usize,
    ) -> Result<usize, String> {
        if depth > 32 {
            return Err("目录层级过深".into());
        }
        browse_remote_op(
            peer_ip,
            peer_port,
            serde_json::json!({ "type": "mkdir", "root": remote_root, "path": remote_dir }),
        )
        .await?;
        let root = state.resolve_access_root(local_root)?;
        let dir_path =
            walk_root_path(Path::new(&root.path), local_rel, false, root_protect(&root))?;
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&dir_path)
            .map_err(|e| format!("读取本地目录失败: {e}"))?
            .flatten()
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        let mut count = 0usize;
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_temp_artifact(&name) || (root_protect(&root) && reserved_share_name(&name)) {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let child_local = join_rel(local_rel, &name);
            let child_remote = join_rel(remote_dir, &name);
            if file_type.is_dir() {
                count += Box::pin(push_dir(
                    state,
                    peer_ip,
                    peer_port,
                    local_root,
                    &child_local,
                    remote_root,
                    &child_remote,
                    conflict,
                    depth + 1,
                ))
                .await?;
            } else if file_type.is_file() {
                browse_push(
                    state,
                    peer_ip,
                    peer_port,
                    local_root,
                    &child_local,
                    remote_root,
                    remote_dir,
                    conflict,
                )
                .await?;
                count += 1;
            }
        }
        Ok(count)
    }
    let base_name = path.rsplit('/').next().unwrap_or_default();
    if base_name.is_empty() {
        return Err("文件夹路径非法".into());
    }
    let count = Box::pin(push_dir(
        state,
        peer_ip,
        peer_port,
        local_root,
        path,
        remote_root,
        &join_rel(dir, base_name),
        conflict,
        0,
    ))
    .await?;
    Ok(serde_json::json!({ "ok": true, "count": count }))
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    query.and_then(|raw| {
        raw.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            if name == key {
                Some(value.to_string())
            } else {
                None
            }
        })
    })
}

/// S-08：面板令牌可来自 `X-MobiHop-Token` 头、`Authorization: Bearer` 或初始页面 URL query。
/// 页面加载后会清理地址栏，后续 API 使用请求头。
struct PanelAuth(String);

impl<S: Send + Sync> FromRequestParts<S> for PanelAuth {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let header_token = parts
            .headers
            .get("x-mobihop-token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .or_else(|| {
                parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .map(str::to_string)
            });
        let token = header_token
            .filter(|token| !token.is_empty())
            .or_else(|| query_param(parts.uri.query(), "token"));
        match token {
            Some(token) => Ok(PanelAuth(token)),
            None => Err(forbidden()),
        }
    }
}

fn authorized(state: &AppState, token: &str) -> bool {
    !state.token.is_empty() && constant_time_eq(token, &state.token)
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "forbidden").into_response()
}

async fn index(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let mut response = Html(include_str!("../assets/index.html")).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; \
             form-action 'none'",
        ),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateView {
    self_ip: String,
    download_dir: String,
    listening: bool,
    bind: Option<String>,
    peers: Vec<PeerInfo>,
    incoming: Vec<IncomingView>,
    history: Vec<HistoryEntry>,
    history_total: usize,
    history_offset: usize,
    history_next_offset: Option<usize>,
    sync_status: SyncStatus,
    tasks: Vec<TransferTask>,
    metrics: Value,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StateQuery {
    history_offset: Option<usize>,
    history_limit: Option<usize>,
}

async fn api_state(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Query(query): Query<StateQuery>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let (listening, bind) = state.listener_snapshot();
    let all_history = state.history_snapshot();
    let total = all_history.len();
    let offset = query.history_offset.unwrap_or(0).min(total);
    let limit = query.history_limit.unwrap_or(50).clamp(1, 200);
    let history: Vec<HistoryEntry> = all_history.into_iter().skip(offset).take(limit).collect();
    let next_offset = if offset + history.len() < total {
        Some(offset + history.len())
    } else {
        None
    };
    Json(StateView {
        self_ip: state
            .self_ip
            .lock()
            .map(|ip| ip.clone())
            .unwrap_or_default(),
        download_dir: state.download_dir.to_string_lossy().to_string(),
        listening,
        bind,
        peers: state.peer_list(),
        incoming: state.incoming_snapshot(),
        history,
        history_total: total,
        history_offset: offset,
        history_next_offset: next_offset,
        sync_status: state.sync_status_snapshot(),
        tasks: state.tasks_snapshot(),
        metrics: state.metrics_snapshot(),
    })
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct HistoryQuery {
    offset: Option<usize>,
    limit: Option<usize>,
    direction: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelTaskRequest {
    id: String,
}

async fn api_tasks(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    Json(serde_json::json!({ "tasks": state.tasks_snapshot() })).into_response()
}

async fn api_task_cancel(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<CancelTaskRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let cancelled = state.cancel_task(&request.id);
    Json(serde_json::json!({ "ok": true, "cancelled": cancelled })).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct OpenDirRequest {
    #[serde(default)]
    root: String,
    #[serde(default)]
    dir: String,
}

fn open_in_file_manager(path: &Path) -> Result<(), String> {
    if let Err(error) = std::fs::create_dir_all(path) {
        return Err(format!("创建共享目录失败: {error}"));
    }
    #[cfg(target_os = "windows")]
    let mut command = {
        let explorer = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("explorer.exe"))
            .filter(|candidate| candidate.exists())
            .unwrap_or_else(|| PathBuf::from("explorer.exe"));
        let mut command = std::process::Command::new(explorer);
        command.arg(path);
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = std::process::Command::new("open");
        command.arg(path);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(path);
        command
    };
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("无法打开系统文件管理器: {error}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareImportQuery {
    name: String,
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
}

/// 把本机选择/拖入的文件放入指定共享子目录（用于双栏浏览器左栏“添加文件”，
/// 不需要用户手动找文件夹或开命令行）。同名文件自动追加序号，不覆盖。
async fn api_share_import(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Query(query): Query<ShareImportQuery>,
    request: Request,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let target_root = match state.resolve_access_root(&query.root) {
        Ok(root) => root,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    if !target_root.write {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "该目录未授权写入" })),
        )
            .into_response();
    }
    let protect = root_protect(&target_root);
    let name = match if protect {
        safe_share_file_name(&query.name)
    } else {
        safe_file_name(&query.name)
    } {
        Ok(name) if !is_temp_artifact(&name) => name,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": "文件名为内部保留名" })),
            )
                .into_response();
        }
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    let dir_rel = match if protect {
        safe_share_rel_path(&query.path, true)
    } else {
        safe_rel_path(&query.path)
    } {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    let dir = match walk_root_path(Path::new(&target_root.path), &dir_rel, true, protect) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    let temp_path = dir.join(format!(".upload-{}.part", random_hex(8)));
    let mut temp = TempPart::new(temp_path.clone());
    let (size, _sha256) = match save_body(request.into_body(), &temp_path, None).await {
        Ok(value) => value,
        Err(error) => {
            let status = if error.contains("超过") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return (
                status,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    let final_path = match persist_unique(&temp_path, &dir, &name) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    temp.disarm();
    let final_name = final_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(&name)
        .to_string();
    Json(serde_json::json!({ "ok": true, "name": final_name, "size": size })).into_response()
}

async fn api_open_dir(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<OpenDirRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let target_root = match state.resolve_access_root(&request.root) {
        Ok(root) => root,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    let path = match walk_root_path(
        Path::new(&target_root.path),
        &request.dir,
        true,
        root_protect(&target_root),
    ) {
        Ok(path) => path,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response();
        }
    };
    if !path.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "目标不是授权根目录内的目录" })),
        )
            .into_response();
    }
    match open_in_file_manager(&path) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_sync_run(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    match state.request_sync_now() {
        Ok(()) => Json(serde_json::json!({ "ok": true, "triggered": true })).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListenRequest {
    ip: String,
    port: u16,
}

fn allowed_listen_ip(state: &AppState, ip: &str) -> bool {
    let Ok(parsed) = ip.parse::<IpAddr>() else {
        return false;
    };
    if parsed.is_loopback() {
        return true;
    }
    state
        .self_ip
        .lock()
        .map(|self_ip| !self_ip.is_empty() && self_ip.as_str() == ip)
        .unwrap_or(false)
}

async fn api_listen(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<ListenRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    if !allowed_listen_ip(&state, &request.ip) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "监听地址必须是本机虚拟 IP 或回环地址" })),
        )
            .into_response();
    }
    if let Err(error) = start_listener(state.clone(), &request.ip, request.port).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response();
    }
    let (_, bind) = state.listener_snapshot();
    // A-09：监听成功即持久化 IP/端口（端口 0 时记录系统分配的实际端口）。
    let actual_port = bind
        .as_deref()
        .and_then(|value| value.parse::<SocketAddr>().ok())
        .map(|addr| addr.port())
        .unwrap_or(request.port);
    if actual_port > 0 {
        state.record_listen_config(&request.ip, actual_port);
    }
    Json(serde_json::json!({ "ok": true, "bind": bind, "port": actual_port })).into_response()
}

async fn api_stop(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    stop_listener(&state);
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn api_incoming(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    Json(serde_json::json!({ "incoming": state.incoming_snapshot() })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptRequest {
    id: String,
    accept: bool,
}

async fn api_accept(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<AcceptRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let mut sender = None;
    if let Ok(mut guard) = state.incoming.lock() {
        if let Some(index) = guard.iter().position(|entry| entry.id == request.id) {
            let mut entry = guard.remove(index);
            sender = entry.decision.take();
        }
    }
    let Some(sender) = sender else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "待接收文件不存在" })),
        )
            .into_response();
    };
    let _ = sender.send(request.accept);
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn api_history(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Query(query): Query<HistoryQuery>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let mut all = state.history_snapshot();
    if let Some(direction) = query.direction.as_deref().filter(|value| !value.is_empty()) {
        all.retain(|entry| entry.direction == direction);
    }
    if let Some(status) = query.status.as_deref().filter(|value| !value.is_empty()) {
        all.retain(|entry| entry.status == status);
    }
    let total = all.len();
    let offset = query.offset.unwrap_or(0).min(total);
    let limit = query.limit.unwrap_or(200).clamp(1, 200);
    let history: Vec<HistoryEntry> = all.into_iter().skip(offset).take(limit).collect();
    let next_offset = if offset + history.len() < total {
        Some(offset + history.len())
    } else {
        None
    };
    Json(serde_json::json!({
        "history": history,
        "total": total,
        "offset": offset,
        "nextOffset": next_offset
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendQuery {
    peer_ip: String,
    peer_port: u16,
    name: String,
}

async fn api_send(
    State(state): State<Arc<AppState>>,
    PanelAuth(panel_token): PanelAuth,
    headers: HeaderMap,
    Query(query): Query<SendQuery>,
    request: axum::extract::Request,
) -> Response {
    if !authorized(&state, &panel_token) {
        return forbidden();
    }
    let name = match safe_share_file_name(&query.name) {
        Ok(name) => name,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": error })),
            )
                .into_response();
        }
    };
    let peer = format_addr(&query.peer_ip, query.peer_port);
    let declared_size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let task_id = state.begin_task("send", &peer, &name, declared_size);
    let sink = ProgressSink {
        state: state.clone(),
        task_id: task_id.clone(),
    };
    let temp = state
        .download_dir
        .join(format!(".upload-{}.part", random_hex(8)));
    let temp_guard = TempPart::new(temp.clone());
    // Phase 3：/api/send 接收请求体时边写临时文件边计算 SHA-256，随后用已算哈希发送。
    let saved = save_body(request.into_body(), &temp, Some(&sink)).await;
    let (size, hash) = match saved {
        Ok(saved) => saved,
        Err(error) => {
            drop(temp_guard);
            state.finish_task_from_error(&task_id, &error);
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": error })),
            )
                .into_response();
        }
    };
    if size > MAX_FILE_SIZE {
        drop(temp_guard);
        let error = "文件超过上限".to_string();
        state.finish_task_from_error(&task_id, &error);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response();
    }
    state.update_task_size_reset(&task_id, size);
    let result = send_file_relative_prehashed(
        &state,
        &query.peer_ip,
        query.peer_port,
        &temp,
        &name,
        None,
        size,
        hash,
        Some(sink),
    )
    .await;
    drop(temp_guard);
    match result {
        Ok(entry) => {
            state.finish_task(&task_id, "completed", None);
            Json(serde_json::json!({ "ok": true, "taskId": task_id, "entry": entry }))
                .into_response()
        }
        Err(error) => {
            state.finish_task_from_error(&task_id, &error);
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response()
        }
    }
}

async fn save_body(
    body: Body,
    path: &Path,
    sink: Option<&ProgressSink>,
) -> Result<(u64, String), String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .await
        .map_err(|e| format!("创建临时文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        if let Some(sink) = sink {
            sink.check()?;
        }
        let chunk = chunk.map_err(|e| format!("读取上传数据失败: {e}"))?;
        size = size.saturating_add(chunk.len() as u64);
        if size > MAX_FILE_SIZE {
            return Err("文件超过上限".into());
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("写入临时文件失败: {e}"))?;
        hasher.update(&chunk);
        if let Some(sink) = sink {
            sink.advance(chunk.len() as u64)?;
        }
    }
    file.flush()
        .await
        .map_err(|e| format!("刷新临时文件失败: {e}"))?;
    Ok((size, format!("{:x}", hasher.finalize())))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsUpdate {
    auto_accept: AutoAcceptMode,
    sync: SyncSettings,
    #[serde(default)]
    conflict_policy: Option<String>,
    #[serde(default)]
    remote_access: Option<RemoteAccess>,
}

async fn api_settings_get(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    Json(serde_json::json!({ "settings": state.settings_public() })).into_response()
}

impl AppState {
    fn settings_public(&self) -> Settings {
        let mut settings = self.settings_snapshot();
        settings.panel_token.clear();
        settings
    }
}

async fn api_settings_put(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<SettingsUpdate>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let mut next = state.settings_snapshot();
    next.auto_accept = request.auto_accept;
    next.sync = request.sync;
    if let Some(policy) = request.conflict_policy {
        if !matches!(policy.as_str(), "rename" | "overwrite" | "skip") {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": "冲突策略只能是 rename / overwrite / skip" })),
            )
                .into_response();
        }
        next.conflict_policy = policy;
    }
    if let Some(access) = request.remote_access {
        next.remote_access = access;
    }
    match state.update_settings(next) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowseLocalQuery {
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn api_browse_local(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Query(query): Query<BrowseLocalQuery>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let root = match state.resolve_access_root(&query.root) {
        Ok(root) => root,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": error })),
            )
                .into_response()
        }
    };
    if !root.read && !root.write {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "该目录未授权读取" })),
        )
            .into_response();
    }
    match list_share_blocking(
        PathBuf::from(&root.path),
        query.path.clone(),
        query.offset.unwrap_or(0),
        query.limit.unwrap_or(LIST_PAGE_DEFAULT),
        root_protect(&root),
    )
    .await
    {
        Ok((entries, total, next_offset)) => Json(serde_json::json!({
            "ok": true,
            "root": root.id,
            "path": query.path,
            "entries": entries,
            "total": total,
            "nextOffset": next_offset
        }))
        .into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowseRemoteRequest {
    peer_ip: String,
    peer_port: u16,
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn api_browse_roots(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowseRemoteRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    match browse_roots(&request.peer_ip, request.peer_port).await {
        Ok(roots) => Json(serde_json::json!({ "ok": true, "roots": roots })).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_browse_remote(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowseRemoteRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    match browse_list_page(
        &request.peer_ip,
        request.peer_port,
        &request.root,
        &request.path,
        request.offset.unwrap_or(0),
        request.limit.unwrap_or(LIST_PAGE_DEFAULT),
    )
    .await
    {
        Ok((entries, total, next_offset)) => Json(serde_json::json!({
            "ok": true,
            "root": request.root,
            "path": request.path,
            "entries": entries,
            "total": total,
            "nextOffset": next_offset
        }))
        .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowsePullRequest {
    peer_ip: String,
    peer_port: u16,
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    local_root: String,
    #[serde(default)]
    dir: String,
    #[serde(default)]
    conflict: Option<String>,
}

async fn api_browse_pull(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowsePullRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let conflict = request
        .conflict
        .unwrap_or_else(|| state.settings_snapshot().conflict_policy);
    match browse_pull_any(
        &state,
        &request.peer_ip,
        request.peer_port,
        &request.root,
        &request.path,
        &request.local_root,
        &request.dir,
        &conflict,
    )
    .await
    {
        Ok(result) => Json(serde_json::json!({ "ok": true, "result": result })).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowsePushRequest {
    peer_ip: String,
    peer_port: u16,
    #[serde(default)]
    local_root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    root: String,
    #[serde(default)]
    dir: String,
    #[serde(default)]
    conflict: Option<String>,
}

async fn api_browse_push(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowsePushRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let conflict = request
        .conflict
        .unwrap_or_else(|| state.settings_snapshot().conflict_policy);
    match browse_push_any(
        &state,
        &request.peer_ip,
        request.peer_port,
        &request.local_root,
        &request.path,
        &request.root,
        &request.dir,
        &conflict,
    )
    .await
    {
        Ok(result) => Json(serde_json::json!({ "ok": true, "remote": result })).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowseOpRequest {
    peer_ip: String,
    peer_port: u16,
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

async fn api_browse_mkdir(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowseOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let payload = serde_json::json!({
        "type": "mkdir", "root": request.root, "path": request.path
    });
    match browse_remote_op(&request.peer_ip, request.peer_port, payload).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_browse_rename(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowseOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let payload = serde_json::json!({
        "type": "rename", "root": request.root, "from": request.from, "to": request.to
    });
    match browse_remote_op(&request.peer_ip, request.peer_port, payload).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_browse_delete(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<BrowseOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let payload = serde_json::json!({
        "type": "delete", "root": request.root, "path": request.path
    });
    match browse_remote_op(&request.peer_ip, request.peer_port, payload).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

// ---------- 本机授权根目录与文件操作 ----------

fn discover_disks() -> Vec<Value> {
    let mut disks = Vec::new();
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            if Path::new(&drive).is_dir() {
                let name = if letter == b'C' {
                    format!("本地磁盘 ({}:)", letter as char)
                } else {
                    format!("磁盘 ({}:)", letter as char)
                };
                disks.push(serde_json::json!({ "name": name, "path": drive }));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        disks.push(serde_json::json!({ "name": "根目录 /", "path": "/" }));
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() && Path::new(&home).is_dir() {
                disks.push(serde_json::json!({ "name": "个人目录", "path": home }));
            }
        }
        // 外接磁盘 / 网络卷：`/Volumes` 下的每个挂载点（跳过隐藏项）。
        if let Ok(entries) = std::fs::read_dir("/Volumes") {
            let mut volumes: Vec<(String, String)> = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                    continue;
                };
                if name.starts_with('.') || !path.is_dir() {
                    continue;
                }
                volumes.push((name, path.display().to_string()));
            }
            volumes.sort();
            for (name, path) in volumes {
                disks.push(serde_json::json!({ "name": format!("卷 {name}"), "path": path }));
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        disks.push(serde_json::json!({ "name": "根目录 /", "path": "/" }));
        if Path::new("/home").is_dir() {
            disks.push(serde_json::json!({ "name": "home", "path": "/home" }));
        }
        if Path::new("/media").is_dir() {
            disks.push(serde_json::json!({ "name": "media", "path": "/media" }));
        }
    }
    disks
}

async fn api_roots_get(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let settings = state.settings_snapshot();
    let roots: Vec<Value> = settings
        .roots
        .iter()
        .map(|root| {
            serde_json::json!({
                "id": root.id,
                "name": root.name,
                "path": root.path,
                "read": root.read,
                "write": root.write,
                "delete": root.delete,
                "enabled": root.enabled,
                "isShare": root.id == "share",
                "exists": Path::new(&root.path).is_dir(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "roots": roots,
        "disks": discover_disks(),
        "remoteAccess": settings.remote_access,
        "conflictPolicy": settings.conflict_policy,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootUpdateRequest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    path: String,
    #[serde(default = "default_true")]
    read: bool,
    #[serde(default)]
    write: bool,
    #[serde(default)]
    delete: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

async fn api_roots_put(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<RootUpdateRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let bad = |message: &str| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": message })),
        )
            .into_response()
    };
    let raw_path = request.path.trim();
    let trimmed = raw_path.trim_end_matches(['\\', '/']);
    let path_string = if raw_path == "/" || raw_path == "\\" {
        if cfg!(windows) {
            "\\".to_string()
        } else {
            "/".to_string()
        }
    } else if cfg!(windows) && trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else if trimmed.is_empty() {
        String::new()
    } else {
        trimmed.to_string()
    };
    let path = Path::new(&path_string);
    if path_string.is_empty() || !path.is_absolute() {
        return bad("请填写绝对路径（例如 C:\\ 或 D:\\资料）");
    }
    if !path.is_dir() {
        return bad("目录不存在或不可访问");
    }
    if std::fs::canonicalize(path).is_err() {
        return bad("目录无法解析");
    }
    let mut next = state.settings_snapshot();
    if request.id == "share" {
        if let Some(share) = next.roots.iter_mut().find(|root| root.id == "share") {
            share.name = if request.name.trim().is_empty() {
                "共享目录".into()
            } else {
                request.name.trim().to_string()
            };
            share.read = true;
            share.write = request.write;
            share.delete = false;
            share.enabled = true;
        }
    } else if request.id.trim().is_empty() {
        let id = format!("root-{}", random_hex(6));
        next.roots.push(AccessRoot {
            id,
            name: if request.name.trim().is_empty() {
                path_string.clone()
            } else {
                request.name.trim().to_string()
            },
            path: path_string,
            read: request.read || request.write || request.delete,
            write: request.write || request.delete,
            delete: request.delete,
            enabled: request.enabled,
        });
    } else {
        let Some(root) = next
            .roots
            .iter_mut()
            .find(|root| root.id == request.id.trim())
        else {
            return bad("根目录不存在");
        };
        root.name = if request.name.trim().is_empty() {
            path_string.clone()
        } else {
            request.name.trim().to_string()
        };
        root.path = path_string;
        root.read = request.read || request.write || request.delete;
        root.write = request.write || request.delete;
        root.delete = request.delete;
        root.enabled = request.enabled;
    }
    match state.update_settings(next) {
        Ok(()) => {
            let roots = state.settings_snapshot().roots;
            Json(serde_json::json!({ "ok": true, "roots": roots })).into_response()
        }
        Err(error) => bad(&error),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootRemoveRequest {
    id: String,
}

async fn api_roots_remove(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<RootRemoveRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    if request.id == "share" {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "ok": false, "error": "内置共享目录不能移除，可关闭写入权限" }),
            ),
        )
            .into_response();
    }
    let mut next = state.settings_snapshot();
    let before = next.roots.len();
    next.roots.retain(|root| root.id != request.id);
    if next.roots.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "根目录不存在" })),
        )
            .into_response();
    }
    match state.update_settings(next) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalOpRequest {
    #[serde(default)]
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

async fn api_fs_mkdir(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<LocalOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let result: Result<Value, String> = async {
        let root = state.resolve_access_root(&request.root)?;
        if !root.write {
            return Err("该目录未授权写入".into());
        }
        let relative = request.path.trim();
        if relative.is_empty() {
            return Err("目录名不能为空".into());
        }
        let created = walk_root_path(Path::new(&root.path), relative, true, root_protect(&root))?;
        state.audit_event("local-mkdir", "local", &root.id, relative, "ok");
        Ok(serde_json::json!({ "ok": true, "path": relative, "abs": created.to_string_lossy() }))
    }
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_fs_rename(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<LocalOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let result: Result<Value, String> = async {
        let root = state.resolve_access_root(&request.root)?;
        if !root.write {
            return Err("该目录未授权写入".into());
        }
        let protect = root_protect(&root);
        let source = walk_root_path(Path::new(&root.path), &request.from, false, protect)?;
        let safe_to = if protect {
            safe_share_rel_path(&request.to, false)?
        } else {
            safe_rel_path(&request.to)?
        };
        let (parent_rel, leaf) = match safe_to.rsplit_once('/') {
            Some((parent, leaf)) => (parent, leaf),
            None => ("", safe_to.as_str()),
        };
        if leaf.is_empty() || is_temp_artifact(leaf) {
            return Err("目标名称非法".into());
        }
        let parent = walk_root_path(Path::new(&root.path), parent_rel, false, protect)?;
        let destination = parent.join(leaf);
        if destination.exists() {
            return Err("目标已存在".into());
        }
        std::fs::rename(&source, &destination).map_err(|e| format!("重命名失败: {e}"))?;
        state.audit_event("local-rename", "local", &root.id, &request.from, "ok");
        Ok(serde_json::json!({ "ok": true }))
    }
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn api_fs_delete(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<LocalOpRequest>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let result: Result<Value, String> = async {
        let root = state.resolve_access_root(&request.root)?;
        if !root.delete {
            return Err("该目录未授权删除".into());
        }
        let relative = request.path.trim();
        if relative.is_empty() {
            return Err("不能删除根目录".into());
        }
        let source = walk_root_path(Path::new(&root.path), relative, false, root_protect(&root))?;
        let trash = move_to_trash(&state.download_dir, &source)?;
        state.audit_event("local-delete", "local", &root.id, relative, "trashed");
        Ok(serde_json::json!({ "ok": true, "trash": trash.to_string_lossy() }))
    }
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

/// 健康探测（A-02）：校验面板令牌并返回实例 ID / pid，供 `open_ui` 判定是否为同一实例。
async fn api_health(State(state): State<Arc<AppState>>, PanelAuth(auth): PanelAuth) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let (listening, bind) = state.listener_snapshot();
    Json(serde_json::json!({
        "ok": true,
        "pid": std::process::id(),
        "instanceId": state.instance_id(),
        "version": env!("CARGO_PKG_VERSION"),
        "listening": listening,
        "bind": bind,
        "selfIp": state.self_ip_value(),
        "incoming": state.incoming_count(),
        "metrics": state.metrics_snapshot(),
    }))
    .into_response()
}

/// 面板内“停止后台服务”的同一退出路径（A-06）：先回包，再优雅退出并清理 daemon.json。
async fn api_daemon_stop(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    log_event(&state.download_dir, "daemon stop requested via panel API");
    state.request_shutdown();
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeUpdate {
    self_ip: String,
    #[serde(default)]
    peers: Vec<PeerInfo>,
    #[serde(default)]
    download_dir: Option<String>,
}

/// A-08：复用已有 daemon 时更新虚拟 IP / 对端列表（以及校验下载目录一致）。
async fn api_runtime(
    State(state): State<Arc<AppState>>,
    PanelAuth(auth): PanelAuth,
    Json(request): Json<RuntimeUpdate>,
) -> Response {
    if !authorized(&state, &auth) {
        return forbidden();
    }
    let self_ip = request.self_ip.trim().to_string();
    if self_ip.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "selfIp 不能为空" })),
        )
            .into_response();
    }
    let mut warning = None;
    if let Some(dir) = request.download_dir.as_deref() {
        if !dir.is_empty() && Path::new(dir) != state.download_dir.as_path() {
            warning = Some(format!(
                "后台服务已在使用数据目录 {}，未切换目录",
                state.download_dir.display()
            ));
        }
    }
    match state.apply_runtime(&self_ip, request.peers).await {
        Ok(()) => {
            let (listening, bind) = state.listener_snapshot();
            Json(serde_json::json!({
                "ok": true,
                "selfIp": self_ip,
                "listening": listening,
                "bind": bind,
                "warning": warning,
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        )
            .into_response(),
    }
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

/// S-08：拒绝非法 Host 与跨站 Origin（防 DNS rebinding / CSRF）。
async fn host_origin_guard(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let port = state.panel_port.load(std::sync::atomic::Ordering::SeqCst);
    let allowed = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let host_ok = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|host| allowed.iter().any(|expected| expected == host))
        .unwrap_or(false);
    if !host_ok {
        return (StatusCode::FORBIDDEN, "invalid host").into_response();
    }
    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        let origin_host = origin.strip_prefix("http://").unwrap_or(origin);
        if !allowed.iter().any(|expected| expected == origin_host) {
            return (StatusCode::FORBIDDEN, "invalid origin").into_response();
        }
    }
    next.run(request).await
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/state", get(api_state))
        .route("/api/health", get(api_health))
        .route("/api/runtime", post(api_runtime))
        .route("/api/listen", post(api_listen))
        .route("/api/stop", post(api_stop))
        .route("/api/incoming", get(api_incoming))
        .route("/api/accept", post(api_accept))
        .route("/api/history", get(api_history))
        .route("/api/tasks", get(api_tasks))
        .route("/api/tasks/cancel", post(api_task_cancel))
        .route("/api/sync/run", post(api_sync_run))
        .route("/api/open-dir", post(api_open_dir))
        .route("/api/share/import", post(api_share_import))
        .route("/api/roots", get(api_roots_get).post(api_roots_put))
        .route("/api/roots/remove", post(api_roots_remove))
        .route("/api/fs/mkdir", post(api_fs_mkdir))
        .route("/api/fs/rename", post(api_fs_rename))
        .route("/api/fs/delete", post(api_fs_delete))
        .route("/api/send", post(api_send))
        .route(
            "/api/settings",
            get(api_settings_get).post(api_settings_put),
        )
        .route("/api/browse/local", get(api_browse_local))
        .route("/api/browse/roots", post(api_browse_roots))
        .route("/api/browse/remote", post(api_browse_remote))
        .route("/api/browse/pull", post(api_browse_pull))
        .route("/api/browse/push", post(api_browse_push))
        .route("/api/browse/mkdir", post(api_browse_mkdir))
        .route("/api/browse/rename", post(api_browse_rename))
        .route("/api/browse/delete", post(api_browse_delete))
        .route("/api/daemon/stop", post(api_daemon_stop))
        .route("/browser", get(index))
        .layer(middleware::from_fn(no_store))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_origin_guard,
        ))
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(state)
}

pub async fn start_http(state: Arc<AppState>) -> Result<String, String> {
    start_http_port(state, 0).await
}

/// 绑定本地面板。A-02：优先使用配置端口；端口被占用时自动回退到系统分配（0），
/// 避免固定 47820 冲突导致后台服务永远起不来。
pub async fn start_http_port(state: Arc<AppState>, port: u16) -> Result<String, String> {
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) if port != 0 => {
            log_event(
                &state.download_dir,
                &format!("本地面板端口 {port} 不可用（{error}），改用系统分配端口"),
            );
            TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| format!("绑定本地面板失败: {e}"))?
        }
        Err(error) => return Err(format!("绑定本地面板失败: {error}")),
    };
    let addr = listener
        .local_addr()
        .map_err(|e| format!("读取本地面板地址失败: {e}"))?;
    state
        .panel_port
        .store(addr.port(), std::sync::atomic::Ordering::SeqCst);
    let app = router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    log_event(
        &state.download_dir,
        &format!("panel listening on 127.0.0.1:{}", addr.port()),
    );
    Ok(format!("http://{addr}/?token={}", state.token()))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = Path::new("target")
            .join("mhft-tests")
            .join(format!("mhft-test-{tag}-{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sha256(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        format!("{:x}", hasher.finalize())
    }

    async fn receiver(tag: &str, auto_accept: bool) -> (Arc<AppState>, PathBuf, SocketAddr) {
        let dir = temp_dir(tag);
        let state = AppState::new(dir.clone(), Vec::new(), auto_accept);
        if !auto_accept {
            let mut settings = state.settings_snapshot();
            settings.auto_accept = AutoAcceptMode::Off;
            state.update_settings(settings).unwrap();
        }
        let bind = start_listener(state.clone(), "127.0.0.1", 0).await.unwrap();
        let addr: SocketAddr = bind.parse().unwrap();
        (state, dir, addr)
    }

    async fn connect_send_prefix(addr: SocketAddr, offer: &Offer, data: &[u8]) -> Decision {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_json(&mut stream, offer).await.unwrap();
        let decision: Decision = read_json(&mut stream).await.unwrap();
        if decision.accept {
            stream
                .write_all(&data[decision.offset as usize..])
                .await
                .unwrap();
            stream.flush().await.unwrap();
        }
        decision
    }

    #[test]
    fn rejects_unsafe_file_names() {
        for bad in [
            "",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "CON",
            "con.txt",
            "trailing.",
            "bad:name",
        ] {
            assert!(safe_file_name(bad).is_err(), "accepted {bad:?}");
        }
        for good in ["a.txt", "报告 2026.pdf", ".gitignore", "x"] {
            assert_eq!(safe_file_name(good).unwrap(), good);
        }
    }

    #[test]
    fn listener_only_accepts_self_ip_or_loopback() {
        let dir = temp_dir("listen-ip");
        let state = AppState::new(dir, Vec::new(), false);
        state.set_self_ip("10.77.20.2");
        assert!(allowed_listen_ip(&state, "10.77.20.2"));
        assert!(allowed_listen_ip(&state, "127.0.0.1"));
        assert!(allowed_listen_ip(&state, "::1"));
        assert!(!allowed_listen_ip(&state, "10.77.20.3"));
        assert!(!allowed_listen_ip(&state, "0.0.0.0"));
        assert!(!allowed_listen_ip(&state, "not-an-ip"));
    }

    #[test]
    fn unique_destination_does_not_overwrite() {
        let dir = temp_dir("unique");
        std::fs::write(dir.join("a.txt"), b"one").unwrap();
        std::fs::write(dir.join("a (1).txt"), b"two").unwrap();
        let path = unique_destination(&dir, "a.txt");
        assert_eq!(path.file_name().unwrap().to_string_lossy(), "a (2).txt");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn loopback_transfer_verifies_hash_and_writes_history() {
        let (state, dir, addr) = receiver("loopback", true).await;
        let source_dir = temp_dir("source");
        let source = source_dir.join("payload.bin");
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&source, &payload).unwrap();
        let entry = send_file(&state, "127.0.0.1", addr.port(), &source, "payload.bin")
            .await
            .unwrap();
        assert_eq!(entry.status, "completed");
        let saved = std::fs::read(dir.join("payload.bin")).unwrap();
        assert_eq!(saved, payload);
        assert!(entry.path.unwrap().ends_with("payload.bin"));
        assert!(state
            .history_snapshot()
            .iter()
            .any(|e| e.direction == "receive" && e.status == "completed"));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(source_dir);
    }

    #[tokio::test]
    async fn interrupted_transfer_resumes_from_partial_offset() {
        let (_state, dir, addr) = receiver("resume", true).await;
        let payload: Vec<u8> = (0..120_000u32).map(|i| (i % 239) as u8).collect();
        let offer = Offer {
            id: random_hex(16),
            name: "resume.bin".into(),
            size: payload.len() as u64,
            sha256: sha256(&payload),
            rel_path: None,
        };
        let first = connect_send_prefix(addr, &offer, &payload[..50_000]).await;
        assert!(first.accept);
        assert_eq!(first.offset, 0);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_json(&mut stream, &offer).await.unwrap();
        let second: Decision = read_json(&mut stream).await.unwrap();
        assert!(second.accept);
        assert_eq!(second.offset, 50_000);
        stream
            .write_all(&payload[second.offset as usize..])
            .await
            .unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let result: TransferResult = read_json(&mut stream).await.unwrap();
        assert!(result.ok, "resume failed: {:?}", result.error);
        assert_eq!(std::fs::read(dir.join("resume.bin")).unwrap(), payload);
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn zero_byte_file_completes() {
        let (state, dir, addr) = receiver("empty", true).await;
        let source_dir = temp_dir("empty-source");
        let source = source_dir.join("empty.bin");
        std::fs::write(&source, b"").unwrap();
        let entry = send_file(&state, "127.0.0.1", addr.port(), &source, "empty.bin")
            .await
            .unwrap();
        assert_eq!(entry.status, "completed");
        assert_eq!(std::fs::read(dir.join("empty.bin")).unwrap(), b"");
        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(source_dir).await;
    }

    #[tokio::test]
    async fn over_limit_offer_is_rejected() {
        let (_state, dir, addr) = receiver("over-limit", true).await;
        let offer = Offer {
            id: random_hex(16),
            name: "huge.bin".into(),
            size: MAX_FILE_SIZE + 1,
            sha256: sha256(b""),
            rel_path: None,
        };
        let decision = connect_send_prefix(addr, &offer, b"").await;
        assert!(!decision.accept);
        assert!(!dir.join("huge.bin").exists());
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn traversal_name_is_rejected_before_any_file_is_created() {
        let (_state, dir, addr) = receiver("traversal", true).await;
        let offer = Offer {
            id: random_hex(16),
            name: "../escape.txt".into(),
            size: 3,
            sha256: sha256(b"abc"),
            rel_path: None,
        };
        let decision = connect_send_prefix(addr, &offer, b"abc").await;
        assert!(!decision.accept);
        assert!(!dir.join("escape.txt").exists());
        assert!(!dir.parent().unwrap().join("escape.txt").exists());
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn stopping_listener_rejects_pending_incoming() {
        let (state, dir, addr) = receiver("stop-pending", false).await;
        let offer = Offer {
            id: random_hex(16),
            name: "pending.bin".into(),
            size: 0,
            sha256: sha256(b""),
            rel_path: None,
        };
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_json(&mut stream, &offer).await.unwrap();

        let mut queued = false;
        for _ in 0..50 {
            if !state.incoming_snapshot().is_empty() {
                queued = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(queued, "incoming offer was not queued");

        stop_listener(&state);
        let decision: Decision = read_json(&mut stream).await.unwrap();
        assert!(!decision.accept);
        assert!(state.incoming_snapshot().is_empty());
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn sender_retries_the_same_offer_after_a_dropped_connection() {
        let dir = temp_dir("retry-sender");
        let source = dir.join("retry.bin");
        let mut payload = vec![0u8; 8 * 1024 * 1024];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        std::fs::write(&source, &payload).unwrap();
        let hash = sha256(&payload);
        let expected = payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let first_offer: Offer = read_json(&mut first).await.unwrap();
            write_json(
                &mut first,
                &Decision {
                    accept: true,
                    offset: 0,
                    reason: None,
                },
            )
            .await
            .unwrap();
            let mut partial = vec![0u8; 65536];
            let _ = first.read(&mut partial).await.unwrap();
            drop(first);

            let (mut second, _) = listener.accept().await.unwrap();
            let second_offer: Offer = read_json(&mut second).await.unwrap();
            assert_eq!(first_offer.id, second_offer.id);
            write_json(
                &mut second,
                &Decision {
                    accept: true,
                    offset: 65536,
                    reason: None,
                },
            )
            .await
            .unwrap();
            let remaining = expected.len() - 65536;
            let mut body = vec![0u8; remaining];
            second.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..], &expected[65536..]);
            write_json(
                &mut second,
                &TransferResult {
                    ok: true,
                    error: None,
                    sha256: Some(hash.clone()),
                },
            )
            .await
            .unwrap();
        });

        let state = AppState::new(dir.clone(), Vec::new(), true);
        let entry = send_file(&state, "127.0.0.1", addr.port(), &source, "retry.bin")
            .await
            .unwrap();
        assert_eq!(entry.status, "completed");
        timeout(Duration::from_secs(10), server)
            .await
            .expect("retry server timed out")
            .unwrap();
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn close_file_releases_handle_before_remove() {
        use tokio::io::AsyncWriteExt as _;
        let dir = temp_dir("close-handle");
        let p = dir.join(".mhft-close.part");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&p)
            .await
            .unwrap();
        f.write_all(b"hello").await.unwrap();
        f.flush().await.unwrap();
        close_file(f).await;
        remove_part_with_retry(&p).await;
        assert!(!p.exists(), "显式关闭后临时文件应从原路径消失");
        let _ = fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn checksum_mismatch_is_rejected_and_partial_is_removed() {
        let (_state, dir, addr) = receiver("checksum", true).await;
        let payload = b"checksum-payload";
        let offer = Offer {
            id: random_hex(16),
            name: "bad.bin".into(),
            size: payload.len() as u64,
            sha256: sha256(b"different"),
            rel_path: None,
        };
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_json(&mut stream, &offer).await.unwrap();
        let decision: Decision = read_json(&mut stream).await.unwrap();
        assert!(decision.accept);
        stream.write_all(payload).await.unwrap();
        let result: TransferResult = read_json(&mut stream).await.unwrap();
        assert!(!result.ok);
        assert!(!dir.join("bad.bin").exists());
        assert!(!dir.join(format!(".mhft-{}.part", offer.id)).exists());
        let _ = fs::remove_dir_all(dir).await;
    }

    #[test]
    fn relative_paths_reject_escape_and_absolute_forms() {
        assert_eq!(safe_rel_path("a/b.txt").unwrap(), "a/b.txt");
        assert_eq!(safe_rel_path("a\\b.txt").unwrap(), "a/b.txt");
        for bad in ["../x", "a/../../x", "/etc/passwd", "C:\\x", "a//b", "./a"] {
            assert!(safe_rel_path(bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn sync_scan_skips_internal_files_and_preserves_relative_paths() {
        let dir = temp_dir("sync-scan");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"b").unwrap();
        std::fs::write(dir.join("history.json"), b"{}").unwrap();
        let files = scan_sync_files(&std::fs::canonicalize(&dir).unwrap()).unwrap();
        let names: Vec<&str> = files.iter().map(|file| file.relative.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "sub/b.txt"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn legacy_pair_mode_trusts_mesh_peers_without_token() {
        let (state, dir, addr) = receiver("pair", true).await;
        let mut settings = state.settings_snapshot();
        settings.auto_accept = AutoAcceptMode::Pair;
        state.update_settings(settings).unwrap();
        let source_dir = temp_dir("pair-source");
        let source = source_dir.join("ok.txt");
        std::fs::write(&source, b"paired").unwrap();
        let sender = AppState::new(temp_dir("pair-sender"), Vec::new(), false);
        let entry = send_file_relative(&sender, "127.0.0.1", addr.port(), &source, "ok.txt", None)
            .await
            .unwrap();
        assert_eq!(entry.status, "completed");
        assert_eq!(std::fs::read(dir.join("ok.txt")).unwrap(), b"paired");
        let second = send_file_relative(
            &sender,
            "127.0.0.1",
            addr.port(),
            &source,
            "second.txt",
            None,
        )
        .await
        .unwrap();
        assert_eq!(second.status, "completed");
        assert_eq!(std::fs::read(dir.join("second.txt")).unwrap(), b"paired");
        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(source_dir).await;
    }

    #[tokio::test]
    async fn relative_receive_creates_subdirectories() {
        let (_state, dir, addr) = receiver("relative", true).await;
        let source_dir = temp_dir("relative-source");
        let source = source_dir.join("nested.txt");
        std::fs::write(&source, b"nested").unwrap();
        let sender = AppState::new(temp_dir("relative-sender"), Vec::new(), false);
        send_file_relative(
            &sender,
            "127.0.0.1",
            addr.port(),
            &source,
            "nested.txt",
            Some("one/two/nested.txt"),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(dir.join("one/two/nested.txt")).unwrap(),
            b"nested"
        );
        assert!(relative_to(&dir, &dir.join("one/two/nested.txt")).is_ok());
        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(source_dir).await;
    }

    #[tokio::test]
    async fn sync_once_copies_new_files_and_skips_unchanged() {
        let (_receiver_state, dir, addr) = receiver("sync", true).await;
        let source_dir = temp_dir("sync-source");
        std::fs::create_dir_all(source_dir.join("sub")).unwrap();
        std::fs::write(source_dir.join("a.txt"), b"one").unwrap();
        std::fs::write(source_dir.join("sub/b.txt"), b"two").unwrap();
        let sender = AppState::new(temp_dir("sync-sender"), Vec::new(), false);
        let mut settings = sender.settings_snapshot();
        settings.sync = SyncSettings {
            enabled: true,
            folder: std::fs::canonicalize(&source_dir)
                .unwrap()
                .to_string_lossy()
                .to_string(),
            peer_ip: "127.0.0.1".into(),
            peer_port: addr.port(),
            interval_secs: 2,
        };
        sender.update_settings(settings).unwrap();
        assert_eq!(sync_once(&sender).await.unwrap(), 2);
        assert_eq!(sync_once(&sender).await.unwrap(), 0);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"one");
        assert_eq!(std::fs::read(dir.join("sub/b.txt")).unwrap(), b"two");
        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(source_dir).await;
    }

    #[tokio::test]
    async fn browse_list_put_and_get_trust_mesh_peers() {
        let (_state, dir, addr) = receiver("browse", true).await;
        std::fs::write(dir.join("visible.txt"), b"hello").unwrap();
        let entries = browse_list("127.0.0.1", addr.port(), "").await.unwrap();
        assert!(entries.iter().any(|entry| entry.name == "visible.txt"));
        let puller = AppState::new(temp_dir("browse-puller"), Vec::new(), false);
        for reserved in [
            "settings.json",
            "history.json",
            "daemon.json",
            ".sync-state.json",
        ] {
            assert!(
                entries.iter().all(|entry| entry.name != reserved),
                "internal file {reserved} was listed"
            );
            let pulled = browse_pull(
                &puller,
                "127.0.0.1",
                addr.port(),
                "share",
                reserved,
                "share",
                "",
                "rename",
            )
            .await;
            assert!(pulled.is_err(), "internal file {reserved} was readable");
        }

        let mut stream = browse_connect("127.0.0.1", addr.port()).await.unwrap();
        write_json(
            &mut stream,
            &serde_json::json!({
                "type": "put", "dir": "from-browser",
                "name": "pushed.txt", "size": 5, "sha256": sha256(b"world")
            }),
        )
        .await
        .unwrap();
        let ack: Value = read_json(&mut stream).await.unwrap();
        assert!(ack.get("ok").and_then(Value::as_bool).unwrap_or(false));
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let result: Value = read_json(&mut stream).await.unwrap();
        assert!(result.get("ok").and_then(Value::as_bool).unwrap_or(false));
        assert_eq!(
            std::fs::read(dir.join("from-browser/pushed.txt")).unwrap(),
            b"world"
        );

        let mut stream = browse_connect("127.0.0.1", addr.port()).await.unwrap();
        write_json(
            &mut stream,
            &serde_json::json!({ "type": "get", "path": "visible.txt" }),
        )
        .await
        .unwrap();
        let header: Value = read_json(&mut stream).await.unwrap();
        assert_eq!(header.get("size").and_then(Value::as_u64), Some(5));
        assert_eq!(
            header.get("sha256").and_then(Value::as_str),
            Some(sha256(b"hello").as_str())
        );
        let mut body = vec![0u8; 5];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"hello");
        let _ = fs::remove_dir_all(dir).await;
    }

    fn test_offer(id: &str, name: &str, data: &[u8]) -> Offer {
        let id = if is_hex(id, 32) {
            id.to_string()
        } else {
            sha256(id.as_bytes())[..32].to_string()
        };
        Offer {
            id,
            name: name.into(),
            size: data.len() as u64,
            sha256: sha256(data),
            rel_path: None,
        }
    }

    #[test]
    fn share_names_reject_reserved_and_short_forms() {
        for bad in [
            "SETTINGS.JSON",
            "History.Json",
            "daemon.json",
            "Daemon.Log",
            ".SYNC-STATE.JSON",
            "settings.json.corrupt-1",
            "SETTIN~1.JSON",
            "DAEMO~1.JSO",
            ".MHFT-x.meta",
            ".upload-x.part",
            ".browse-x",
            "name~1.txt",
        ] {
            assert!(
                safe_share_file_name(bad).is_err(),
                "reserved file {bad:?} was accepted"
            );
        }
        for bad_path in [
            "sub/Settings.json",
            "sub/DAEMON~1.JSO",
            "settings.json/x",
            ".mhft-1.part/x",
        ] {
            assert!(
                safe_share_rel_path(bad_path, true).is_err(),
                "reserved path {bad_path:?} was accepted"
            );
        }
        assert_eq!(safe_share_file_name("normal.txt").unwrap(), "normal.txt");
        assert_eq!(
            safe_share_rel_path("docs/报告.txt", false).unwrap(),
            "docs/报告.txt"
        );
        assert!(safe_share_rel_path("", false).is_err());
    }

    #[test]
    fn symlink_inside_share_cannot_escape() {
        let root = temp_dir("symlink-root");
        let outside = temp_dir("symlink-outside");
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        let link = root.join("link");

        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link).is_ok();
        #[cfg(windows)]
        let linked = {
            let symlink_ok = std::os::windows::fs::symlink_dir(&outside, &link).is_ok();
            if symlink_ok {
                true
            } else {
                // 未启用开发者模式时退回目录联接（junction），同样不得越界。
                std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&link)
                    .arg(&outside)
                    .status()
                    .map(|status| status.success())
                    .unwrap_or(false)
            }
        };
        #[cfg(not(any(unix, windows)))]
        let linked = false;

        if !linked {
            eprintln!("当前系统不允许创建符号链接/联接，跳过越界用例");
            return;
        }
        assert!(walk_share_path(&root, "link/secret.txt", false).is_err());
        assert!(walk_share_path(&root, "link/newdir", true).is_err());
        assert!(walk_share_path(&root, "link", false).is_err());
    }

    #[test]
    fn concurrent_persist_same_name_never_overwrites() {
        let dir = temp_dir("persist-race");
        let parts = temp_dir("persist-race-parts");
        let mut handles = Vec::new();
        for index in 0..8u8 {
            let part = parts.join(format!("part-{index}"));
            std::fs::write(&part, [index; 16]).unwrap();
            let dir = dir.clone();
            handles.push(std::thread::spawn(move || {
                persist_unique(&part, &dir, "same.bin").unwrap()
            }));
        }
        let paths: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let unique: HashSet<&PathBuf> = paths.iter().collect();
        assert_eq!(unique.len(), 8);
        let names: HashSet<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 8);
        for path in &paths {
            assert!(path.exists());
        }
    }

    #[test]
    fn stale_part_meta_mismatch_restarts_from_zero() {
        let dir = temp_dir("part-meta");
        let data = b"0123456789";
        let offer = test_offer("meta-id", "file.bin", data);
        std::fs::write(part_path(&dir, &offer.id), b"WRONG").unwrap();
        std::fs::write(
            part_meta_path(&dir, &offer.id),
            serde_json::to_vec(&PartMeta {
                id: offer.id.clone(),
                size: offer.size,
                sha256: sha256(b"a-different-file"),
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resume_offset(&dir, &offer), 0);
        assert!(!part_path(&dir, &offer.id).exists());

        std::fs::write(part_path(&dir, &offer.id), &data[..4]).unwrap();
        write_part_meta(&dir, &offer);
        assert_eq!(resume_offset(&dir, &offer), 4);
    }

    #[tokio::test]
    async fn duplicate_inflight_id_rejected_and_completed_offer_is_idempotent() {
        let (state, dir, addr) = receiver("duplicate-id", true).await;
        let data = b"duplicate-payload";
        let offer = test_offer("dup-1", "dup.bin", data);
        let mut first = TcpStream::connect(addr).await.unwrap();
        write_json(&mut first, &offer).await.unwrap();
        let decision: Decision = read_json(&mut first).await.unwrap();
        assert!(decision.accept);

        let mut second = TcpStream::connect(addr).await.unwrap();
        write_json(&mut second, &offer).await.unwrap();
        let rejected: Decision = read_json(&mut second).await.unwrap();
        assert!(!rejected.accept);
        assert!(rejected.reason.unwrap_or_default().contains("正在处理中"));
        drop(second);

        first.write_all(data).await.unwrap();
        first.flush().await.unwrap();
        let result: TransferResult = read_json(&mut first).await.unwrap();
        assert!(result.ok);
        drop(first);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut third = TcpStream::connect(addr).await.unwrap();
        write_json(&mut third, &offer).await.unwrap();
        let duplicate: Decision = read_json(&mut third).await.unwrap();
        assert!(duplicate.accept);
        assert_eq!(duplicate.offset, offer.size);
        assert_eq!(duplicate.reason.as_deref(), Some("duplicate_completed"));
        let result: TransferResult = read_json(&mut third).await.unwrap();
        assert!(result.ok);

        let files: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("dup"))
            .collect();
        assert_eq!(files, vec!["dup.bin".to_string()]);
        let _ = &state;
    }

    #[tokio::test]
    async fn failed_put_leaves_no_final_or_temp_file() {
        let (_state, dir, addr) = receiver("put-fail", false).await;
        let mut stream = browse_connect("127.0.0.1", addr.port()).await.unwrap();
        write_json(
            &mut stream,
            &serde_json::json!({
                "type": "put", "dir": "", "name": "bad.bin",
                "size": 5, "sha256": sha256(b"other")
            }),
        )
        .await
        .unwrap();
        let ack: Value = read_json(&mut stream).await.unwrap();
        assert!(ack.get("ok").and_then(Value::as_bool).unwrap_or(true));
        stream.write_all(b"world").await.unwrap();
        stream.flush().await.unwrap();
        let result: Value = read_json(&mut stream).await.unwrap();
        assert_eq!(result.get("ok").and_then(Value::as_bool), Some(false));
        drop(stream);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!dir.join("bad.bin").exists());
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| {
                (name.starts_with(".upload-") || name.starts_with(".mhft-"))
                    && !name.starts_with(".mhft-deleted-")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn list_share_paginates_large_directories() {
        let root = temp_dir("list-page");
        for index in 0..1005 {
            std::fs::write(root.join(format!("f{index:04}.txt")), b"").unwrap();
        }
        let mut offset = 0usize;
        let mut seen = HashSet::new();
        let mut pages = 0;
        loop {
            let (entries, total, next) = list_share(&root, "", offset, 200).unwrap();
            assert_eq!(total, 1005);
            assert!(entries.len() <= 200);
            for entry in entries {
                assert!(seen.insert(entry.name.clone()), "duplicate entry");
            }
            pages += 1;
            match next {
                Some(value) => offset = value,
                None => break,
            }
        }
        assert_eq!(seen.len(), 1005);
        assert_eq!(pages, 6);
    }

    async fn raw_http(port: u16, request: String) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(_)) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        (status, text)
    }

    #[tokio::test]
    async fn panel_rejects_bad_host_origin_and_accepts_header_token() {
        let (state, _dir, _addr) = receiver("http-guard", false).await;
        let url = start_http(state.clone()).await.unwrap();
        let _ = url;
        let port = state.panel_port.load(std::sync::atomic::Ordering::SeqCst);
        let token = state.token();
        let host = format!("127.0.0.1:{port}");
        let get = |path: &str, host: &str, header: bool| {
            let auth = if header {
                format!("X-MobiHop-Token: {token}\r\n")
            } else {
                String::new()
            };
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\r\n")
        };
        let (status, _) = raw_http(
            port,
            get(&format!("/api/state?token={token}"), "evil.example", false),
        )
        .await;
        assert_eq!(status, 403, "foreign Host must be rejected");
        let (status, _) = raw_http(port, get("/api/state", &host, false)).await;
        assert_eq!(status, 403, "missing token must be rejected");
        let (status, _) = raw_http(port, get("/api/state?token=bad", &host, false)).await;
        assert_eq!(status, 403, "bad token must be rejected");
        let (status, body) = raw_http(port, get("/api/settings", &host, true)).await;
        assert_eq!(status, 200);
        assert!(body.contains("\"settings\""));
        let settings_json = body.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(
            !settings_json.contains(token),
            "panel token must not be returned by /api/settings"
        );

        let post = |origin: &str| {
            format!(
                "POST /api/stop HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nX-MobiHop-Token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        };
        let (status, _) = raw_http(port, post("http://evil.example")).await;
        assert_eq!(status, 403, "cross-origin POST must be rejected");
        let (status, _) = raw_http(port, post(&format!("http://{host}"))).await;
        assert_eq!(status, 200, "same-origin POST with header token must pass");
        assert!(!state.listener_snapshot().0);
    }

    #[tokio::test]
    async fn sync_skips_bad_names_and_isolates_file_errors() {
        let (_receiver_state, dir, addr) = receiver("sync-skip", true).await;
        let source_dir = temp_dir("sync-skip-source");
        std::fs::write(source_dir.join("settings.json"), b"reserved").unwrap();
        std::fs::write(source_dir.join("bad~1.txt"), b"short-name").unwrap();
        std::fs::write(source_dir.join("good.txt"), b"good-payload").unwrap();
        let sender = AppState::new(temp_dir("sync-skip-sender"), Vec::new(), false);
        let mut settings = sender.settings_snapshot();
        settings.auto_accept = AutoAcceptMode::All;
        settings.sync = SyncSettings {
            enabled: true,
            folder: std::fs::canonicalize(&source_dir)
                .unwrap()
                .to_string_lossy()
                .to_string(),
            peer_ip: "127.0.0.1".into(),
            peer_port: addr.port(),
            interval_secs: 3600,
        };
        sender.update_settings(settings).unwrap();
        let run = sync_once_detailed(&sender).await.unwrap();
        assert_eq!(run.sent, 1, "errors={:?}", run.errors);
        assert_eq!(run.failed, 0);
        assert!(run.skipped >= 2, "skipped={}", run.skipped);
        assert_eq!(
            std::fs::read(dir.join("good.txt")).unwrap(),
            b"good-payload"
        );
        let internal = std::fs::read(dir.join("settings.json")).unwrap_or_default();
        assert_ne!(
            internal, b"reserved",
            "reserved settings.json was overwritten"
        );
        assert!(!dir.join("bad~1.txt").exists());
    }

    #[tokio::test]
    async fn truncated_sender_file_fails_cleanly() {
        let (_state, dir, addr) = receiver("truncated", true).await;
        let source_dir = temp_dir("truncated-source");
        let source = source_dir.join("short.bin");
        std::fs::write(&source, b"0123456789").unwrap();
        let peer = addr.to_string();
        let id = random_hex(16);
        let error = send_file_attempt(
            &id,
            "short.bin",
            1024,
            &sha256(&[0u8; 1024]),
            &peer,
            &source,
            SendMeta { rel_path: None },
            None,
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("截断"),
            "unexpected error: {:?}",
            error.message
        );
        assert!(!dir.join("short.bin").exists());
    }

    #[tokio::test]
    async fn receiver_write_failure_returns_error_result() {
        let (state, dir, addr) = receiver("write-failure", true).await;
        let data = b"0123456789";
        let offer = test_offer("write-fail-id", "locked.bin", data);
        let part = part_path(&dir, &offer.id);
        std::fs::write(&part, &data[..5]).unwrap();
        write_part_meta(&dir, &offer);
        let mut perms = std::fs::metadata(&part).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&part, perms).unwrap();

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_json(&mut stream, &offer).await.unwrap();
        let decision: Decision = read_json(&mut stream).await.unwrap();
        assert!(decision.accept);
        assert_eq!(decision.offset, 5);
        let result: TransferResult = read_json(&mut stream).await.unwrap();
        assert!(!result.ok);
        assert!(result.error.unwrap_or_default().contains("接收文件"));
        assert!(!dir.join("locked.bin").exists());

        let mut perms = std::fs::metadata(&part).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&part, perms);
        let _ = &state;
    }

    #[tokio::test]
    async fn task_progress_and_cancel_state_machine() {
        let state = AppState::new(temp_dir("tasks"), Vec::new(), false);
        let id = state.begin_task("send", "127.0.0.1:1", "file.bin", 100);
        assert!(state
            .tasks_snapshot()
            .iter()
            .any(|t| t.id == id && t.status == "running"));
        state.update_task_progress(&id, 40);
        assert_eq!(state.tasks_snapshot()[0].transferred, 40);
        assert!(state.cancel_task(&id));
        assert!(state.task_cancelled(&id));
        assert!(!state.cancel_task("missing-id"));
        state.finish_task(&id, "cancelled", Some("任务已取消".into()));
        let snapshot = state.tasks_snapshot();
        assert_eq!(snapshot[0].status, "cancelled");
        assert!(!state.task_cancelled(&id));
    }

    #[tokio::test]
    async fn history_writes_are_debounced_and_flushable() {
        let state = AppState::new(temp_dir("history-debounce"), Vec::new(), false);
        for index in 0..10 {
            state.push_history(HistoryEntry {
                id: format!("id-{index}"),
                direction: "send".into(),
                peer: "127.0.0.1:1".into(),
                name: format!("f{index}.bin"),
                size: 1,
                sha256: "0".repeat(64),
                status: "completed".into(),
                error: None,
                at_ms: now_ms(),
                path: None,
            });
        }
        tokio::time::sleep(Duration::from_millis(450)).await;
        let path = state.download_dir.join("history.json");
        let saved: Vec<HistoryEntry> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved.len(), 10);
        assert_eq!(saved[0].id, "id-9");
    }

    #[tokio::test]
    async fn api_tasks_and_health_metrics_are_exposed() {
        let (state, _dir, _addr) = receiver("tasks-api", false).await;
        let url = start_http(state.clone()).await.unwrap();
        let _ = url;
        let port = state.panel_port.load(std::sync::atomic::Ordering::SeqCst);
        let token = state.token();
        let host = format!("127.0.0.1:{port}");
        let request = |method: &str, path: &str, body: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-MobiHop-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let (status, body) = raw_http(port, request("GET", "/api/tasks", "")).await;
        assert_eq!(status, 200);
        assert!(body.contains("\"tasks\""));
        let (status, body) = raw_http(port, request("GET", "/api/health", "")).await;
        assert_eq!(status, 200);
        assert!(body.contains("\"metrics\"") && body.contains("bytesReceived"));
        let (status, body) = raw_http(
            port,
            request("POST", "/api/tasks/cancel", "{\"id\":\"nope\"}"),
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("\"cancelled\":false"));
        let (status, body) = raw_http(
            port,
            request("POST", "/api/tasks/cancel", "{\"id\":\"nope\"}"),
        )
        .await;
        assert_eq!(status, 200);
        let _ = body;
    }

    #[tokio::test]
    async fn phase4_settings_history_filter_sync_and_open_dir_api() {
        let (state, _dir, _addr) = receiver("phase4-api", false).await;
        let _url = start_http(state.clone()).await.unwrap();
        let port = state.panel_port.load(std::sync::atomic::Ordering::SeqCst);
        let token = state.token().to_string();
        let host = format!("127.0.0.1:{port}");
        let request = |method: &str, path: &str, body: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-MobiHop-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let body_of = |text: &str| {
            text.split("\r\n\r\n")
                .nth(1)
                .unwrap_or_default()
                .to_string()
        };
        state.push_history(HistoryEntry {
            id: "send-ok".into(),
            direction: "send".into(),
            peer: "127.0.0.1:1".into(),
            name: "a.txt".into(),
            size: 1,
            sha256: "0".repeat(64),
            status: "completed".into(),
            error: None,
            at_ms: now_ms(),
            path: None,
        });
        state.push_history(HistoryEntry {
            id: "recv-fail".into(),
            direction: "receive".into(),
            peer: "127.0.0.1:2".into(),
            name: "b.txt".into(),
            size: 1,
            sha256: "0".repeat(64),
            status: "failed".into(),
            error: Some("bad".into()),
            at_ms: now_ms(),
            path: None,
        });
        let (status, body) = raw_http(
            port,
            request("GET", "/api/history?direction=send&status=completed", ""),
        )
        .await;
        assert_eq!(status, 200);
        let json: Value = serde_json::from_str(&body_of(&body)).unwrap();
        assert_eq!(json["total"], 1);
        assert_eq!(json["history"][0]["id"], "send-ok");

        let (status, body) = raw_http(port, request("POST", "/api/sync/run", "{}")).await;
        assert_eq!(status, 400);
        assert!(body.contains("启用"));

        let source = std::fs::canonicalize(temp_dir("phase4-sync-src")).unwrap();
        let sync = serde_json::json!({
            "autoAccept": "off",
            "sync": {
                "enabled": true,
                "folder": source.to_string_lossy(),
                "peerIp": "127.0.0.1",
                "peerPort": 47821,
                "intervalSecs": 3600
            }
        })
        .to_string();
        let (status, body) = raw_http(port, request("POST", "/api/settings", &sync)).await;
        assert_eq!(status, 200, "{body}");
        let json: Value = serde_json::from_str(&body_of(&body)).unwrap();
        assert_eq!(json["ok"], true);
        assert!(json.get("pairToken").is_none());
        let saved = state.settings_snapshot();
        assert!(saved.sync.enabled);
        assert_eq!(saved.auto_accept, AutoAcceptMode::Off);

        let (status, body) = raw_http(port, request("POST", "/api/sync/run", "{}")).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"triggered\":true"));

        let (status, body) =
            raw_http(port, request("POST", "/api/open-dir", "{\"dir\":\"..\"}")).await;
        assert_eq!(status, 400);
        assert!(body.contains("路径") || body.contains("拒绝") || body.contains("非法"));
    }

    #[tokio::test]
    async fn access_roots_enforce_read_write_delete_permissions() {
        let (state, dir, addr) = receiver("roots-perm", true).await;
        let external = temp_dir("roots-disk");
        std::fs::write(external.join("doc.txt"), b"disk-data").unwrap();
        let mut settings = state.settings_snapshot();
        settings.roots.push(AccessRoot {
            id: "disk".into(),
            name: "测试磁盘".into(),
            path: external.to_string_lossy().to_string(),
            read: true,
            write: false,
            delete: false,
            enabled: true,
        });
        state.update_settings(settings).unwrap();

        let roots = browse_roots("127.0.0.1", addr.port()).await.unwrap();
        assert!(roots.iter().any(|root| root["id"] == "disk"));
        let (entries, _, _) = browse_list_page("127.0.0.1", addr.port(), "disk", "", 0, 100)
            .await
            .unwrap();
        assert!(entries.iter().any(|entry| entry.name == "doc.txt"));

        let puller = AppState::new(temp_dir("roots-puller"), Vec::new(), false);
        let denied = browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "missing.txt",
            "disk",
            "",
            "rename",
        )
        .await;
        assert!(denied.is_err());
        // 本地源文件不存在但远端写权限检查先由 put 返回；用真实文件再验证一次。
        std::fs::write(puller.download_dir().join("up.txt"), b"new").unwrap();
        let denied = browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "up.txt",
            "disk",
            "",
            "rename",
        )
        .await
        .unwrap_err();
        assert!(denied.contains("未授权写入"), "{denied}");
        assert!(!external.join("up.txt").exists());

        // 开启写权限后可以写入；关闭后立刻拒绝。
        let mut settings = state.settings_snapshot();
        settings
            .roots
            .iter_mut()
            .find(|r| r.id == "disk")
            .unwrap()
            .write = true;
        state.update_settings(settings).unwrap();
        browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "up.txt",
            "disk",
            "",
            "rename",
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(external.join("up.txt")).unwrap(), b"new");

        // 删除权限与回收站。
        let mut settings = state.settings_snapshot();
        settings
            .roots
            .iter_mut()
            .find(|r| r.id == "disk")
            .unwrap()
            .delete = true;
        settings.remote_access.allow_delete = true;
        state.update_settings(settings).unwrap();
        let deleted = browse_remote_op(
            "127.0.0.1",
            addr.port(),
            serde_json::json!({ "type": "delete", "root": "disk", "path": "up.txt" }),
        )
        .await
        .unwrap();
        assert!(!external.join("up.txt").exists());
        let trash = deleted["trash"].as_str().unwrap();
        assert!(Path::new(trash).exists());
        assert!(state.download_dir().join(".mhft-audit.jsonl").exists());

        // 路径逃逸与未授权根一律拒绝。
        let escape = browse_list_page("127.0.0.1", addr.port(), "disk", "../etc", 0, 10).await;
        assert!(escape.is_err());
        let unknown = browse_list_page("127.0.0.1", addr.port(), "nope", "", 0, 10).await;
        assert!(unknown.is_err());

        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(external).await;
        let _ = fs::remove_dir_all(puller.download_dir()).await;
    }

    #[tokio::test]
    async fn conflict_policies_and_recursive_folder_transfer_work() {
        let (_state, dir, addr) = receiver("roots-conflict", true).await;
        let puller = AppState::new(temp_dir("roots-conflict-puller"), Vec::new(), false);
        let local = puller.download_dir().to_path_buf();
        std::fs::create_dir_all(local.join("pack/sub")).unwrap();
        std::fs::write(local.join("pack/a.txt"), b"alpha").unwrap();
        std::fs::write(local.join("pack/sub/b.txt"), b"beta").unwrap();
        std::fs::write(local.join("single.txt"), b"one").unwrap();

        let pushed = browse_push_any(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "pack",
            "share",
            "",
            "rename",
        )
        .await
        .unwrap();
        assert_eq!(pushed["count"].as_u64(), Some(2));
        assert_eq!(std::fs::read(dir.join("pack/a.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(dir.join("pack/sub/b.txt")).unwrap(), b"beta");

        browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "single.txt",
            "share",
            "",
            "rename",
        )
        .await
        .unwrap();
        std::fs::write(local.join("single.txt"), b"two").unwrap();
        browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "single.txt",
            "share",
            "",
            "rename",
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(dir.join("single.txt")).unwrap(), b"one");
        assert_eq!(std::fs::read(dir.join("single (1).txt")).unwrap(), b"two");

        let skipped = browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "single.txt",
            "share",
            "",
            "skip",
        )
        .await
        .unwrap_err();
        assert!(
            skipped.contains("已存在") || skipped.contains("跳过"),
            "{skipped}"
        );

        browse_push(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "single.txt",
            "share",
            "",
            "overwrite",
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(dir.join("single.txt")).unwrap(), b"two");
        assert_eq!(std::fs::read(dir.join("single (1).txt")).unwrap(), b"two");

        // 递归拉取文件夹到本机另一个子目录。
        let pulled = browse_pull_any(
            &puller,
            "127.0.0.1",
            addr.port(),
            "share",
            "pack",
            "share",
            "incoming",
            "rename",
        )
        .await
        .unwrap();
        assert_eq!(pulled["count"].as_u64(), Some(2));
        assert_eq!(
            std::fs::read(local.join("incoming/pack/a.txt")).unwrap(),
            b"alpha"
        );
        assert_eq!(
            std::fs::read(local.join("incoming/pack/sub/b.txt")).unwrap(),
            b"beta"
        );

        let _ = fs::remove_dir_all(dir).await;
        let _ = fs::remove_dir_all(&local).await;
    }
}
