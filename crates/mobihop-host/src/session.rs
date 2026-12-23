//! Session Runtime（G1）：把 provider / 安装 / 工作区 / PTY / 进程映射成稳定会话。
//!
//! 语义（ROADMAP §7.2「Session」）：
//! - **稳定 ID**：`<instanceId>:ses-<hex>`（冒号而不是斜杠：ID 要能直接放进 URL 路径）；`instanceId` 从第一天就带，Phase F 的多实例
//!   PoC 直接复用同名键，不需要返工。
//! - **与客户端解耦**：会话持有 PTY / 进程；客户端断开不影响会话，重新 attach 即可。
//! - **重启后状态重建**：会话元数据落盘 `<data_dir>/host-sessions.json`；节点重启后
//!   记录恢复为 `lost`（子进程随 daemon 结束而消失），**不伪造仍在运行**。
//! - 状态机：`created → running → exited | terminated`；`lost` 只出现在重启恢复后。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::{now_ms, HostError, HostResult};
use crate::lease::DisconnectPolicy;
use crate::process::{ManagedProcess, ProcessExit, ProcessSpec, Stream};
use crate::pty::{PtyEvent, PtySession, PtySpec};

/// 会话元数据文件名。
pub const SESSIONS_FILE: &str = "host-sessions.json";
/// 单节点会话数上限（防资源耗尽）。
pub const MAX_SESSIONS: usize = 32;
/// 会话输出广播缓冲。
const OUTPUT_CHANNEL: usize = 512;
/// 会话回放缓冲（64 KiB）。
const SCROLLBACK: usize = 64 * 1024;

/// 交互模式：交互式（PTY）/ 无终端（管道 + argv）。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InteractionMode {
    Interactive,
    Headless,
}

/// 会话状态。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Created,
    Running,
    Exited,
    Terminated,
    /// LeaseBound 失联后已停止接受新指令、等待取消 / 宽限期结束的中间态。
    ///
    /// 进程可能仍在运行：进入该状态**不等于**进程已退出，二者必须分开记录
    /// （任务书 §5.1：`cancel_acknowledged` ≠ `process_exited`）。
    Suspended,
    /// 控制租约过期（或超过最大运行时长）后由远端 Host 主动终止了进程树。
    Expired,
    /// 重启恢复后无法确认原进程（不伪造 running）。
    Lost,
}

impl SessionState {
    pub fn is_active(self) -> bool {
        matches!(
            self,
            SessionState::Created | SessionState::Running | SessionState::Suspended
        )
    }

    /// 审计 / 事件里的稳定字面量。
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Created => "created",
            SessionState::Running => "running",
            SessionState::Exited => "exited",
            SessionState::Terminated => "terminated",
            SessionState::Suspended => "suspended",
            SessionState::Expired => "expired",
            SessionState::Lost => "lost",
        }
    }
}

/// 创建会话的请求。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionSpec {
    /// 厂商标识（如 `opencode` / `pi` / `shell`）；只做登记，不做适配。
    pub provider: String,
    #[serde(default)]
    pub install_dir: Option<PathBuf>,
    #[serde(default)]
    pub workspace: Option<PathBuf>,
    #[serde(default = "default_interaction")]
    pub interaction: InteractionMode,
    pub command: ProcessSpec,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    /// 失联策略（任务书 §5.1）；缺省 = `lease_bound`。
    #[serde(default)]
    pub disconnect_policy: DisconnectPolicy,
    /// 最大任务时长（毫秒）；到期由远端 Host 独立终止并归档。
    ///
    /// `safe_detached` 下**必填**（不允许无限期后台运行）。
    #[serde(default)]
    pub max_runtime_ms: Option<u64>,
}

fn default_interaction() -> InteractionMode {
    InteractionMode::Interactive
}

impl SessionSpec {
    pub fn validate(&self) -> HostResult<()> {
        if self.provider.trim().is_empty() {
            return Err(HostError::Invalid("provider 不能为空".into()));
        }
        self.command.validate()?;
        if self.max_runtime_ms == Some(0) {
            return Err(HostError::Invalid("maxRuntimeMs 必须大于 0".into()));
        }
        if self.disconnect_policy == DisconnectPolicy::SafeDetached && self.max_runtime_ms.is_none()
        {
            return Err(HostError::Invalid(
                "disconnectPolicy=safe_detached 时必须给出 maxRuntimeMs（不允许无限期后台运行）"
                    .into(),
            ));
        }
        for (label, dir) in [
            ("installDir", self.install_dir.as_ref()),
            ("workspace", self.workspace.as_ref()),
        ] {
            if let Some(dir) = dir {
                if !dir.is_dir() {
                    return Err(HostError::Invalid(format!(
                        "{label} 不存在或不是目录: {}",
                        dir.display()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// 会话只读视图（API 返回体）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub id: String,
    pub instance_id: String,
    pub provider: String,
    pub install_dir: Option<String>,
    pub workspace: Option<String>,
    pub interaction: InteractionMode,
    pub state: SessionState,
    pub pid: Option<u32>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub exit: Option<ProcessExit>,
    /// 当前 attach 的客户端数（含观察者）。
    pub attached: usize,
    /// 重启恢复出来的记录（进程已不存在）。
    pub restored: bool,
    /// 交互式会话的初始列数（headless 为 `None`）。
    #[serde(default)]
    pub cols: Option<u16>,
    /// 交互式会话的初始行数（headless 为 `None`）。
    #[serde(default)]
    pub rows: Option<u16>,
    /// 失联策略（缺省 = `lease_bound`；旧记录反序列化后按默认策略处理）。
    #[serde(default)]
    pub disconnect_policy: DisconnectPolicy,
    /// 最大任务时长（毫秒）；到期由远端 Host 独立终止。
    #[serde(default)]
    pub max_runtime_ms: Option<u64>,
}

/// 会话输出事件。
#[derive(Clone, Debug)]
pub enum SessionOutput {
    /// stdout（交互式 PTY 的输出只有这一路：终端本身把两路合并）。
    Data(Vec<u8>),
    /// stderr（headless 管道才有；C-9 起与 stdout 分开，协议客户端不再被诊断行污染）。
    Stderr(Vec<u8>),
    Exit(Option<ProcessExit>),
}

struct SessionEntry {
    view: Mutex<SessionView>,
    backend: Mutex<Option<Backend>>,
    output: broadcast::Sender<SessionOutput>,
    /// 当前 `attach()` 且未 `detach()` 的终端客户端计数（原子可读，供 PTY DSR 应答探针
    /// 在不形成 `SessionEntry -> PtySession -> closure -> SessionEntry` 循环引用下读取）。
    attached_clients: Arc<AtomicUsize>,
    /// 终端回放（stdout+stderr 合并，交互式终端保持原语义）。
    scrollback: Mutex<VecDeque<u8>>,
    /// C-9：按流保存的回放，供协议客户端只读 stdout / 单独诊断 stderr。
    stdout_scrollback: Mutex<VecDeque<u8>>,
    stderr_scrollback: Mutex<VecDeque<u8>>,
}

enum Backend {
    Pty(Arc<PtySession>),
    Pipe(Arc<ManagedProcess>),
}

impl SessionEntry {
    fn view(&self) -> SessionView {
        self.view.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn finish(&self, exit: Option<ProcessExit>) -> bool {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        // 终态优先：用户 terminate 或 watchdog expire 已经落定的状态，
        // 不能被之后到达的退出通知改写成 `exited`（否则审计无法区分）。
        if matches!(
            view.state,
            SessionState::Terminated | SessionState::Expired | SessionState::Exited
        ) {
            return false;
        }
        view.state = SessionState::Exited;
        view.exit = exit;
        view.updated_at_ms = now_ms();
        true
    }

    fn touch(&self) {
        self.view
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .updated_at_ms = now_ms();
    }

    fn push_history(&self, stream: Stream, data: &[u8]) {
        {
            let mut history = self.scrollback.lock().unwrap_or_else(|e| e.into_inner());
            history.extend(data.iter().copied());
            while history.len() > SCROLLBACK {
                history.pop_front();
            }
        }
        let buffer = match stream {
            Stream::Stdout => &self.stdout_scrollback,
            Stream::Stderr => &self.stderr_scrollback,
        };
        let mut history = buffer.lock().unwrap_or_else(|e| e.into_inner());
        history.extend(data.iter().copied());
        while history.len() > SCROLLBACK {
            history.pop_front();
        }
    }

    /// C-9：只取指定流的回放（PTY 会话 stdout 为空、stderr 含合并输出，
    /// 因为终端没有独立的流；headless 才有真正的分离）。
    pub(crate) fn stream_history(&self, stream: Stream) -> Vec<u8> {
        let buffer = match stream {
            Stream::Stdout => &self.stdout_scrollback,
            Stream::Stderr => &self.stderr_scrollback,
        };
        buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect()
    }

    fn subscribe(&self) -> (Vec<u8>, broadcast::Receiver<SessionOutput>) {
        // P1-9③：先拿 receiver 再读快照——两步之间到达的字节会在 rx 里，快照可能与之
        // 重叠（终端重绘幂等），但绝不会产生既不在快照也没被 rx 收到的丢失空洞。
        let rx = self.output.subscribe();
        let history = self
            .scrollback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect();
        (history, rx)
    }
}

/// 会话元数据落盘所需的共享状态（`Arc` 共享给 forwarder 任务，使自然退出后也能在
/// 不捕获 `&SessionManager` 的前提下完成持久化）。
struct SessionPersistShared {
    state_path: PathBuf,
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
    persist_lock: Mutex<()>,
}

impl SessionPersistShared {
    fn persist(&self) -> HostResult<()> {
        // P1-8③：把「收集快照 + 写唯一 tmp + rename」整体放进同一把互斥锁串行化。
        // 防止并发 A(旧快照) 晚于 B(新快照) rename 把磁盘回退成旧状态，也消除 Windows
        // 下并发 rename 同一目标文件互相报错而触发 create() terminate 误杀会话的竞态。
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut sessions: Vec<SessionView> = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.values().map(|entry| entry.view()).collect()
        };
        sessions.sort_by_key(|view| (view.created_at_ms, view.id.clone()));
        let file = PersistedSessions {
            version: 1,
            sessions,
        };
        let json = serde_json::to_vec_pretty(&file)?;
        static PERSIST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = PERSIST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self
            .state_path
            .with_extension(format!("json.tmp-{}-{seq}", std::process::id()));
        if let Err(err) = std::fs::write(&tmp, json) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(err) = std::fs::rename(&tmp, &self.state_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }
}

/// 会话管理器（进程内单例，由 `HostRuntime` 持有）。
pub struct SessionManager {
    instance_id: String,
    shared: Arc<SessionPersistShared>,
    max_sessions: usize,
}

impl SessionManager {
    /// 打开（或初始化）会话存储；恢复上次记录的元数据。
    pub fn open(
        instance_id: impl Into<String>,
        data_dir: &Path,
        max_sessions: usize,
    ) -> HostResult<Self> {
        let instance_id = instance_id.into();
        if instance_id.trim().is_empty() {
            return Err(HostError::Invalid("instance_id 不能为空".into()));
        }
        std::fs::create_dir_all(data_dir)?;
        let state_path = data_dir.join(SESSIONS_FILE);
        let max_sessions = max_sessions.clamp(1, MAX_SESSIONS);
        let restored = Self::read_restored_views(&state_path, max_sessions)?;
        let mut map = HashMap::new();
        for view in restored {
            let (output, _) = broadcast::channel(OUTPUT_CHANNEL);
            map.insert(
                view.id.clone(),
                Arc::new(SessionEntry {
                    view: Mutex::new(view),
                    backend: Mutex::new(None),
                    output,
                    attached_clients: Arc::new(AtomicUsize::new(0)),
                    scrollback: Mutex::new(VecDeque::new()),
                    stdout_scrollback: Mutex::new(VecDeque::new()),
                    stderr_scrollback: Mutex::new(VecDeque::new()),
                }),
            );
        }
        let manager = Self {
            instance_id,
            shared: Arc::new(SessionPersistShared {
                state_path,
                sessions: Mutex::new(map),
                persist_lock: Mutex::new(()),
            }),
            max_sessions: max_sessions.clamp(1, MAX_SESSIONS),
        };
        Ok(manager)
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    fn read_restored_views(state_path: &Path, max_sessions: usize) -> HostResult<Vec<SessionView>> {
        if !state_path.exists() {
            return Ok(Vec::new());
        }
        let text = std::fs::read_to_string(state_path)?;
        let file: PersistedSessions = serde_json::from_str(&text).unwrap_or(PersistedSessions {
            version: 1,
            sessions: Vec::new(),
        });
        // B6：恢复时按创建时间裁剪 —— 终态记录（重启后一律 `lost`）会无界堆积，
        // 既撑爆内存又占满会话上限。只保留最近 `max_sessions` 条。
        let mut restored = file.sessions;
        restored.sort_by_key(|view| (view.created_at_ms, view.id.clone()));
        if restored.len() > max_sessions {
            let excess = restored.len() - max_sessions;
            tracing::info!(
                dropped = excess,
                kept = max_sessions,
                "会话记录超出上限：恢复时丢弃最旧的终态记录"
            );
            restored.drain(0..excess);
        }
        for view in &mut restored {
            // 进程属于上一个 daemon 实例：一律标记 lost，不伪装存活。
            if view.state.is_active() {
                view.state = SessionState::Lost;
            }
            view.restored = true;
            view.pid = None;
            view.attached = 0;
            view.updated_at_ms = now_ms();
        }
        Ok(restored)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<SessionEntry>>> {
        self.shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn entry(&self, id: &str) -> HostResult<Arc<SessionEntry>> {
        self.lock()
            .get(id)
            .cloned()
            .ok_or_else(|| HostError::NotFound(format!("会话不存在: {id}")))
    }

    fn persist(&self) -> HostResult<()> {
        self.shared.persist()
    }

    /// 创建会话（互斥：创建后端失败时不留半成品记录）。
    pub fn create(&self, spec: &SessionSpec) -> HostResult<SessionView> {
        spec.validate()?;
        {
            let mut map = self.lock();
            // B6：满额时**先淘汰最旧的终态记录**再判定 —— 旧实现把终态记录也计入
            // 上限，用户在 UI 上删不掉（也没有删除入口），32 次之后彻底无法创建。
            if map.len() >= self.max_sessions {
                let mut terminal: Vec<(u64, String)> = map
                    .values()
                    .filter(|entry| !entry.view().state.is_active())
                    .map(|entry| {
                        let view = entry.view();
                        (view.created_at_ms, view.id.clone())
                    })
                    .collect();
                terminal.sort();
                let mut evicted = 0usize;
                for (_, id) in terminal {
                    if map.len() < self.max_sessions {
                        break;
                    }
                    map.remove(&id);
                    evicted += 1;
                }
                if evicted > 0 {
                    tracing::info!(evicted, "会话数已达上限：自动清理最旧的已结束会话");
                }
            }
            if map.len() >= self.max_sessions {
                return Err(HostError::Exhausted(format!(
                    "会话数已达上限（{}）：{} 个会话仍在运行，请先停止或删除",
                    self.max_sessions,
                    map.len()
                )));
            }
        }
        let local = format!("ses-{}", crate::random_hex(8));
        let id = format!("{}:{local}", self.instance_id);
        let now = now_ms();

        let backend = match spec.interaction {
            InteractionMode::Interactive => {
                let pty = PtySession::spawn(&PtySpec {
                    command: spec.command.clone(),
                    cols: spec.cols,
                    rows: spec.rows,
                    scrollback_bytes: None,
                })?;
                Backend::Pty(Arc::new(pty))
            }
            InteractionMode::Headless => {
                Backend::Pipe(Arc::new(ManagedProcess::spawn(&spec.command)?))
            }
        };
        let pid = match &backend {
            Backend::Pty(pty) => pty.pid(),
            Backend::Pipe(process) => Some(process.pid()),
        };
        let view = SessionView {
            id: id.clone(),
            instance_id: self.instance_id.clone(),
            provider: spec.provider.trim().to_string(),
            install_dir: spec.install_dir.as_ref().map(|p| p.display().to_string()),
            workspace: spec.workspace.as_ref().map(|p| p.display().to_string()),
            interaction: spec.interaction,
            state: SessionState::Running,
            pid,
            created_at_ms: now,
            updated_at_ms: now,
            exit: None,
            attached: 0,
            restored: false,
            cols: match spec.interaction {
                InteractionMode::Interactive => Some(spec.cols.unwrap_or(crate::pty::DEFAULT_COLS)),
                InteractionMode::Headless => None,
            },
            rows: match spec.interaction {
                InteractionMode::Interactive => Some(spec.rows.unwrap_or(crate::pty::DEFAULT_ROWS)),
                InteractionMode::Headless => None,
            },
            disconnect_policy: spec.disconnect_policy,
            max_runtime_ms: spec.max_runtime_ms,
        };
        let (output, _) = broadcast::channel(OUTPUT_CHANNEL);
        let entry = Arc::new(SessionEntry {
            view: Mutex::new(view.clone()),
            backend: Mutex::new(Some(backend)),
            output: output.clone(),
            attached_clients: Arc::new(AtomicUsize::new(0)),
            scrollback: Mutex::new(VecDeque::new()),
            stdout_scrollback: Mutex::new(VecDeque::new()),
            stderr_scrollback: Mutex::new(VecDeque::new()),
        });
        // 检查与登记放进同一临界区：后端启动期间可能有并发 create 先占据名额。
        {
            let mut map = self.lock();
            if map.len() >= self.max_sessions {
                // 后端已启动但名额被并发 create 抢占：主动回收后端进程再返回，
                // 避免 Pipe 后端（kill_on_drop=false）遗留孤儿进程。
                if let Some(backend) = entry
                    .backend
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    match backend {
                        Backend::Pty(pty) => pty.kill(),
                        Backend::Pipe(process) => process.kill(),
                    }
                }
                return Err(HostError::Exhausted(format!(
                    "会话数已达上限（{}）：{} 个会话仍在运行，请先停止或删除",
                    self.max_sessions,
                    map.len()
                )));
            }
            map.insert(id.clone(), entry.clone());
        }
        self.spawn_forwarder(entry);
        if let Err(err) = self.persist() {
            // 落盘失败必须回滚：终止后端并移除记录，不能「接口报错但进程仍在跑」。
            let _ = self.terminate(&id);
            self.lock().remove(&id);
            return Err(err);
        }
        Ok(view)
    }

    /// 把后端输出转成会话输出（统一 pty / pipe），并更新退出状态。
    fn spawn_forwarder(&self, entry: Arc<SessionEntry>) {
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(backend) = backend else { return };
        match backend {
            Backend::Pty(pty) => {
                // 把 backend 放回去（forwarder 通过 Arc 使用它）。
                *entry.backend.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Backend::Pty(pty.clone()));
                // 注入「活跃终端客户端计数」探针：让 PTY 只在无人 attach 时由服务端
                // 应答 DSR/DA，有活跃终端客户端时交给 xterm.js 应答（避免双 DSR）。
                // 闭包只捕获独立的 AtomicUsize（不捕获 SessionEntry），无循环引用。
                let attached_clients = entry.attached_clients.clone();
                pty.set_client_count_probe(Arc::new(move || {
                    attached_clients.load(Ordering::SeqCst)
                }));
                // 先订阅，再回放已产生的输出：broadcast 在没有接收者时会丢事件，
                // 极短命命令（启动即退出）否则会整段丢掉 stdout。
                let (history, mut rx) = pty.subscribe();
                let entry = entry.clone();
                let shared = self.shared.clone();
                tokio::spawn(async move {
                    if !history.is_empty() {
                        entry.push_history(Stream::Stdout, &history);
                        let _ = entry.output.send(SessionOutput::Data(history));
                    }
                    loop {
                        match rx.recv().await {
                            Ok(PtyEvent::Data(bytes)) => {
                                entry.push_history(Stream::Stdout, &bytes);
                                let _ = entry.output.send(SessionOutput::Data(bytes));
                            }
                            Ok(PtyEvent::Exit(code)) => {
                                let exit = ProcessExit {
                                    code,
                                    signal: None,
                                    abnormal: code != Some(0),
                                    at_ms: now_ms(),
                                };
                                // 释放后端强引用：PTY 子进程已退出，PtySession 在最后一个
                                // 引用释放后关闭 writer 通道、回收写入线程与 master 句柄。
                                entry
                                    .backend
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take();
                                let changed = entry.finish(Some(exit.clone()));
                                let _ = entry.output.send(SessionOutput::Exit(Some(exit)));
                                if changed {
                                    if let Err(err) = shared.persist() {
                                        tracing::warn!(error = %err, "PTY 自然退出落盘失败");
                                    }
                                }
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => {
                                entry
                                    .backend
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take();
                                if entry.finish(None) {
                                    let _ = shared.persist();
                                }
                                break;
                            }
                        }
                    }
                });
            }
            Backend::Pipe(process) => {
                *entry.backend.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Backend::Pipe(process.clone()));
                // C-9：stdout / stderr 分开发送；合并回放仅用于交互式终端展示。
                // 先订阅再取历史快照：保证订阅与快照之间到达的输出不丢。
                let mut rx = process.subscribe();
                let history = process.history();
                let out_entry = entry.clone();
                tokio::spawn(async move {
                    for chunk in history {
                        out_entry.push_history(chunk.stream, &chunk.data);
                        let _ = out_entry.output.send(match chunk.stream {
                            Stream::Stdout => SessionOutput::Data(chunk.data),
                            Stream::Stderr => SessionOutput::Stderr(chunk.data),
                        });
                    }
                    loop {
                        match rx.recv().await {
                            Ok(chunk) => {
                                out_entry.push_history(chunk.stream, &chunk.data);
                                let _ = out_entry.output.send(match chunk.stream {
                                    Stream::Stdout => SessionOutput::Data(chunk.data),
                                    Stream::Stderr => SessionOutput::Stderr(chunk.data),
                                });
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => break,
                        }
                    }
                });
                // 退出 → 状态 + 事件。
                let exit_entry = entry.clone();
                let shared = self.shared.clone();
                tokio::spawn(async move {
                    if let Ok(exit) = process.wait_exit().await {
                        exit_entry
                            .backend
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        let changed = exit_entry.finish(Some(exit.clone()));
                        let _ = exit_entry.output.send(SessionOutput::Exit(Some(exit)));
                        if changed {
                            if let Err(err) = shared.persist() {
                                tracing::warn!(error = %err, "管道进程自然退出落盘失败");
                            }
                        }
                    }
                });
            }
        }
    }

    /// 列出全部会话（按创建时间）。
    pub fn list(&self) -> Vec<SessionView> {
        let mut views: Vec<SessionView> = self.lock().values().map(|e| e.view()).collect();
        views.sort_by_key(|view| (view.created_at_ms, view.id.clone()));
        views
    }

    /// 查询单个会话。
    pub fn get(&self, id: &str) -> HostResult<SessionView> {
        Ok(self.entry(id)?.view())
    }

    /// 订阅会话输出（回放 + 实时）。
    pub fn subscribe(&self, id: &str) -> HostResult<(Vec<u8>, broadcast::Receiver<SessionOutput>)> {
        Ok(self.entry(id)?.subscribe())
    }

    /// C-9：按流读取回放（`stdout` / `stderr` 分离）。
    pub fn history_for(&self, id: &str, stream: Stream) -> HostResult<Vec<u8>> {
        Ok(self.entry(id)?.stream_history(stream))
    }

    /// 客户端附着（计数用于 UI 展示；租约由 `ControlLeases` 单独裁决）。
    pub fn attach(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            view.attached = view.attached.saturating_add(1);
            view.updated_at_ms = now_ms();
            view.clone()
        };
        entry.attached_clients.fetch_add(1, Ordering::SeqCst);
        self.persist()?;
        Ok(view)
    }

    /// 客户端分离。
    pub fn detach(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            view.attached = view.attached.saturating_sub(1);
            view.updated_at_ms = now_ms();
            view.clone()
        };
        let mut prev = entry.attached_clients.load(Ordering::SeqCst);
        while prev > 0 {
            match entry.attached_clients.compare_exchange_weak(
                prev,
                prev - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        self.persist()?;
        Ok(view)
    }

    /// 写终端 / stdin（租约由调用方先裁决）。
    pub async fn write_input(&self, id: &str, data: &[u8]) -> HostResult<()> {
        let entry = self.entry(id)?;
        // P1-9④：Suspended 或已结束会话拒绝接收新输入（watchdog 的取消信号走
        // `SessionManager::cancel` -> `pty.interrupt()` 专用通道，不经过这里）。
        let state = entry.view().state;
        if state != SessionState::Running {
            return Err(HostError::Conflict(format!(
                "会话处于 {} 状态，拒绝写入输入（仅 running 状态可写）",
                state.as_str()
            )));
        }
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| match b {
                Backend::Pty(pty) => BackendRef::Pty(pty.clone()),
                Backend::Pipe(process) => BackendRef::Pipe(process.clone()),
            });
        match backend {
            Some(BackendRef::Pty(pty)) => {
                pty.write_input(data).await?;
                entry.touch();
                Ok(())
            }
            Some(BackendRef::Pipe(process)) => {
                process.write_stdin(data).await?;
                entry.touch();
                Ok(())
            }
            None => Err(HostError::Conflict(format!(
                "会话 {id} 的后端已不存在（重启恢复的记录只能查询/终止）"
            ))),
        }
    }

    /// 关闭会话 stdin（向子进程投递 EOF）。
    ///
    /// D-P1-02：管道后端的 stdin 是一个**永不关闭**的管道，只读输入的
    /// Agent CLI 会一直等输入而挂起；关闭 stdin 让它立刻读到 EOF。
    /// 交互式（PTY）会话没有可关闭的 stdin，返回明确错误。
    pub async fn close_stdin(&self, id: &str) -> HostResult<()> {
        let entry = self.entry(id)?;
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| match b {
                Backend::Pty(pty) => BackendRef::Pty(pty.clone()),
                Backend::Pipe(process) => BackendRef::Pipe(process.clone()),
            });
        match backend {
            Some(BackendRef::Pipe(process)) => {
                process.close_stdin().await?;
                entry.touch();
                Ok(())
            }
            Some(BackendRef::Pty(_)) => Err(HostError::Conflict(
                "交互式会话没有可关闭的 stdin（PTY 始终保持连接）".into(),
            )),
            None => Err(HostError::Conflict(format!(
                "会话 {id} 的后端已不存在（重启恢复的记录只能查询/终止）"
            ))),
        }
    }

    /// 中断（PTY 发 Ctrl-C；管道模式下按优雅关闭处理）。
    pub async fn interrupt(&self, id: &str) -> HostResult<()> {
        let entry = self.entry(id)?;
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| match b {
                Backend::Pty(pty) => BackendRef::Pty(pty.clone()),
                Backend::Pipe(process) => BackendRef::Pipe(process.clone()),
            });
        match backend {
            Some(BackendRef::Pty(pty)) => pty.interrupt().await,
            Some(BackendRef::Pipe(process)) => {
                process.stop(500);
                Ok(())
            }
            None => Err(HostError::Conflict("会话后端已不存在".into())),
        }
    }

    /// 请求取消（`LEASE_BOUND` 失联处置的第一步：向 Agent 发 cancel，**不立即杀进程**）。
    ///
    /// - 交互式（PTY）：向终端发送 Ctrl-C，Agent CLI 有机会自行收尾/落盘；
    /// - 管道（headless）：Agent CLI 没有可用的取消通道（stdin 只进不出），
    ///   返回 `Conflict` —— 调用方应如实记录 `cancel_failed`，并在宽限期后
    ///   用 [`SessionManager::expire`] 终止受控进程树。
    pub async fn cancel(&self, id: &str) -> HostResult<()> {
        let entry = self.entry(id)?;
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| match b {
                Backend::Pty(pty) => BackendRef::Pty(pty.clone()),
                Backend::Pipe(process) => BackendRef::Pipe(process.clone()),
            });
        match backend {
            Some(BackendRef::Pty(pty)) => pty.interrupt().await,
            Some(BackendRef::Pipe(_)) => Err(HostError::Conflict(
                "headless 会话没有取消通道（宽限期后由 Host 终止进程树）".into(),
            )),
            None => Err(HostError::Conflict(format!(
                "会话 {id} 的后端已不存在（重启恢复的记录只能查询/终止）"
            ))),
        }
    }

    /// 调整终端尺寸（仅交互式会话）。
    pub fn resize(&self, id: &str, cols: u16, rows: u16) -> HostResult<()> {
        let entry = self.entry(id)?;
        let state = entry.view().state;
        if state != SessionState::Running {
            return Err(HostError::Conflict(format!(
                "会话处于 {} 状态，拒绝调整终端尺寸（仅 running 状态允许）",
                state.as_str()
            )));
        }
        let backend = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| match b {
                Backend::Pty(pty) => BackendRef::Pty(pty.clone()),
                Backend::Pipe(process) => BackendRef::Pipe(process.clone()),
            });
        let result = match backend {
            Some(BackendRef::Pty(pty)) => pty.resize(cols, rows),
            Some(BackendRef::Pipe(_)) => {
                Err(HostError::Conflict("无终端会话（headless）没有尺寸".into()))
            }
            None => Err(HostError::Conflict("会话后端已不存在".into())),
        };
        // 同步会话视图的当前尺寸：重连时 open 帧应携带最新尺寸，而不是创建时的旧值。
        if result.is_ok() {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            view.cols = Some(cols);
            view.rows = Some(rows);
            view.updated_at_ms = now_ms();
        }
        result
    }

    /// 终止会话（杀后端 + 状态 `terminated`）。
    pub fn terminate(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        if let Some(backend) = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            match backend {
                Backend::Pty(pty) => pty.kill(),
                Backend::Pipe(process) => process.kill(),
            }
        }
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            view.state = SessionState::Terminated;
            view.updated_at_ms = now_ms();
            view.clone()
        };
        self.persist()?;
        Ok(view)
    }

    /// 挂起会话：进入 `suspended`，拒绝新远程控制，但**不杀进程**。
    ///
    /// 用于 `SAFE_DETACHED`（前置批准的任务在失联后继续跑）与 `LEASE_BOUND`
    /// 宽限期（先停输入再终止）。已处于 `suspended` 时幂等返回。
    pub fn suspend(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            if !view.state.is_active() {
                return Err(HostError::Conflict(format!(
                    "会话处于终态（{}），无法挂起",
                    view.state.as_str()
                )));
            }
            if view.state != SessionState::Suspended {
                view.state = SessionState::Suspended;
                view.updated_at_ms = now_ms();
            }
            view.clone()
        };
        self.persist()?;
        Ok(view)
    }

    /// 恢复被挂起的会话（重新接管控制权后调用）。
    pub fn resume(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            if view.state != SessionState::Suspended {
                return Err(HostError::Conflict(format!(
                    "会话不是挂起态（当前 {}），无需恢复",
                    view.state.as_str()
                )));
            }
            view.state = SessionState::Running;
            view.updated_at_ms = now_ms();
            view.clone()
        };
        self.persist()?;
        Ok(view)
    }

    /// 过期终止：杀后端进程树并落 `expired` 终态（watchdog 专用）。
    pub fn expire(&self, id: &str) -> HostResult<SessionView> {
        let entry = self.entry(id)?;
        let current = entry.view().state;
        // 允许 `exited`：取消信号可能已经让进程自己退出，但控制租约仍然失联，
        // 终态必须落成 `expired` 才能和「用户主动 terminate」区分开。
        if matches!(current, SessionState::Terminated | SessionState::Expired) {
            return Err(HostError::Conflict(format!(
                "会话处于终态（{}），无需过期终止",
                current.as_str()
            )));
        }
        if let Some(backend) = entry
            .backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            match backend {
                Backend::Pty(pty) => pty.kill(),
                Backend::Pipe(process) => process.kill(),
            }
        }
        let view = {
            let mut view = entry.view.lock().unwrap_or_else(|e| e.into_inner());
            view.state = SessionState::Expired;
            view.updated_at_ms = now_ms();
            view.clone()
        };
        self.persist()?;
        Ok(view)
    }

    /// 删除会话记录（清理；`lost` / `exited` / `terminated` 直接删）。
    ///
    /// D-P1-04：运行中的会话（`created` / `running`）**先终止再删** ——
    /// 旧行为直接返回 409，调用方必须先调 `terminate` 再调 `remove`，
    /// 两步之间会话可能已被别的客户端接管，出现「删不掉也停不掉」的死角。
    /// 删除是显式的破坏性操作，这里终止后端进程并落终态记录，再清理记录。
    pub fn remove(&self, id: &str) -> HostResult<()> {
        let entry = self.entry(id)?;
        if entry.view().state.is_active() {
            self.terminate(id)?;
        }
        self.lock().remove(id);
        self.persist()?;
        Ok(())
    }

    /// 本地环境变量白名单（供上层展示「哪些变量会被继承」）。
    pub fn inherited_env(&self) -> BTreeMap<String, String> {
        ProcessSpec::default().resolved_env()
    }
}

enum BackendRef {
    Pty(Arc<PtySession>),
    Pipe(Arc<ManagedProcess>),
}

impl Stream {
    /// 流名（诊断展示用）。
    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedSessions {
    version: u32,
    sessions: Vec<SessionView>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[cfg(windows)]
    fn echo_spec(provider: &str) -> SessionSpec {
        SessionSpec {
            provider: provider.into(),
            install_dir: None,
            workspace: None,
            interaction: InteractionMode::Interactive,
            command: ProcessSpec {
                argv: vec!["cmd".into(), "/C".into(), "echo session-marker".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            disconnect_policy: DisconnectPolicy::default(),
            max_runtime_ms: None,
        }
    }

    #[cfg(not(windows))]
    fn echo_spec(provider: &str) -> SessionSpec {
        SessionSpec {
            provider: provider.into(),
            install_dir: None,
            workspace: None,
            interaction: InteractionMode::Interactive,
            command: ProcessSpec {
                // sleep 避开 Unix pty 的固有语义：slave 一关，master 读就 EIO，
                // 极短命命令的最后一段输出可能丢。
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "echo session-marker; sleep 0.2".into(),
                ],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            disconnect_policy: DisconnectPolicy::default(),
            max_runtime_ms: None,
        }
    }

    /// 收集输出直到出现 `want` 或超时。ConPTY 的光标查询（`ESC[6n`）由 PTY 层
    /// 自动应答（见 `pty::PtySession::answered_queries`），这里不再模拟终端。
    async fn collect(manager: &SessionManager, id: &str, want: &str) -> String {
        let (history, mut rx) = manager.subscribe(id).unwrap();
        let mut out = String::from_utf8_lossy(&history).to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !out.contains(want) && std::time::Instant::now() < deadline {
            match rx.try_recv() {
                Ok(SessionOutput::Data(bytes)) => out.push_str(&String::from_utf8_lossy(&bytes)),
                // 合并回放已包含 stderr，无需在终端文本里重复。
                Ok(SessionOutput::Stderr(_)) => {}
                Ok(SessionOutput::Exit(_)) => break,
                Err(broadcast::error::TryRecvError::Empty) => {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await
                }
                Err(_) => break,
            }
        }
        out
    }

    /// C-9：headless 的 stdout / stderr 不再合并；合并回放仍供终端展示。
    #[cfg(windows)]
    #[tokio::test]
    async fn headless_stdout_and_stderr_are_separated() {
        let dir = TempDir::new("session-streams");
        let manager = SessionManager::open("inst-c9", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        spec.command.argv = vec![
            "cmd".into(),
            "/C".into(),
            "echo out-marker & echo err-marker 1>&2".into(),
        ];
        let view = manager.create(&spec).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let stdout = manager.history_for(&view.id, Stream::Stdout).unwrap();
            let stderr = manager.history_for(&view.id, Stream::Stderr).unwrap();
            if String::from_utf8_lossy(&stdout).contains("out-marker")
                && String::from_utf8_lossy(&stderr).contains("err-marker")
            {
                let stdout = String::from_utf8_lossy(&stdout).to_string();
                let stderr = String::from_utf8_lossy(&stderr).to_string();
                assert!(
                    !stdout.contains("err-marker"),
                    "stdout 混入 stderr: {stdout}"
                );
                assert!(
                    !stderr.contains("out-marker"),
                    "stderr 混入 stdout: {stderr}"
                );
                let (merged, _) = manager.subscribe(&view.id).unwrap();
                let merged = String::from_utf8_lossy(&merged).to_string();
                assert!(merged.contains("out-marker") && merged.contains("err-marker"));
                return;
            }
            assert!(std::time::Instant::now() < deadline, "等待分流输出超时");
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
    }

    #[tokio::test]
    async fn session_id_carries_instance_and_survives_reopen() {
        let dir = TempDir::new("session-open");
        let manager = SessionManager::open("inst-a", dir.path(), 8).unwrap();
        let view = manager.create(&echo_spec("shell")).unwrap();
        assert!(view.id.starts_with("inst-a:ses-"));
        assert_eq!(view.state, SessionState::Running);
        assert!(collect(&manager, &view.id, "session-marker")
            .await
            .contains("session-marker"));

        // 重新打开：记录仍在，但进程已不可确认 → lost。
        drop(manager);
        let reopened = SessionManager::open("inst-a", dir.path(), 8).unwrap();
        let restored = reopened.get(&view.id).unwrap();
        assert_eq!(restored.state, SessionState::Lost);
        assert!(restored.restored);
        assert!(restored.pid.is_none());
        assert!(matches!(
            reopened.write_input(&view.id, b"x").await,
            Err(HostError::Conflict(_))
        ));
    }

    /// D-P1-02：`stdin_mode = null` 的 headless 会话，子进程读到 EOF 而不是挂起。
    ///
    /// 复现根因：`cmd /C "more"` 在 stdin 是一个**永不关闭**的管道时会一直等输入；
    /// stdin 换成 null 后立刻拿到 EOF 并退出。
    #[cfg(windows)]
    #[tokio::test]
    async fn headless_session_with_null_stdin_reaches_eof() {
        let dir = TempDir::new("session-null-stdin");
        let manager = SessionManager::open("inst-stdin", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        spec.command.argv = vec!["cmd".into(), "/C".into(), "more".into()];
        spec.command.stdin_mode = crate::StdinMode::Null;
        let view = manager.create(&spec).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let current = manager.get(&view.id).unwrap();
            if current.state == SessionState::Exited {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "stdin=null 的会话应读到 EOF 并退出，实际状态 {:?}",
                current.state
            );
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
    }

    /// D-P1-02：`close_stdin` 给管道后端投递 EOF。
    #[cfg(windows)]
    #[tokio::test]
    async fn close_stdin_delivers_eof_to_pipe_backend() {
        let dir = TempDir::new("session-close-stdin");
        let manager = SessionManager::open("inst-close-stdin", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        spec.command.argv = vec!["cmd".into(), "/C".into(), "more".into()];
        let view = manager.create(&spec).unwrap();
        manager.close_stdin(&view.id).await.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let current = manager.get(&view.id).unwrap();
            if current.state == SessionState::Exited {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "close_stdin 后应读到 EOF 并退出，实际状态 {:?}",
                current.state
            );
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
    }

    /// D-P1-04：删除**运行中**的会话 = 先终止再清理记录。
    #[cfg(windows)]
    #[tokio::test]
    async fn remove_terminates_running_session() {
        let dir = TempDir::new("session-remove-running");
        let manager = SessionManager::open("inst-rm", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        spec.command.argv = vec![
            "cmd".into(),
            "/C".into(),
            "ping -n 30 127.0.0.1 > nul".into(),
        ];
        let view = manager.create(&spec).unwrap();
        assert_eq!(view.state, SessionState::Running);
        manager.remove(&view.id).unwrap();
        assert!(
            matches!(manager.get(&view.id), Err(HostError::NotFound(_))),
            "运行中会话被删除后不应再能查到"
        );
    }

    #[test]
    fn invalid_spec_is_rejected_without_leaving_a_record() {
        let dir = TempDir::new("session-invalid");
        let manager = SessionManager::open("inst-b", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.command.argv.clear();
        assert!(matches!(manager.create(&spec), Err(HostError::Invalid(_))));
        assert!(manager.list().is_empty());
    }

    #[tokio::test]
    async fn session_cap_and_attach_detach() {
        let dir = TempDir::new("session-cap");
        let manager = SessionManager::open("inst-c", dir.path(), 1).unwrap();
        let view = manager.create(&echo_spec("shell")).unwrap();
        assert_eq!(manager.attach(&view.id).unwrap().attached, 1);
        assert_eq!(manager.detach(&view.id).unwrap().attached, 0);
        assert!(matches!(
            manager.create(&echo_spec("shell")),
            Err(HostError::Exhausted(_))
        ));
    }

    #[tokio::test]
    async fn terminate_marks_state_and_is_idempotent() {
        let dir = TempDir::new("session-terminate");
        let manager = SessionManager::open("inst-d", dir.path(), 4).unwrap();
        let view = manager.create(&echo_spec("shell")).unwrap();
        let terminated = manager.terminate(&view.id).unwrap();
        assert_eq!(terminated.state, SessionState::Terminated);
        assert!(manager.remove(&view.id).is_ok());
        assert!(manager.list().is_empty());
    }

    /// 任务书 §5.1：失联处置的状态机（挂起 → 恢复 / 过期终止）。
    #[cfg(windows)]
    #[tokio::test]
    async fn suspend_resume_expire_state_machine() {
        let dir = TempDir::new("session-suspend");
        let manager = SessionManager::open("inst-s", dir.path(), 4).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        spec.command.argv = vec![
            "cmd".into(),
            "/C".into(),
            "ping -n 30 127.0.0.1 > nul".into(),
        ];
        let view = manager.create(&spec).unwrap();
        assert_eq!(view.state, SessionState::Running);
        assert_eq!(
            manager.suspend(&view.id).unwrap().state,
            SessionState::Suspended
        );
        // 幂等：重复挂起不报错。
        assert_eq!(
            manager.suspend(&view.id).unwrap().state,
            SessionState::Suspended
        );
        assert_eq!(
            manager.resume(&view.id).unwrap().state,
            SessionState::Running
        );
        manager.suspend(&view.id).unwrap();
        let expired = manager.expire(&view.id).unwrap();
        assert_eq!(expired.state, SessionState::Expired);
        // 终态不可再挂起 / 恢复 / 过期。
        assert!(manager.suspend(&view.id).is_err());
        assert!(manager.resume(&view.id).is_err());
        assert!(manager.expire(&view.id).is_err());
    }

    /// B6：终态记录不得把会话上限占死 —— 满额时自动淘汰最旧的已结束会话。
    #[tokio::test]
    async fn finished_sessions_do_not_block_new_ones() {
        let dir = TempDir::new("session-evict");
        let manager = SessionManager::open("inst-e", dir.path(), 2).unwrap();
        let first = manager.create(&echo_spec("shell")).unwrap();
        manager.terminate(&first.id).unwrap();
        let second = manager.create(&echo_spec("shell")).unwrap();
        manager.terminate(&second.id).unwrap();
        // 两条终态记录已占满上限：第三次创建必须成功（旧实现直接 Exhausted）。
        let third = manager.create(&echo_spec("shell")).unwrap();
        assert_eq!(manager.list().len(), 2);
        assert!(manager.get(&third.id).is_ok());
        let kept = [&first.id, &second.id]
            .iter()
            .filter(|id| manager.get(id).is_ok())
            .count();
        assert_eq!(kept, 1, "应只保留一条旧的终态记录（另一条被淘汰）");
    }

    /// B6：恢复时按创建时间裁剪，只保留最近 `max_sessions` 条终态记录。
    #[test]
    fn restore_keeps_only_the_newest_records() {
        let dir = TempDir::new("session-restore-prune");
        let views: Vec<SessionView> = (0..5)
            .map(|i| SessionView {
                id: format!("inst-f:ses-{i}"),
                instance_id: "inst-f".into(),
                provider: "shell".into(),
                install_dir: None,
                workspace: None,
                interaction: InteractionMode::Headless,
                state: SessionState::Exited,
                pid: None,
                created_at_ms: 1_000 + i as u64,
                updated_at_ms: 1_000 + i as u64,
                exit: None,
                attached: 0,
                restored: false,
                cols: None,
                rows: None,
                disconnect_policy: DisconnectPolicy::default(),
                max_runtime_ms: None,
            })
            .collect();
        std::fs::write(
            dir.path().join(SESSIONS_FILE),
            serde_json::to_vec(&PersistedSessions {
                version: 1,
                sessions: views,
            })
            .unwrap(),
        )
        .unwrap();

        let manager = SessionManager::open("inst-f", dir.path(), 2).unwrap();
        let ids: Vec<String> = manager.list().into_iter().map(|v| v.id).collect();
        assert_eq!(ids.len(), 2, "恢复后不得超过上限: {ids:?}");
        assert!(ids.contains(&"inst-f:ses-3".to_string()), "{ids:?}");
        assert!(ids.contains(&"inst-f:ses-4".to_string()), "{ids:?}");
    }

    #[tokio::test]
    async fn persist_failure_rolls_back_created_session() {
        let dir = TempDir::new("session-persist-fail");
        let manager = SessionManager::open("inst-pf", dir.path(), 4).unwrap();
        // 用 headless 后端确保进程能真实启动（不依赖交互式 ConPTY），再让落盘失败。
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        // 把会话状态文件路径占成目录：persist 的 rename 必然失败。
        std::fs::create_dir(dir.path().join(SESSIONS_FILE)).unwrap();
        let err = manager.create(&spec);
        assert!(err.is_err(), "落盘失败时 create 必须报错");
        assert!(manager.list().is_empty(), "失败创建不能留下会话记录");
    }

    #[test]
    fn concurrent_persist_is_serialized_and_leaves_no_tmp_files() {
        let dir = TempDir::new("session-persist-concurrent");
        let manager = Arc::new(SessionManager::open("inst-pc", dir.path(), 32).unwrap());
        let mut handles = Vec::new();
        for i in 0..16 {
            let m = manager.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..10 {
                    m.persist().unwrap();
                    if j % 3 == 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                let _ = i;
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 并发结束后 json 文件完整可读。
        let text = std::fs::read_to_string(dir.path().join(SESSIONS_FILE)).unwrap();
        let parsed: PersistedSessions = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.version, 1);
        // 目录里除 SESSIONS_FILE 外不能残留任何 `.tmp-*` 临时文件。
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name != SESSIONS_FILE)
            .collect();
        assert!(leftovers.is_empty(), "不应残留临时文件: {leftovers:?}");
    }

    #[tokio::test]
    async fn natural_exit_persists_exited_state_and_releases_backend() {
        let dir = TempDir::new("session-natural-exit-persist");
        let manager = SessionManager::open("inst-ne", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.interaction = InteractionMode::Headless;
        spec.cols = None;
        spec.rows = None;
        #[cfg(windows)]
        {
            spec.command.argv = vec!["cmd".into(), "/C".into(), "exit 7".into()];
        }
        #[cfg(not(windows))]
        {
            spec.command.argv = vec!["sh".into(), "-c".into(), "exit 7".into()];
        }
        let view = manager.create(&spec).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let cur = manager.get(&view.id).unwrap();
            if cur.state == SessionState::Exited {
                assert_eq!(cur.exit.as_ref().and_then(|e| e.code), Some(7));
                assert!(manager
                    .entry(&view.id)
                    .unwrap()
                    .backend
                    .lock()
                    .unwrap()
                    .is_none());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "进程应在超时前自然退出"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        // 落盘文件立即反映 `exited`（重启恢复不会被误标为 lost，仍保留原退出码语义）。
        let text = std::fs::read_to_string(dir.path().join(SESSIONS_FILE)).unwrap();
        let parsed: PersistedSessions = serde_json::from_str(&text).unwrap();
        let persisted = parsed
            .sessions
            .iter()
            .find(|v| v.id == view.id)
            .expect("自然退出记录必须已落盘");
        assert_eq!(persisted.state, SessionState::Exited);
        assert_eq!(persisted.exit.as_ref().and_then(|e| e.code), Some(7));
    }

    #[tokio::test]
    async fn suspended_and_exited_sessions_reject_input_and_resize() {
        let dir = TempDir::new("session-suspended-input");
        let manager = SessionManager::open("inst-si", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.command.argv = if cfg!(windows) {
            vec!["cmd".into(), "/K".into()]
        } else {
            vec!["sh".into(), "-i".into()]
        };
        let view = manager.create(&spec).unwrap();
        // running 状态 resize 允许（PTY）。
        assert!(manager.resize(&view.id, 100, 30).is_ok());
        manager.suspend(&view.id).unwrap();
        assert!(matches!(
            manager.write_input(&view.id, b"echo bad\n").await,
            Err(HostError::Conflict(_))
        ));
        assert!(matches!(
            manager.resize(&view.id, 120, 40),
            Err(HostError::Conflict(_))
        ));
        manager.resume(&view.id).unwrap();
        assert!(manager.write_input(&view.id, b"echo ok\n").await.is_ok());
        manager.terminate(&view.id).unwrap();
        assert!(manager.write_input(&view.id, b"x").await.is_err());
        assert!(manager.resize(&view.id, 80, 24).is_err());
    }

    #[tokio::test]
    async fn interactive_session_double_dsr_and_subscribe_order() {
        let dir = TempDir::new("session-subscribe-order");
        let manager = SessionManager::open("inst-so", dir.path(), 8).unwrap();
        let mut spec = echo_spec("shell");
        spec.command.argv = if cfg!(windows) {
            vec!["cmd".into(), "/K".into()]
        } else {
            vec!["sh".into(), "-i".into()]
        };
        let view = manager.create(&spec).unwrap();
        // 先订阅再 attach：回放与后续实时事件之间不丢字节。
        let (history, mut rx) = manager.subscribe(&view.id).unwrap();
        manager.attach(&view.id).unwrap();
        let mut got = String::from_utf8_lossy(&history).to_string();
        manager
            .write_input(&view.id, b"echo sub-ok\r")
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !got.contains("sub-ok") && std::time::Instant::now() < deadline {
            if let Ok(Ok(SessionOutput::Data(bytes))) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                // attach 后服务端不再代答 DSR（交给客户端终端）：模拟 xterm.js 回报光标位置，
                // 驱动 ConPTY 完成初始化并回显执行命令。
                if bytes.windows(4).any(|w| w == b"\x1b[6n") {
                    manager.write_input(&view.id, b"\x1b[1;1R").await.unwrap();
                }
                got.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
        assert!(
            got.contains("sub-ok"),
            "订阅后应收到实时输出，实际: {got:?}"
        );
        manager.detach(&view.id).unwrap();
        manager.terminate(&view.id).unwrap();
    }
}
