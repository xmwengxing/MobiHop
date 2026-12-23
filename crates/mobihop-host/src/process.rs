//! 进程托管（G1）。
//!
//! 约束（ROADMAP §7.2「进程」）：
//! - **argv 数组启动**：直接把 `argv[0]` 当可执行文件、其余当参数，永不拼 shell 字符串
//!   （因此 `a b; rm -rf /` 只是一个参数，不会被 shell 解释）。
//! - **环境变量白名单**：默认只继承 [`ENV_WHITELIST`]，其余必须显式给出；不继承
//!   daemon 的密钥类变量。
//! - **优雅关闭与强杀**：Unix 先 `SIGTERM`，宽限期内不退出则 `SIGKILL`；Windows 没有
//!   等价信号，宽限期后直接 `TerminateProcess`（已在文档里声明）。
//! - **异常退出检测**：非 0 退出码或被信号终止 → `abnormal = true`，会话状态转 `Exited`。

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, mpsc, watch};

use crate::error::{now_ms, HostError, HostResult};

/// argv 上限（防御畸形请求）。
pub const MAX_ARGV: usize = 256;
/// 显式环境变量条数上限。
pub const MAX_ENV: usize = 64;
/// 输出广播缓冲（块数）；客户端落后会收到 `Lagged`，应重连并重放缓冲。
pub const OUTPUT_CHANNEL: usize = 1024;
/// 输出回放上限（stdout + stderr 合计）：订阅晚于输出的消费者仍能拿到开头内容。
const HISTORY_BYTES: usize = 64 * 1024;
/// 默认优雅关闭宽限期。
pub const GRACEFUL_STOP_MS: u64 = 2_000;

/// 允许从 daemon 继承的环境变量（其余一律不继承）。
pub const ENV_WHITELIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    // Windows：缺 SYSTEMROOT 时 cmd.exe / 部分运行时直接启动失败。
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "TEMP",
    "TMP",
];

/// 进程启动规格（对应插件 Host API 的 `agent.process` 参数）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessSpec {
    /// argv 数组：`argv[0]` 是可执行文件，绝不是 shell 命令行。
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// 子进程的 stdin 形态（D-P1-02）。
    #[serde(default)]
    pub stdin_mode: StdinMode,
}

/// 子进程 stdin 形态。
///
/// D-P1-02：**默认 `piped` 会让只读的 Agent CLI 永久等待输入**（stdin 是一个
/// 永远不关闭的管道，子进程读到 EOF 之前不会退出）。需要「一次性执行」的
/// CLI（`opencode run --auto "..."` 之类）必须用 [`StdinMode::Null`]，
/// 子进程立刻看到 EOF。
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum StdinMode {
    /// 管道：调用方可通过 `write_input` 写数据（默认，保持既有行为）。
    #[default]
    Piped,
    /// 立即 EOF：子进程的 stdin 是一个空设备（读不到任何数据，立刻返回 EOF）。
    Null,
    /// 继承守护进程的 stdin（一般用于人工调试）。
    Inherit,
}

/// 反序列化时**忽略大小写**：`"Null"` / `"NULL"` / `"null"` 都能接受。
///
/// 这些值经常由 LLM 或 shell 脚本拼出来，大小写不可控；
/// 早期版本只认全小写，收到 `"Null"` 直接 400，故障点离根因很远。
impl<'de> Deserialize<'de> for StdinMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.to_ascii_lowercase().as_str() {
            "piped" => Ok(StdinMode::Piped),
            "null" => Ok(StdinMode::Null),
            "inherit" => Ok(StdinMode::Inherit),
            other => Err(serde::de::Error::custom(format!(
                "unknown stdinMode {other:?}（可选 piped / null / inherit）"
            ))),
        }
    }
}

impl ProcessSpec {
    /// 校验 argv / 环境变量 / 工作目录。
    pub fn validate(&self) -> HostResult<()> {
        if self.argv.is_empty() {
            return Err(HostError::Invalid(
                "argv 不能为空（直接给 argv 数组，不要拼 shell 字符串）".into(),
            ));
        }
        if self.argv.len() > MAX_ARGV {
            return Err(HostError::Invalid(format!(
                "argv 过长（{} > {MAX_ARGV}）",
                self.argv.len()
            )));
        }
        if self.argv[0].trim().is_empty() {
            return Err(HostError::Invalid("argv[0] 不能为空".into()));
        }
        if self.argv.iter().any(|arg| arg.contains('\0')) {
            return Err(HostError::Invalid("argv 不能包含 NUL 字节".into()));
        }
        if self.env.len() > MAX_ENV {
            return Err(HostError::Invalid(format!(
                "环境变量过多（{} > {MAX_ENV}）",
                self.env.len()
            )));
        }
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(HostError::Invalid(format!("非法环境变量名: {key:?}")));
            }
            if value.contains('\0') {
                return Err(HostError::Invalid(format!("环境变量 {key} 含 NUL 字节")));
            }
        }
        if let Some(cwd) = &self.cwd {
            if !cwd.is_dir() {
                return Err(HostError::Invalid(format!(
                    "工作目录不存在: {}",
                    cwd.display()
                )));
            }
        }
        Ok(())
    }

    /// 实际会传给子进程的环境变量（白名单 ∪ 显式项）。
    pub fn resolved_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for name in ENV_WHITELIST {
            if let Ok(value) = std::env::var(name) {
                env.insert((*name).to_string(), value);
            }
        }
        for (key, value) in &self.env {
            env.insert(key.clone(), value.clone());
        }
        env
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.argv[0]);
        cmd.args(&self.argv[1..]);
        cmd.env_clear();
        for (key, value) in self.resolved_env() {
            cmd.env(key, value);
        }
        if let Some(cwd) = &self.cwd {
            cmd.current_dir(cwd);
        }
        // D-P1-02：stdin 形态可选。`Piped` 保持既有行为（可写 stdin）；
        // `Null` 让子进程立刻读到 EOF（一次性 CLI 不再挂起等输入）。
        cmd.stdin(match self.stdin_mode {
            StdinMode::Piped => Stdio::piped(),
            StdinMode::Null => Stdio::null(),
            StdinMode::Inherit => Stdio::inherit(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        // 不随句柄 drop 杀进程：会话与客户端解耦，进程只能由显式 terminate 结束。
        cmd.kill_on_drop(false);
        // Unix：独立进程组（pgid == pid），终止时按组发送信号避免孙进程成为孤儿。
        #[cfg(unix)]
        cmd.process_group(0);
        cmd
    }
}

/// 输出流标记。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

/// 一块进程输出。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessChunk {
    pub stream: Stream,
    pub data: Vec<u8>,
}

/// 进程退出信息。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessExit {
    pub code: Option<i32>,
    pub signal: Option<String>,
    /// 非 0 退出 / 被信号杀死 = 异常退出。
    pub abnormal: bool,
    pub at_ms: u64,
}

impl ProcessExit {
    /// 从标准库状态构造。
    pub fn from_status(status: &std::process::ExitStatus) -> Self {
        let code = status.code();
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal().map(|s| s.to_string())
        };
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code,
            abnormal: code != Some(0) || signal.is_some(),
            signal,
            at_ms: now_ms(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum StopSignal {
    /// 优雅终止，附带调用方指定的宽限期（毫秒）。
    Graceful(u64),
    Force,
}

/// 受托管进程：持有 pid / stdin / 输出订阅 / 退出信号。
pub struct ManagedProcess {
    pid: u32,
    spec: ProcessSpec,
    stdin: tokio::sync::Mutex<Option<tokio::process::ChildStdin>>,
    output: broadcast::Sender<ProcessChunk>,
    history: Arc<std::sync::Mutex<VecDeque<ProcessChunk>>>,
    exit: watch::Receiver<Option<ProcessExit>>,
    stop: mpsc::Sender<StopSignal>,
}

impl ManagedProcess {
    /// 启动进程（`spec.validate()` 失败时不产生任何进程）。
    pub fn spawn(spec: &ProcessSpec) -> HostResult<Self> {
        spec.validate()?;
        let mut cmd = spec.command();
        let mut child = cmd.spawn().map_err(|err| {
            HostError::Invalid(format!("启动进程失败（{}）: {err}", spec.argv[0]))
        })?;
        let pid = child
            .id()
            .ok_or_else(|| HostError::Internal("子进程没有 pid".into()))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let (output, _) = broadcast::channel(OUTPUT_CHANNEL);
        let history = Arc::new(std::sync::Mutex::new(VecDeque::new()));
        if let Some(stdout) = stdout {
            read_stream(stdout, Stream::Stdout, output.clone(), history.clone());
        }
        if let Some(stderr) = stderr {
            read_stream(stderr, Stream::Stderr, output.clone(), history.clone());
        }

        let (exit_tx, exit_rx) = watch::channel(None);
        let (stop_tx, stop_rx) = mpsc::channel(4);
        tokio::spawn(supervise(child, pid, stop_rx, exit_tx, output.clone()));

        Ok(Self {
            pid,
            spec: spec.clone(),
            stdin: tokio::sync::Mutex::new(stdin),
            output,
            history,
            exit: exit_rx,
            stop: stop_tx,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn spec(&self) -> &ProcessSpec {
        &self.spec
    }

    /// 订阅输出（多客户端各自持有接收端；落后由调用方重连）。
    pub fn subscribe(&self) -> broadcast::Receiver<ProcessChunk> {
        self.output.subscribe()
    }

    /// 已产生的输出（最多 [`HISTORY_BYTES`]）：订阅晚于输出的消费者先回放这一段，
    /// 否则极短命进程的 stdout 会因为「广播无接收者」而整段丢掉。
    pub fn history(&self) -> Vec<ProcessChunk> {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// 当前退出状态（`None` = 仍在运行）。
    pub fn exit_state(&self) -> Option<ProcessExit> {
        self.exit.borrow().clone()
    }

    /// 等到进程退出。
    pub async fn wait_exit(&self) -> HostResult<ProcessExit> {
        let mut rx = self.exit.clone();
        loop {
            if let Some(exit) = rx.borrow().clone() {
                return Ok(exit);
            }
            rx.changed()
                .await
                .map_err(|_| HostError::Internal("退出监视器已关闭".into()))?;
        }
    }

    /// 写入 stdin（进程未提供 stdin 时拒绝）。
    pub async fn write_stdin(&self, data: &[u8]) -> HostResult<()> {
        let mut guard = self.stdin.lock().await;
        let Some(stdin) = guard.as_mut() else {
            return Err(HostError::Conflict("进程没有可写 stdin".into()));
        };
        use tokio::io::AsyncWriteExt;
        stdin
            .write_all(data)
            .await
            .map_err(|err| HostError::Internal(format!("写入 stdin 失败: {err}")))?;
        stdin
            .flush()
            .await
            .map_err(|err| HostError::Internal(format!("刷新 stdin 失败: {err}")))?;
        Ok(())
    }

    /// 关闭 stdin（向子进程投递 EOF）。
    ///
    /// D-P1-02：`Piped` 模式下 stdin 句柄会被丢弃，子进程的下一次读立刻
    /// 返回 EOF —— 这是「一次性 CLI 等输入挂起」的标准解法。
    /// 已经是 `Null` / `Inherit` 的进程没有可写句柄，返回 `Conflict`。
    pub async fn close_stdin(&self) -> HostResult<()> {
        let mut guard = self.stdin.lock().await;
        if guard.is_none() {
            return Err(HostError::Conflict("进程没有可关闭的 stdin".into()));
        }
        *guard = None;
        Ok(())
    }

    /// 优雅关闭：先请求终止信号，宽限期（`grace_ms`）后由监视器强杀。立即返回，退出由监视器记录。
    ///
    /// P0-8：宽限期完全由 `grace_ms` 决定（监视器不再用硬编码值覆盖）。
    pub fn stop(&self, grace_ms: u64) {
        match self.stop.try_send(StopSignal::Graceful(grace_ms)) {
            Ok(()) => {}
            // 停止通道已满：直接升级为强杀，避免丢信号导致进程无法终止。
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                let _ = self.stop.try_send(StopSignal::Force);
            }
            // 监视器已退出（进程已结束或正在结束），无需处理。
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// 立即强杀（同步执行整棵进程树终止后才返回，保证调用方随后看到的终态对应已终止进程）。
    pub fn kill(&self) {
        force_kill_tree_now(self.pid);
        let _ = self.stop.try_send(StopSignal::Force);
    }
}

fn read_stream<R>(
    mut reader: R,
    stream: Stream,
    output: broadcast::Sender<ProcessChunk>,
    history: Arc<std::sync::Mutex<VecDeque<ProcessChunk>>>,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = ProcessChunk {
                        stream,
                        data: buf[..n].to_vec(),
                    };
                    {
                        let mut ring = history.lock().unwrap_or_else(|e| e.into_inner());
                        ring.push_back(chunk.clone());
                        let mut bytes: usize = ring.iter().map(|c| c.data.len()).sum();
                        while bytes > HISTORY_BYTES {
                            match ring.pop_front() {
                                Some(front) => bytes -= front.data.len(),
                                None => break,
                            }
                        }
                    }
                    let _ = output.send(chunk);
                }
                Err(_) => break,
            }
        }
    });
}

async fn supervise(
    mut child: Child,
    pid: u32,
    mut stop_rx: mpsc::Receiver<StopSignal>,
    exit_tx: watch::Sender<Option<ProcessExit>>,
    output: broadcast::Sender<ProcessChunk>,
) {
    let mut deadline: Option<tokio::time::Instant> = None;
    // P0-8：强杀只发一次。Drop 关闭 stop 通道后 `stop_rx.recv()` 会立刻返回 None，
    // 若无条件重入分支会在 `None` 上紧循环反复同步调用 taskkill.exe。
    let mut force_sent = false;
    loop {
        let deadline_fut = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                // 不设人为 1 小时死刑：生命周期交给 max_runtime_ms / 租约看门狗控制。
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            status = child.wait() => {
                let exit = match status {
                    Ok(status) => ProcessExit::from_status(&status),
                    Err(err) => {
                        tracing::warn!(pid, error = %err, "等待子进程失败，按异常退出处理");
                        ProcessExit { code: None, signal: None, abnormal: true, at_ms: now_ms() }
                    }
                };
                let _ = exit_tx.send(Some(exit));
                drop(output);
                break;
            }
            signal = stop_rx.recv(), if !force_sent => {
                match signal {
                    Some(StopSignal::Graceful(grace_ms)) => {
                        terminate_gracefully(pid);
                        let now = tokio::time::Instant::now();
                        let grace = Duration::from_millis(grace_ms.max(1));
                        deadline = Some(now.checked_add(grace).unwrap_or_else(|| {
                            now.checked_add(Duration::from_secs(24 * 60 * 60))
                                .unwrap_or(now)
                        }));
                    }
                    Some(StopSignal::Force) | None => {
                        force_kill_tree(pid).await;
                        let _ = child.start_kill();
                        deadline = None;
                        force_sent = true;
                    }
                }
            }
            _ = deadline_fut => {
                // 宽限期到，升级为强杀；继续等退出状态。
                force_kill_tree(pid).await;
                let _ = child.start_kill();
                deadline = None;
                force_sent = true;
            }
        }
    }
}

/// 同步执行整树强杀（供显式 `kill()` / 终止路径调用，确保返回时进程树已终止）。
fn force_kill_tree_now(pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let taskkill = std::path::Path::new(&system_root)
            .join("System32")
            .join("taskkill.exe");
        let _ = std::process::Command::new(taskkill)
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .status();
    }
    #[cfg(unix)]
    {
        // SAFETY: 子进程已通过 process_group(0) 成为独立进程组组长（pgid == pid）；
        // 负 pid 向整个进程组发送 SIGKILL，孙进程一并终止。失败（组已退出）忽略。
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
    }
}

/// 强杀整棵受控进程树（Unix 杀进程组；Windows `taskkill /T /F`）。
///
/// Windows 的 `TerminateProcess` 只杀直接子进程，`cmd /C ping ...` 里的
/// `ping` 会变成孤儿继续跑（Phase 5 真机验收实测：会话 state=expired、
/// 直接 pid 已消失，但 PING.EXE 仍存活）。因此 Windows 先 `taskkill /T /F`
/// 连坐整棵树，再 `child.start_kill()` 兜底；监视器后台超时路径把同步
/// `taskkill` 放入 `spawn_blocking` 避免阻塞 Tokio worker（P1-9⑤）。
async fn force_kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let joined = tokio::task::spawn_blocking(move || force_kill_tree_now(pid)).await;
        if let Err(err) = joined {
            tracing::warn!(pid, error = %err, "taskkill spawn_blocking 任务异常退出");
        }
    }
    #[cfg(not(windows))]
    {
        force_kill_tree_now(pid);
    }
}

/// Unix：向独立进程组发送 `SIGTERM`；其他平台没有等价的可发送信号，交给宽限期后的强杀。
fn terminate_gracefully(pid: u32) {
    #[cfg(unix)]
    {
        // SAFETY: 子进程已由 process_group(0) 置于 pgid == pid 的进程组；负 pid 发给整组。
        let rc = unsafe { libc::kill(-(pid as i32), libc::SIGTERM) };
        if rc != 0 {
            // 兜底：组不存在时退化为只发给直接子进程。
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// 共享句柄别名（会话里按需克隆）。
pub type SharedProcess = Arc<ManagedProcess>;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn spec(args: &[&str]) -> ProcessSpec {
        let mut argv = vec!["cmd".to_string(), "/C".to_string()];
        argv.extend(args.iter().map(|s| s.to_string()));
        ProcessSpec {
            argv,
            cwd: None,
            env: BTreeMap::new(),
            stdin_mode: Default::default(),
        }
    }

    #[cfg(not(windows))]
    fn spec(args: &[&str]) -> ProcessSpec {
        let mut argv = vec!["sh".to_string(), "-c".to_string()];
        argv.push(args.join(" "));
        ProcessSpec {
            argv,
            cwd: None,
            env: BTreeMap::new(),
            stdin_mode: Default::default(),
        }
    }

    async fn collect_stdout(process: &ManagedProcess) -> String {
        let mut rx = process.subscribe();
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(chunk)) => {
                    if chunk.stream == Stream::Stdout {
                        out.extend_from_slice(&chunk.data);
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&out).to_string()
    }

    #[tokio::test]
    async fn rejects_empty_or_null_argv() {
        let mut empty = ProcessSpec::default();
        assert!(matches!(empty.validate(), Err(HostError::Invalid(_))));
        empty.argv = vec!["echo".into(), "a\0b".into()];
        assert!(matches!(empty.validate(), Err(HostError::Invalid(_))));
    }

    #[tokio::test]
    async fn captures_stdout_and_reports_success() {
        let process = ManagedProcess::spawn(&spec(&["echo host-ok"])).unwrap();
        let out = collect_stdout(&process).await;
        assert!(out.contains("host-ok"), "输出: {out:?}");
        let exit = process.wait_exit().await.unwrap();
        assert_eq!(exit.code, Some(0));
        assert!(!exit.abnormal);
    }

    #[tokio::test]
    async fn abnormal_exit_is_detected() {
        let process = ManagedProcess::spawn(&spec(&["exit 3"])).unwrap();
        let exit = process.wait_exit().await.unwrap();
        assert_eq!(exit.code, Some(3));
        assert!(exit.abnormal, "非 0 退出必须标记为异常");
    }

    #[tokio::test]
    async fn env_whitelist_excludes_daemon_variables() {
        let mut process_spec = spec(&["echo only-whitelist"]);
        // 显式变量可见；父进程里未列入白名单的变量不应出现。
        process_spec
            .env
            .insert("MHOP_TEST_FLAG".into(), "on".into());
        let resolved = process_spec.resolved_env();
        assert_eq!(
            resolved.get("MHOP_TEST_FLAG").map(String::as_str),
            Some("on")
        );
        for key in resolved.keys() {
            let allowed = ENV_WHITELIST.contains(&key.as_str()) || key == "MHOP_TEST_FLAG";
            assert!(allowed, "环境变量 {key} 不在白名单内却被继承");
        }
    }

    #[tokio::test]
    async fn cwd_must_exist() {
        let mut process_spec = spec(&["echo x"]);
        process_spec.cwd = Some(PathBuf::from("/definitely/not/here"));
        assert!(matches!(
            process_spec.validate(),
            Err(HostError::Invalid(_))
        ));
    }

    #[cfg(windows)]
    fn child_pids_of(parent: u32) -> Vec<u32> {
        let script =
            format!("(Get-CimInstance Win32_Process -Filter 'ParentProcessId={parent}').ProcessId");
        let Ok(output) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
        else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .filter_map(|value| value.parse::<u32>().ok())
            .collect()
    }

    #[cfg(windows)]
    fn pid_alive(pid: u32) -> bool {
        let head = format!("PID eq {pid}");
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FI", &head, "/NH"])
            .output()
        else {
            return true;
        };
        String::from_utf8_lossy(&output.stdout).contains(&pid.to_string())
    }

    /// D-P2-02：`LEASE_BOUND` 要求终止**受控进程树**。
    /// Windows 的 `TerminateProcess` 只杀直接子进程，`cmd /C ping` 的 `ping`
    /// 会变成孤儿；真机验收已实测该泄漏，这里用最小进程树钉住回归。
    #[cfg(windows)]
    #[tokio::test]
    async fn force_stop_terminates_grandchildren() {
        let process = ManagedProcess::spawn(&spec(&["ping -n 300 127.0.0.1 > NUL"])).unwrap();
        let parent = process.pid;
        let mut children = Vec::new();
        for _ in 0..25 {
            children = child_pids_of(parent);
            if !children.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            !children.is_empty(),
            "未观察到 cmd 的子进程（pid={parent}）"
        );
        let child = children[0];
        assert!(pid_alive(child), "子进程应仍在运行");

        process.kill();
        tokio::time::timeout(Duration::from_secs(10), process.wait_exit())
            .await
            .expect("父进程未退出")
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while pid_alive(child) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !pid_alive(child),
            "子进程 {child} 在强杀后仍然存活（孤儿进程）"
        );
    }

    #[tokio::test]
    async fn stop_terminates_a_long_running_process() {
        #[cfg(windows)]
        let long = spec(&["ping -n 30 127.0.0.1 > NUL"]);
        #[cfg(not(windows))]
        let long = spec(&["sleep 30"]);
        let process = ManagedProcess::spawn(&long).unwrap();
        process.stop(200);
        let exit = tokio::time::timeout(Duration::from_secs(15), process.wait_exit())
            .await
            .expect("进程未在宽限期后退出")
            .unwrap();
        assert!(exit.abnormal || exit.code != Some(0));
    }
}
