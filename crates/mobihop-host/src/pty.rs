//! PTY 会话（G1）。
//!
//! 用 `portable-pty` 统一 Windows ConPTY 与 Unix pty（ROADMAP §7.2 指定选型）。
//!
//! 关键语义：
//! - **原始字节流**：输出不按行、不做编码转换，客户端按字节处理（ANSI / UTF-8 由前端解码）。
//! - **断线重附着**：会话对象独立于任何客户端存活；每个新客户端先收到最近
//!   [`PtySpec::scrollback_bytes`] 的回放，再接收实时数据。
//! - **背压**：输出广播缓冲有限；输入缓冲有限（[`MAX_PENDING_INPUT`]），超限返回
//!   `Exhausted`，而不是无限吃内存。
//! - **帧协议**：`open/data/input/resize/close/heartbeat/error`，与 ROADMAP 的
//!   `PTY_OPEN/DATA/INPUT/RESIZE/CLOSE/HEARTBEAT/ERROR` 一一对应。
//! - **终端查询应答**：ConPTY 与 TUI 会发 DSR / DA 查询（如 `ESC[6n`）。无活跃终端客户端
//!   时由本层在读取线程里就地应答（见 crate 内部的 `term` 模块）；有活跃客户端订阅时
//!   优先交由客户端终端（xterm.js）应答以避免双 DSR；若客户端在 1s 内从未回过 CPR
//!   （脚本 / 自动化 WS 客户端不答 DSR），服务端兜底代答一次，防止 ConPTY 永久等待卡死。

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::{now_ms, HostError, HostResult};
use crate::process::{ProcessSpec, OUTPUT_CHANNEL};
use crate::term::TerminalResponder;

/// 输入缓冲上限（256 KiB）：超过即拒绝，防单连接吃满内存。
pub const MAX_PENDING_INPUT: usize = 256 * 1024;
/// 默认回放缓冲（64 KiB）。
pub const DEFAULT_SCROLLBACK: usize = 64 * 1024;
/// 单块读取大小。
const READ_CHUNK: usize = 8192;
/// 默认终端尺寸。
pub const DEFAULT_COLS: u16 = 120;
pub const DEFAULT_ROWS: u16 = 32;
/// 写入队列长度（客户端输入 + 终端应答共用一个写入线程）。
const WRITE_QUEUE: usize = 256;

/// 一个待写入 PTY 的作业（客户端输入或终端查询应答）。
enum WriteJob {
    Bytes {
        data: Vec<u8>,
        ack: Option<tokio::sync::oneshot::Sender<std::io::Result<()>>>,
    },
}

/// 子进程退出后，最多等多久让读取线程把剩余输出广播完（之后照样发 `Exit`）。
///
/// Unix pty 在子进程退出后立刻读到 EOF（几毫秒内完成）；Windows ConPTY 不保证读到
/// EOF，所以这里取一个短上限，宁可多等 250 ms，也不把最后一段输出丢在 `close` 之后。
const EXIT_DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_millis(250);

/// PTY 启动规格。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtySpec {
    pub command: ProcessSpec,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub scrollback_bytes: Option<usize>,
}

impl PtySpec {
    pub fn cols(&self) -> u16 {
        self.cols.unwrap_or(DEFAULT_COLS).max(1)
    }

    pub fn rows(&self) -> u16 {
        self.rows.unwrap_or(DEFAULT_ROWS).max(1)
    }

    pub fn scrollback_bytes(&self) -> usize {
        self.scrollback_bytes
            .unwrap_or(DEFAULT_SCROLLBACK)
            .clamp(1024, 1024 * 1024)
    }

    pub fn validate(&self) -> HostResult<()> {
        self.command.validate()?;
        if self.cols == Some(0) || self.rows == Some(0) {
            return Err(HostError::Invalid("终端 cols/rows 必须 ≥ 1".into()));
        }
        let size = PtySize {
            rows: self.rows(),
            cols: self.cols(),
            pixel_width: 0,
            pixel_height: 0,
        };
        // 尺寸合法性由 portable-pty 校验；这里只拦明显越界，避免 0 列导致下游除零。
        if size.cols == 0 || size.rows == 0 {
            return Err(HostError::Invalid("终端 cols/rows 必须 ≥ 1".into()));
        }
        Ok(())
    }
}

/// 终端帧（JSON；`data` 为 base64 原始字节）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum PtyFrame {
    /// 附着成功：当前尺寸与会话 ID。
    Open {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    /// 服务端 → 客户端：终端输出。
    ///
    /// C-9：headless 会话的 stderr 会带 `stream: "stderr"`；交互式 PTY 与旧客户端
    /// 缺省 `stdout`（字段省略，保持向后兼容）。
    Data {
        data: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream: Option<String>,
    },
    /// 客户端 → 服务端：键盘输入。
    Input { data: String },
    /// 客户端 → 服务端：调整尺寸。
    Resize { cols: u16, rows: u16 },
    /// 进程结束。
    Close { exit_code: Option<i32> },
    /// 心跳（空闲时每 15s 一次）。
    Heartbeat { at_ms: u64 },
    /// 错误（`code` 为稳定码，如 `permission_denied` / `resource_exhausted`）。
    Error { code: String, message: String },
}

impl PtyFrame {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"type":"error","code":"internal","message":"帧序列化失败"}"#.to_string()
        })
    }

    pub fn from_json(text: &str) -> HostResult<Self> {
        serde_json::from_str(text)
            .map_err(|err| HostError::Invalid(format!("PTY 帧格式非法: {err}")))
    }

    /// 构造输出帧（base64）。
    pub fn data(bytes: &[u8]) -> Self {
        PtyFrame::Data {
            data: B64.encode(bytes),
            stream: None,
        }
    }

    /// C-9：带流标记的输出帧（`stdout` / `stderr`）。
    pub fn stream_data(bytes: &[u8], stream: &str) -> Self {
        PtyFrame::Data {
            data: B64.encode(bytes),
            stream: Some(stream.to_string()),
        }
    }

    /// 解码 `data` / `input` 帧的负载。
    pub fn decode_payload(data: &str) -> HostResult<Vec<u8>> {
        B64.decode(data)
            .map_err(|err| HostError::Invalid(format!("base64 负载非法: {err}")))
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        PtyFrame::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// PTY 事件（广播给所有附着客户端）。
#[derive(Clone, Debug)]
pub enum PtyEvent {
    Data(Vec<u8>),
    Exit(Option<i32>),
}

/// 一条 PTY 会话（与客户端解耦）。
pub struct PtySession {
    pid: Option<u32>,
    child: Arc<Mutex<Option<Box<dyn portable_pty::Child + Send + Sync>>>>,
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    writer: tokio::sync::mpsc::Sender<WriteJob>,
    output: broadcast::Sender<PtyEvent>,
    scrollback: Arc<Mutex<VecDeque<u8>>>,
    pending_input: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
    responder: Arc<Mutex<TerminalResponder>>,
    /// 服务端实际写回 PTY 的查询应答数量（有活跃客户端由客户端应答时不计入）。
    replies_sent: Arc<std::sync::atomic::AtomicU64>,
    /// 可选的外部「活跃终端客户端计数」探针：由 `SessionManager` 注入，
    /// 读取 `SessionEntry.output.receiver_count()`（不含常驻 forwarder 自身对 `pty.output` 的订阅）。
    client_count_probe: Arc<std::sync::OnceLock<Arc<dyn Fn() -> usize + Send + Sync>>>,
    /// 客户端是否已证明会应答光标位置报告（CPR）。一旦收到客户端 CPR 即置 true，
    /// 此后 DSR 完全交给客户端；未置 true 时延迟定时器兜底代答，兼顾 xterm 与不答查询的脚本客户端。
    client_answers_cpr: Arc<AtomicBool>,
    scrollback_cap: usize,
}

/// 输入流中是否包含终端光标位置报告（`ESC [ <digits/;> R`）。
fn contains_cursor_report(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == 0x1b && data[i + 1] == b'[' {
            let mut j = i + 2;
            while j < data.len() && (data[j].is_ascii_digit() || data[j] == b';') {
                j += 1;
            }
            if j > i + 2 && j < data.len() && data[j] == b'R' {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl PtySession {
    /// 打开 PTY 并启动命令。
    pub fn spawn(spec: &PtySpec) -> HostResult<Self> {
        spec.validate()?;
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: spec.rows(),
                cols: spec.cols(),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| HostError::Unavailable(format!("打开 PTY 失败: {err}")))?;

        // Windows ConPTY 的 `CreateProcessW` 不能直接执行 `.cmd`/`.bat` 批处理 shim
        // （npm/pnpm/cursor-agent 全局 CLI 在 Windows 上均通过 `.cmd` 入口启动）；
        // 统一通过 `cmd.exe /D /C <script> <args...>`（仍为严格 argv 数组，不拼 shell 串）。
        #[cfg(windows)]
        let mut command = {
            let lower = spec.command.argv[0].to_ascii_lowercase();
            if lower.ends_with(".cmd") || lower.ends_with(".bat") {
                let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into());
                let mut cmd = CommandBuilder::new(comspec);
                cmd.arg("/D");
                cmd.arg("/C");
                cmd.arg(&spec.command.argv[0]);
                cmd.args(&spec.command.argv[1..]);
                cmd
            } else {
                let mut cmd = CommandBuilder::new(&spec.command.argv[0]);
                cmd.args(&spec.command.argv[1..]);
                cmd
            }
        };
        #[cfg(not(windows))]
        let mut command = {
            let mut cmd = CommandBuilder::new(&spec.command.argv[0]);
            cmd.args(&spec.command.argv[1..]);
            cmd
        };
        // P0-9：先清空继承自守护进程的全部环境变量，再仅注入 `resolved_env()` 白名单，
        // 避免云部署密钥/系统凭据等泄漏给交互式 TUI 子进程。
        command.env_clear();
        for (key, value) in spec.command.resolved_env() {
            command.env(key, value);
        }
        if let Some(cwd) = &spec.command.cwd {
            command.cwd(cwd);
        }

        let child = pair
            .slave
            .spawn_command(command)
            .map_err(|err| HostError::Invalid(format!("PTY 启动命令失败: {err}")))?;
        let mut child = child;
        let pid = child.process_id();
        drop(pair.slave);

        let master = pair.master;
        // 读取端 / 写入端获取失败时子进程已经启动：必须先杀子进程再返回错误，
        // 否则会留下无人回收的孤儿进程。
        let mut reader = master.try_clone_reader().map_err(|err| {
            let _ = child.kill();
            HostError::Internal(format!("PTY 读取端复制失败: {err}"))
        })?;
        let writer = master.take_writer().map_err(|err| {
            let _ = child.kill();
            HostError::Internal(format!("PTY 写入端获取失败: {err}"))
        })?;

        // 单一写入线程：客户端输入与终端应答按到达顺序落 PTY，写入阻塞（子进程不读）
        // 时只堵在这个线程里，不会卡住读取线程或异步任务。
        let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<WriteJob>(WRITE_QUEUE);
        std::thread::spawn(move || {
            let mut writer = writer;
            while let Some(job) = writer_rx.blocking_recv() {
                match job {
                    WriteJob::Bytes { data, ack } => {
                        let result = writer.write_all(&data).and_then(|_| writer.flush());
                        let failed = result.is_err();
                        if let Some(ack) = ack {
                            let _ = ack.send(result);
                        }
                        // 底层管道已断开（子进程退出/PTY 已关闭）：及时退出写入线程，
                        // 不空转消费后续必然失败的写入。
                        if failed {
                            break;
                        }
                    }
                }
            }
        });

        let (output, _) = broadcast::channel(OUTPUT_CHANNEL);
        let scrollback = Arc::new(Mutex::new(VecDeque::with_capacity(spec.scrollback_bytes())));
        let pending_input = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let exit_code = Arc::new(Mutex::new(None));
        let reader_done = Arc::new(AtomicBool::new(false));
        let responder = Arc::new(Mutex::new(TerminalResponder::new(spec.cols(), spec.rows())));
        let replies_sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let client_count_probe: Arc<std::sync::OnceLock<Arc<dyn Fn() -> usize + Send + Sync>>> =
            Arc::new(std::sync::OnceLock::new());
        let client_answers_cpr = Arc::new(AtomicBool::new(false));
        let master_slot: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>> =
            Arc::new(Mutex::new(Some(master)));

        // 读取线程：原始字节 → 终端查询应答 → 回放缓冲 + 广播。
        //
        // P1-9② 双 DSR 修复：只在**没有活跃终端订阅客户端**时才由服务端写回 DSR/DA 应答
        // （无人值守 / 无订阅者场景保证 ConPTY 启动查询有人回答）；一旦有活跃客户端
        // （浏览器 xterm.js 等终端），应答职责交给客户端，服务端只跟踪光标并原样转发字节，
        // 避免同一份 `ESC[6n` 被服务端与 xterm.js 各答一次产生乱码。
        {
            let output = output.clone();
            let scrollback = scrollback.clone();
            let responder = responder.clone();
            let replies_sent = replies_sent.clone();
            let client_count_probe = client_count_probe.clone();
            let client_answers_cpr = client_answers_cpr.clone();
            let closed_for_dsr = closed.clone();
            let writer = writer_tx.clone();
            let done = reader_done.clone();
            let cap = spec.scrollback_bytes();
            std::thread::spawn(move || {
                // 退出监视线程靠这个标记确认「输出已全部广播」后再发 `Exit`。
                let _done = DoneGuard(done);
                let mut buf = vec![0u8; READ_CHUNK];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let replies = {
                                let mut term = responder.lock().unwrap_or_else(|e| e.into_inner());
                                let before = term.answered();
                                let replies = term.feed(&buf[..n]);
                                let answered_now = term.answered().saturating_sub(before);
                                (replies, answered_now)
                            };
                            let (replies, answered_now) = replies;
                            // 仅当 SessionManager 注入了「活跃终端客户端计数」且计数 >0 时，
                            // 才把应答交给客户端。独立使用的 PtySession（未注入探针）默认无
                            // 外部应答者，继续由服务端应答，避免 ConPTY 启动查询无人回应。
                            let has_clients = match client_count_probe.get() {
                                Some(probe) => (probe.as_ref())() > 0,
                                None => false,
                            };
                            if !replies.is_empty() && !has_clients {
                                // 写入队列满时短暂重试：子进程常在等这个应答，丢掉会卡住它。
                                send_query_replies(&writer, &replies, answered_now, &replies_sent);
                            } else if !replies.is_empty() {
                                // 有客户端连接时先让客户端终端（如 xterm.js）应答；
                                // 但非 xterm 的脚本 / 自动化 WS 客户端不会回 CPR，若 1s 内无任何 CPR
                                // 由服务端兜底代答（客户端一旦回过 CPR 即永久信任客户端，不双答）。
                                let writer_fb = writer.clone();
                                let replies_fb = replies;
                                let replies_sent_fb = replies_sent.clone();
                                let closed_fb = closed_for_dsr.clone();
                                let cpr_fb = client_answers_cpr.clone();
                                std::thread::spawn(move || {
                                    std::thread::sleep(std::time::Duration::from_millis(1000));
                                    if closed_fb.load(Ordering::SeqCst)
                                        || cpr_fb.load(Ordering::SeqCst)
                                    {
                                        return;
                                    }
                                    send_query_replies(
                                        &writer_fb,
                                        &replies_fb,
                                        answered_now,
                                        &replies_sent_fb,
                                    );
                                });
                            }
                            {
                                let mut history =
                                    scrollback.lock().unwrap_or_else(|e| e.into_inner());
                                history.extend(buf[..n].iter().copied());
                                while history.len() > cap {
                                    history.pop_front();
                                }
                            }
                            let _ = output.send(PtyEvent::Data(buf[..n].to_vec()));
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        let child = Arc::new(Mutex::new(Some(child)));
        // 退出监视线程：`try_wait` 轮询（portable-pty 的 Child 只有阻塞 wait）。
        {
            let child = child.clone();
            let master_for_exit = master_slot.clone();
            let output = output.clone();
            let closed = closed.clone();
            let exit_code = exit_code.clone();
            let reader_done = reader_done.clone();
            std::thread::spawn(move || loop {
                let status = {
                    let mut guard = child.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.as_mut() {
                        Some(child) => child.try_wait(),
                        None => break,
                    }
                };
                match status {
                    Ok(Some(status)) => {
                        // 先等读取线程把管道里剩余的输出广播完，再发 `Exit`：否则高负载下
                        // 客户端（含测试）会先收到 close 后收到 data，丢掉最后一段输出。
                        let deadline = std::time::Instant::now() + EXIT_DRAIN_LIMIT;
                        while !reader_done.load(Ordering::SeqCst)
                            && std::time::Instant::now() < deadline
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        // 若 reader 仍阻塞在 read（Windows ConPTY 子进程退出后不保证 EOF）：
                        // 丢弃 master 触发 `ClosePseudoConsole` / 关闭 pty fd，使底层通道断开、
                        // reader 解除阻塞退出；随后短暂等待 reader 收尾并释放 writer_tx 引用。
                        if !reader_done.load(Ordering::SeqCst) {
                            master_for_exit
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take();
                            let close_deadline =
                                std::time::Instant::now() + std::time::Duration::from_millis(200);
                            while !reader_done.load(Ordering::SeqCst)
                                && std::time::Instant::now() < close_deadline
                            {
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                        }
                        closed.store(true, Ordering::SeqCst);
                        let code = status.exit_code() as i32;
                        *exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                        let _ = output.send(PtyEvent::Exit(Some(code)));
                        break;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(120)),
                    Err(_) => {
                        closed.store(true, Ordering::SeqCst);
                        *exit_code.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        let _ = output.send(PtyEvent::Exit(None));
                        break;
                    }
                }
            });
        }

        Ok(Self {
            pid,
            child,
            master: master_slot,
            writer: writer_tx,
            output,
            scrollback,
            pending_input,
            closed,
            exit_code,
            responder,
            replies_sent,
            client_count_probe,
            client_answers_cpr,
            scrollback_cap: spec.scrollback_bytes(),
        })
    }

    /// 注入「活跃终端客户端计数」探针（供 `SessionManager` 把外部订阅数与内部 forwarder 区分开）。
    pub fn set_client_count_probe(&self, probe: Arc<dyn Fn() -> usize + Send + Sync>) {
        let _ = self.client_count_probe.set(probe);
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// 已观测到的退出码（`None` = 仍在运行或未知）。晚到的订阅者靠它判断终态，
    /// 不依赖「退出事件」是否在自己订阅之后才发生。
    pub fn exit_state(&self) -> Option<i32> {
        *self.exit_code.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn scrollback_cap(&self) -> usize {
        self.scrollback_cap
    }

    /// 服务端实际写回 PTY 的查询应答（DSR / DA）数量：诊断与测试用。
    pub fn answered_queries(&self) -> u64 {
        self.replies_sent.load(Ordering::Relaxed)
    }

    /// 最近输出回放（附着时先发给客户端）。
    pub fn scrollback(&self) -> Vec<u8> {
        self.scrollback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect()
    }

    /// 订阅输出：返回（回放字节，接收端）。**先订阅再读快照**：快照与后续事件之间
    /// 可能有极小重叠（终端重绘幂等可容忍），但绝不会漏掉两步之间产生的字节。
    pub fn subscribe(&self) -> (Vec<u8>, broadcast::Receiver<PtyEvent>) {
        let rx = self.output.subscribe();
        let history = self.scrollback();
        (history, rx)
    }

    /// 写入键盘输入（字节原样交给 PTY）。
    pub async fn write_input(&self, data: &[u8]) -> HostResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        // 原子预留输入额度（旧 load-then-add 在并发写入时会越界）。
        let mut prev = self.pending_input.load(Ordering::SeqCst);
        loop {
            let next = prev.saturating_add(data.len());
            if next > MAX_PENDING_INPUT {
                return Err(HostError::Exhausted(format!(
                    "输入缓冲已满（{prev} + {} > {MAX_PENDING_INPUT}）",
                    data.len()
                )));
            }
            match self.pending_input.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        // RAII：无论正常完成还是等待中 future 被取消（客户端断开），额度都会归还；
        // 旧写法在被取消时跳过 fetch_sub，泄漏的额度会让后续输入永久 Exhausted。
        struct PendingGuard<'a>(&'a std::sync::atomic::AtomicUsize, usize);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(self.1, Ordering::SeqCst);
            }
        }
        let _pending = PendingGuard(&self.pending_input, data.len());
        if contains_cursor_report(data) {
            self.client_answers_cpr.store(true, Ordering::SeqCst);
        }
        let (ack, done) = tokio::sync::oneshot::channel();
        let queued = self
            .writer
            .send(WriteJob::Bytes {
                data: data.to_vec(),
                ack: Some(ack),
            })
            .await;
        let result = match queued {
            Ok(()) => done
                .await
                .unwrap_or_else(|_| Err(std::io::Error::other("PTY 写入线程已退出"))),
            Err(_) => Err(std::io::Error::other("PTY 写入线程已退出")),
        };
        result.map_err(|err| HostError::Internal(format!("写入 PTY 失败: {err}")))
    }

    /// 模拟 Ctrl-C（中断当前前台进程，不结束会话）。
    pub async fn interrupt(&self) -> HostResult<()> {
        self.write_input(b"\x03").await
    }

    /// 调整终端尺寸。
    pub fn resize(&self, cols: u16, rows: u16) -> HostResult<()> {
        if cols == 0 || rows == 0 {
            return Err(HostError::Invalid("cols/rows 必须 ≥ 1".into()));
        }
        {
            let guard = self.master.lock().unwrap_or_else(|e| e.into_inner());
            let Some(master) = guard.as_ref() else {
                return Err(HostError::Conflict("PTY 已关闭，无法调整尺寸".into()));
            };
            master
                .resize(PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|err| HostError::Internal(format!("调整 PTY 尺寸失败: {err}")))?;
        }
        // 光标跟踪按新尺寸重算，否则 DSR 会报出越界列号。
        self.responder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resize(cols, rows);
        Ok(())
    }

    /// 强杀 PTY 子进程（会话终止）。
    pub fn kill(&self) {
        #[cfg(windows)]
        if let Some(pid) = self.pid {
            use std::os::windows::process::CommandExt;
            let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            let taskkill = std::path::Path::new(&system_root)
                .join("System32")
                .join("taskkill.exe");
            let _ = std::process::Command::new(taskkill)
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .status();
        }
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
        drop(guard);
        // 释放 master 触发 ClosePseudoConsole / 关闭 pty fd，解除 reader 阻塞读。
        self.master.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.closed.store(true, Ordering::SeqCst);
    }

    /// 心跳帧（空闲连接保活）。
    pub fn heartbeat(&self) -> PtyFrame {
        PtyFrame::Heartbeat { at_ms: now_ms() }
    }
}

/// 写入查询应答到 PTY 写入队列（队列满时最多重试 ~250ms）。
fn send_query_replies(
    writer: &tokio::sync::mpsc::Sender<WriteJob>,
    data: &[u8],
    answered_now: u64,
    replies_sent: &std::sync::atomic::AtomicU64,
) {
    if data.is_empty() {
        return;
    }
    for _ in 0..50 {
        match writer.try_send(WriteJob::Bytes {
            data: data.to_vec(),
            ack: None,
        }) {
            Ok(()) => {
                replies_sent.fetch_add(answered_now, Ordering::Relaxed);
                return;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
        }
    }
}

/// 读取线程结束时置位 `reader_done`（panic 也会走到）。
struct DoneGuard(Arc<AtomicBool>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        // 会话对象销毁时兜底杀进程，避免孤儿 PTY。
        if !self.closed.load(Ordering::SeqCst) {
            self.kill();
        } else {
            // 已自然退出：确保 master 句柄释放（ClosePseudoConsole / 关闭 pty fd），
            // 使 reader/writer 不再持有底层管道引用。
            self.master.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ProcessSpec;
    use std::collections::BTreeMap;
    use std::time::Duration;

    #[cfg(windows)]
    fn spec() -> PtySpec {
        PtySpec {
            command: ProcessSpec {
                argv: vec!["cmd".into(), "/C".into(), "echo pty-marker".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            scrollback_bytes: None,
        }
    }

    #[cfg(not(windows))]
    fn spec() -> PtySpec {
        // 末尾的 sleep 是为了避开 Unix pty 的固有语义：子进程退出后 slave 关闭，
        // master 再读会直接 EIO，极短命命令的最后一段输出可能读不到。
        PtySpec {
            command: ProcessSpec {
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "echo pty-marker; sleep 0.2".into(),
                ],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            scrollback_bytes: None,
        }
    }

    /// 收集输出直到出现 `want` 或超时。终端查询（ConPTY 的 `ESC[6n`）由 [`PtySession`]
    /// 自己应答，测试不再模拟终端——真应答逻辑见 `answered_queries()`。
    fn collect(pty: &PtySession, want: &str, timeout: Duration) -> String {
        let (history, mut rx) = pty.subscribe();
        let mut out = String::from_utf8_lossy(&history).to_string();
        let deadline = std::time::Instant::now() + timeout;
        while !out.contains(want) && std::time::Instant::now() < deadline {
            match rx.try_recv() {
                Ok(PtyEvent::Data(bytes)) => out.push_str(&String::from_utf8_lossy(&bytes)),
                Ok(PtyEvent::Exit(_)) => break,
                Err(broadcast::error::TryRecvError::Empty) => {
                    std::thread::sleep(Duration::from_millis(30))
                }
                Err(_) => break,
            }
        }
        out
    }

    #[test]
    fn pty_produces_output_and_exit() {
        let pty = PtySession::spawn(&spec()).unwrap();
        let out = collect(&pty, "pty-marker", Duration::from_secs(20));
        assert!(out.contains("pty-marker"), "PTY 输出: {out:?}");

        // 等退出：晚订阅也要能拿到终态（广播不重放历史事件）。
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while pty.exit_state().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(pty.exit_state(), Some(0), "PTY 子进程未报告退出");

        // ConPTY 初始化时会查询光标位置：应答由 PTY 层完成，不依赖客户端。
        #[cfg(windows)]
        assert!(pty.answered_queries() >= 1, "ConPTY 的 ESC[6n 没有被应答");
    }

    #[test]
    fn resize_and_scrollback_are_real() {
        let pty = PtySession::spawn(&spec()).unwrap();
        pty.resize(100, 40).unwrap();
        let _ = collect(&pty, "pty-marker", Duration::from_secs(20));
        assert!(!pty.scrollback().is_empty(), "回放缓冲应有输出");
        assert!(pty.scrollback().len() <= pty.scrollback_cap());
    }

    #[test]
    fn zero_size_is_rejected() {
        let mut bad = spec();
        bad.cols = Some(0);
        assert!(matches!(bad.validate(), Err(HostError::Invalid(_))));
        let pty = PtySession::spawn(&spec()).unwrap();
        assert!(pty.resize(0, 10).is_err());
    }

    #[test]
    fn frames_round_trip() {
        let frame = PtyFrame::data(b"\x1b[31mred\x1b[0m");
        let json = frame.to_json();
        let parsed = PtyFrame::from_json(&json).unwrap();
        assert_eq!(parsed, frame);
        if let PtyFrame::Data { data, .. } = parsed {
            assert_eq!(
                PtyFrame::decode_payload(&data).unwrap(),
                b"\x1b[31mred\x1b[0m"
            );
        }
        assert_eq!(
            PtyFrame::from_json(r#"{"type":"open","sessionId":"a/b","cols":80,"rows":24}"#)
                .unwrap(),
            PtyFrame::Open {
                session_id: "a/b".into(),
                cols: 80,
                rows: 24
            }
        );
    }

    #[cfg(windows)]
    #[test]
    fn pty_spawns_windows_cmd_batch_script() {
        let dir = crate::test_support::TempDir::new("pty-cmd-shim");
        let script = dir.path().join("fake-agent.cmd");
        std::fs::write(&script, "@echo off\r\necho pty-cmd-ok-%1\r\n").unwrap();
        let pty = PtySession::spawn(&PtySpec {
            command: ProcessSpec {
                argv: vec![script.display().to_string(), "arg42".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            scrollback_bytes: None,
        })
        .expect("Windows ConPTY 应支持 .cmd shim 启动");
        let out = collect(&pty, "pty-cmd-ok-arg42", Duration::from_secs(20));
        assert!(out.contains("pty-cmd-ok-arg42"), "PTY 输出: {out:?}");
    }

    #[tokio::test]
    async fn input_budget_is_returned_after_write() {
        let pty = PtySession::spawn(&spec()).unwrap();
        pty.write_input(b"hello").await.unwrap();
        assert_eq!(
            pty.pending_input.load(Ordering::SeqCst),
            0,
            "写入完成后输入额度必须归还"
        );
        // 超过 MAX_PENDING_INPUT 的单次写入被拒，且不占用额度。
        let huge = vec![b'x'; MAX_PENDING_INPUT + 1];
        assert!(matches!(
            pty.write_input(&huge).await,
            Err(HostError::Exhausted(_))
        ));
        assert_eq!(pty.pending_input.load(Ordering::SeqCst), 0);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn dsr_answered_by_server_only_when_no_active_terminal_clients() {
        // 子进程输出一次 ESC[6n 后保持存活，观察 answered_queries 是否增长。
        let ps = {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let p = std::path::PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if p.is_file() {
                p.display().to_string()
            } else {
                "powershell".to_string()
            }
        };
        let script = "[Console]::Write([char]27 + '[6n'); Start-Sleep -Seconds 10";
        let make_spec = || PtySpec {
            command: ProcessSpec {
                argv: vec![
                    ps.clone(),
                    "-NoProfile".into(),
                    "-Command".into(),
                    script.into(),
                ],
                cwd: None,
                env: BTreeMap::new(),
                stdin_mode: Default::default(),
            },
            cols: Some(80),
            rows: Some(24),
            scrollback_bytes: None,
        };

        // 1) 无外部终端客户端（探针返回 0）：服务端负责应答，防止 ConPTY/子进程卡死。
        let server_side = PtySession::spawn(&make_spec()).unwrap();
        let count0 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c0 = count0.clone();
        server_side.set_client_count_probe(Arc::new(move || c0.load(Ordering::SeqCst)));
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while server_side.answered_queries() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(
            server_side.answered_queries() >= 1,
            "无活跃客户端时服务端应应答 DSR"
        );
        server_side.kill();

        // 2) 有活跃终端客户端（探针返回 1）：服务端不代答，交由 xterm.js 应答，但字节照常转发。
        let client_side = PtySession::spawn(&make_spec()).unwrap();
        let count1 = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let c1 = count1.clone();
        client_side.set_client_count_probe(Arc::new(move || c1.load(Ordering::SeqCst)));
        let (mut history, mut rx) = client_side.subscribe();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !history.windows(4).any(|w| w == b"\x1b[6n") && std::time::Instant::now() < deadline {
            if let Ok(Ok(PtyEvent::Data(bytes))) =
                tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
            {
                history.extend_from_slice(&bytes);
            }
        }
        assert!(
            history.windows(4).any(|w| w == b"\x1b[6n"),
            "原始 DSR 查询字节仍须原样转发给客户端"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            client_side.answered_queries(),
            0,
            "有活跃客户端时服务端不得再代答造成双 DSR"
        );
        client_side.kill();
    }
}
