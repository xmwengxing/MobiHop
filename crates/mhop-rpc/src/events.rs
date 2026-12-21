//! Phase B：结构化事件环形日志（本地可观测基座）。
//!
//! 设计约束：
//! - **内存 + 文件双份**：内存环形缓冲供 API/UI 即时读取；文件为 JSONL 追加，
//!   达到 `MAX_FILE_BYTES` 后轮转一次（只保留 `.jsonl` 与 `.jsonl.1`），因此磁盘占用有上界。
//! - **不记录秘密**：`detail` 只放结构化摘要（层级、原因、耗时），调用方不得塞入 PSK/Token；
//!   诊断包导出侧还有二次脱敏（见 `diag.rs`）。
//! - **无新依赖**：只用 `serde_json`（工作区已有）。
//!
//! 事件不是审计：审计（`agent/audit`）要可验签、长期留存；事件是短期排障时间线。

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// 内存环形缓冲默认容量（条）。
pub const DEFAULT_CAPACITY: usize = 512;
/// 单个 JSONL 文件上限；超过即轮转。
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// 事件目录（相对数据目录）。
pub const EVENTS_DIR: &str = "observability";
/// 事件文件名。
pub const EVENTS_FILE: &str = "events.jsonl";

/// 事件类别（稳定字符串，前端与 Prometheus 标签都用它）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// 本机与某邻居建立链路。
    PeerUp,
    /// 链路被摘除 / 活性超时。
    PeerDown,
    /// 传输降级（UDP → WSS）。
    TransportDegraded,
    /// 传输回切（WSS → UDP）。
    TransportRecovered,
    /// 配置链路（seed / relay）自愈重建。
    RelayHealed,
    /// 网络体检完成。
    Doctor,
    /// 配置 / 配方应用。
    Config,
    /// 节点生命周期（启动、停机）。
    Node,
    ///智能体协同（任务、审批、熔断）。
    Agent,
    /// 插件生命周期。
    Plugin,
    /// 远程开机（WoL 登记 / 授权 / 唤醒 / 结果）。
    Wake,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::PeerUp => "peer_up",
            EventKind::PeerDown => "peer_down",
            EventKind::TransportDegraded => "transport_degraded",
            EventKind::TransportRecovered => "transport_recovered",
            EventKind::RelayHealed => "relay_healed",
            EventKind::Doctor => "doctor",
            EventKind::Config => "config",
            EventKind::Node => "node",
            EventKind::Agent => "agent",
            EventKind::Plugin => "plugin",
            EventKind::Wake => "wake",
        }
    }

    /// 查询参数 → 类别（未知字符串返回 `None`，由调用方决定忽略还是报错）。
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "peer_up" => EventKind::PeerUp,
            "peer_down" => EventKind::PeerDown,
            "transport_degraded" => EventKind::TransportDegraded,
            "transport_recovered" => EventKind::TransportRecovered,
            "relay_healed" => EventKind::RelayHealed,
            "doctor" => EventKind::Doctor,
            "config" => EventKind::Config,
            "node" => EventKind::Node,
            "agent" => EventKind::Agent,
            "plugin" => EventKind::Plugin,
            "wake" => EventKind::Wake,
            _ => return None,
        })
    }

    /// 全部类别（用于能力描述与测试遍历）。
    pub const ALL: [EventKind; 11] = [
        EventKind::PeerUp,
        EventKind::PeerDown,
        EventKind::TransportDegraded,
        EventKind::TransportRecovered,
        EventKind::RelayHealed,
        EventKind::Doctor,
        EventKind::Config,
        EventKind::Node,
        EventKind::Agent,
        EventKind::Plugin,
        EventKind::Wake,
    ];
}

/// 事件级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Error => "error",
        }
    }
}

/// 一条事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// 单调序号（进程内，从 1 开始；重启后接续文件里的最大值）。
    pub seq: u64,
    /// Unix 毫秒。
    pub ts_ms: u64,
    pub kind: EventKind,
    pub severity: Severity,
    /// 相关对端（node_id 十六进制）；与具体对端无关时缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// 发出该事件的网络实例 id（单节点模式缺省）。
    ///
    /// 多网络 supervisor 内每个实例持有**自己的** [`EventLog`]（各自
    /// `<data_dir>/observability/events.jsonl`），因此实例 id 在写入时由日志一次性
    /// 标注，调用点不需要重复传参；单节点/旧版客户端看到的 JSON 与之前完全一致。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// 人类可读摘要（中文，不含秘密）。
    pub message: String,
    /// 结构化补充（JSON 字符串，例如 `{"tier":"wss","elapsedMs":340}`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// **作用域日志**：事件日志由节点启动流程创建，并沿装配链显式交给每个发射点。
///
/// 为什么不再用进程级全局：D8 多网络在**一个进程**里跑多个实例，全局日志会让
/// 第一个实例吞掉所有实例的事件，`/api/v1/events` 与 `/metrics` 的事件计数
/// 互相串台。显式持有 `Arc<EventLog>` 是唯一能让「实例 = 日志 = 数据目录」对齐的
/// 做法；代价是发射点必须能拿到句柄（节点在启动时把它放进
/// `LinkHealCtx` / `WssController` 等长生命周期上下文）。
/// 单节点路径同样走这一份，行为与旧的全局安装完全一致。
struct Inner {
    ring: VecDeque<Event>,
    counts: HashMap<EventKind, u64>,
    dropped: u64,
    file_bytes: u64,
}

/// 事件日志句柄（进程内共享）。
pub struct EventLog {
    capacity: usize,
    file: Option<PathBuf>,
    seq: AtomicU64,
    inner: Mutex<Inner>,
    /// P1-5：事件推送出口（未接入时为 `None`，`push` 不做任何额外工作）。
    ///
    /// **为什么用 `OnceLock`**：节点启动早期就创建 `EventLog`，而 Webhook 配置
    /// 要等控制 API 起来后才注入；`OnceLock` 让注入成为一次性后置装配，
    /// 且 `push` 里只需一次 `get()`（无锁、无分配）。
    webhook: OnceLock<Arc<crate::webhook::WebhookHub>>,
    /// 该日志所属网络实例（单节点模式为 `None`）；写入事件时自动带上。
    instance: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl EventLog {
    /// 纯内存日志（测试 / 未配置数据目录时）。
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            file: None,
            seq: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                ring: VecDeque::new(),
                counts: HashMap::new(),
                dropped: 0,
                file_bytes: 0,
            }),
            webhook: OnceLock::new(),
            instance: None,
        })
    }

    /// 纯内存 + 实例作用域（单测 / 诊断工具用）。
    pub fn new_for_instance(capacity: usize, instance: impl Into<String>) -> Arc<Self> {
        let mut log = Self::new(capacity);
        // 刚构造时强引用数为 1，`get_mut` 必然成功；失败只可能来自意外克隆，
        // 此时放弃标注而不是 panic（事件仍可用，只是缺少实例字段）。
        if let Some(this) = Arc::get_mut(&mut log) {
            this.instance = Some(instance.into());
        }
        log
    }

    /// 该日志所属实例 id（单节点 / 未标注为 `None`）。
    pub fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }

    /// 写一条事件（`push` 的语义化别名，便于在发射点读成 `log.emit(...)`）。
    pub fn emit(
        &self,
        kind: EventKind,
        severity: Severity,
        peer: Option<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> Event {
        self.push(kind, severity, peer, message, detail)
    }

    /// 带持久化的日志：`<data_dir>/observability/events.jsonl`。
    ///
    /// 启动时会把已有文件的尾部读回内存（最多 `capacity` 条），并接续 `seq`，
    /// 这样「重启后序号倒退」不会让前端的时间线出现回退。
    pub fn with_file(capacity: usize, data_dir: impl AsRef<Path>) -> Arc<Self> {
        Self::with_file_scoped(capacity, data_dir, None)
    }

    /// 带持久化 + 实例作用域：多网络实例各写自己的 `<data_dir>/observability`。
    pub fn with_file_for_instance(
        capacity: usize,
        data_dir: impl AsRef<Path>,
        instance: impl Into<String>,
    ) -> Arc<Self> {
        Self::with_file_scoped(capacity, data_dir, Some(instance.into()))
    }

    fn with_file_scoped(
        capacity: usize,
        data_dir: impl AsRef<Path>,
        instance: Option<String>,
    ) -> Arc<Self> {
        let dir = data_dir.as_ref().join(EVENTS_DIR);
        let path = dir.join(EVENTS_FILE);
        let rotated_path = path.with_extension("jsonl.1");
        let mut ring = VecDeque::new();
        let mut counts: HashMap<EventKind, u64> = HashMap::new();
        let mut seq = 0u64;
        let mut file_bytes = 0u64;

        let current_text = std::fs::read_to_string(&path).ok();
        let rotated_text = std::fs::read_to_string(&rotated_path).ok();
        if let Some(text) = &current_text {
            // 以实际文件字节数计（即使混入非 UTF-8 字节，read_to_string 失败也算空文件）。
            file_bytes = std::fs::metadata(&path)
                .map(|m| m.len())
                .unwrap_or(text.len() as u64);
        }
        let current_events: Vec<Event> = current_text
            .as_deref()
            .map(|text| {
                text.lines()
                    .filter_map(|line| serde_json::from_str::<Event>(line).ok())
                    .collect()
            })
            .unwrap_or_default();
        let rotated_events: Vec<Event> = rotated_text
            .as_deref()
            .map(|text| {
                text.lines()
                    .filter_map(|line| serde_json::from_str::<Event>(line).ok())
                    .collect()
            })
            .unwrap_or_default();
        // seq 取当前文件与轮转历史（.jsonl.1）的最大值：若进程恰好在 rename 轮转后、
        // 首次 append 前崩溃，只读当前文件会把序号重置为 0，导致重启后 seq 倒退。
        for event in current_events.iter().chain(rotated_events.iter()) {
            seq = seq.max(event.seq);
        }
        // 内存环优先保留当前文件的最后 capacity 条；不足时用 .jsonl.1 的尾部补齐，
        // 保证轮转后立刻重启仍能看到完整窗口。
        let capacity = capacity.max(1);
        let take_current = current_events.len().min(capacity);
        let current_start = current_events.len() - take_current;
        let need = capacity - take_current;
        let take_rotated = rotated_events.len().min(need);
        let rotated_start = rotated_events.len() - take_rotated;
        for event in rotated_events[rotated_start..]
            .iter()
            .chain(current_events[current_start..].iter())
        {
            *counts.entry(event.kind).or_insert(0) += 1;
            ring.push_back(event.clone());
        }
        if std::fs::create_dir_all(&dir).is_err() {
            tracing::warn!(dir = %dir.display(), "事件目录创建失败，事件只保留在内存");
        }

        Arc::new(Self {
            capacity: capacity.max(1),
            file: Some(path),
            seq: AtomicU64::new(seq),
            inner: Mutex::new(Inner {
                ring,
                counts,
                dropped: 0,
                file_bytes,
            }),
            webhook: OnceLock::new(),
            instance,
        })
    }

    /// 记录一条事件。
    pub fn push(
        &self,
        kind: EventKind,
        severity: Severity,
        peer: Option<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> Event {
        // seq 必须在**拿到环锁之后**再分配：若在锁外先取号，两个并发生产者可能
        // 以后取号者先入环，导致 ring 内 seq 倒序，`since_seq` 游标会永久漏掉
        // 后到的较小 seq（Lead 交接的并发回归）。
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let event = Event {
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            ts_ms: now_ms(),
            kind,
            severity,
            peer,
            instance_id: self.instance.clone(),
            message: message.into(),
            detail,
        };
        inner.ring.push_back(event.clone());
        while inner.ring.len() > self.capacity {
            inner.ring.pop_front();
            inner.dropped += 1;
        }
        *inner.counts.entry(kind).or_insert(0) += 1;

        if let Some(path) = &self.file {
            self.append_file(&mut inner, path, &event);
        }
        // P1-5：事件推送出口。**必须在释放环锁之后**入队 —— `enqueue` 只做
        // 内存入队（无 I/O），但它要拿 Webhook 自己的锁；放在环锁内会让
        // 「事件写入」与「Webhook 队列」两把锁嵌套，既拖慢数据面又有死锁风险。
        // 入队本身不阻塞：队列满即丢弃并计数，绝不反压事件日志。
        drop(inner);
        if let Some(hub) = self.webhook.get() {
            hub.enqueue(&event);
        }
        event
    }

    /// 追加到 JSONL；超过上限时轮转为 `.1`（只保留一份历史）。
    fn append_file(&self, inner: &mut Inner, path: &Path, event: &Event) {
        let Ok(mut line) = serde_json::to_string(event) else {
            return;
        };
        line.push('\n');
        if inner.file_bytes + line.len() as u64 > MAX_FILE_BYTES {
            let rotated = path.with_extension("jsonl.1");
            let _ = std::fs::rename(path, rotated);
            inner.file_bytes = 0;
        }
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            Ok(mut file) => {
                if file.write_all(line.as_bytes()).is_ok() {
                    inner.file_bytes += line.len() as u64;
                }
            }
            Err(e) => {
                // 只警告一次：写文件失败不应该拖垮数据面。
                static WARNED: OnceLock<()> = OnceLock::new();
                if WARNED.set(()).is_ok() {
                    tracing::warn!(path = %path.display(), error = %e, "事件日志写入失败（继续只存内存）");
                }
            }
        }
    }

    /// 读取事件（最新的在最后）。
    ///
    /// - `limit`：最多返回多少条（取最靠近现在的）。
    /// - `since_seq`：只返回 `seq > since_seq` 的事件。
    /// - `kinds`：只返回指定类别（空 = 不过滤）。
    pub fn snapshot(
        &self,
        limit: usize,
        since_seq: Option<u64>,
        kinds: &[EventKind],
    ) -> Vec<Event> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<Event> = inner
            .ring
            .iter()
            .filter(|e| since_seq.is_none_or(|s| e.seq > s))
            .filter(|e| kinds.is_empty() || kinds.contains(&e.kind))
            .cloned()
            .collect();
        if out.len() > limit {
            out.drain(..out.len() - limit);
        }
        out
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 因环形缓冲溢出而被丢弃的条数（单调）。
    pub fn dropped(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).dropped
    }

    /// 已记录的总条数（含已溢出）。
    pub fn total(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// 按类别计数（Prometheus 用）。
    pub fn counts(&self) -> Vec<(EventKind, u64)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        EventKind::ALL
            .iter()
            .map(|k| (*k, inner.counts.get(k).copied().unwrap_or(0)))
            .collect()
    }

    /// P1-5：接入事件推送出口（幂等；重复注入只保留第一次）。
    ///
    /// 未接入时 `push` 不做任何额外工作（`OnceLock::get()` 一次无锁读）。
    pub fn attach_webhook(&self, hub: Arc<crate::webhook::WebhookHub>) {
        let _ = self.webhook.set(hub);
    }

    /// 已接入的事件推送出口（未接入为 `None`）。
    pub fn webhook(&self) -> Option<Arc<crate::webhook::WebhookHub>> {
        self.webhook.get().cloned()
    }

    /// 事件文件路径（诊断包导出用）。
    pub fn file_path(&self) -> Option<&Path> {
        self.file.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lead 交接并发回归：并发生产时 seq 分配必须在环锁内，否则 ring 内
    /// seq 可能倒序，`since_seq` 游标会永久漏掉后到的较小 seq。
    #[test]
    fn concurrent_push_keeps_ring_seq_ordered_and_cursor_complete() {
        let log = std::sync::Arc::new(EventLog::new(4096));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let log = log.clone();
                std::thread::spawn(move || {
                    for i in 0..200 {
                        log.push(
                            EventKind::Node,
                            Severity::Info,
                            Some(format!("t{t}")),
                            format!("t{t}-e{i}"),
                            None,
                        );
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(log.total(), 8 * 200);
        // ring 内 seq 严格递增：snapshot(全量, since_seq=0) 一个不漏。
        let events = log.snapshot(4096, Some(0), &[]);
        assert_eq!(events.len(), 8 * 200, "游标不得漏读任何事件");
        let mut last = 0u64;
        for e in &events {
            assert!(
                e.seq > last,
                "ring 内 seq 必须严格递增：{} <= {}",
                e.seq,
                last
            );
            last = e.seq;
        }
        // 快照尾部 = 最新 seq。
        assert_eq!(last, log.total());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mh-events-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ring_keeps_latest_and_counts_evictions() {
        let log = EventLog::new(3);
        for i in 0..5 {
            log.push(
                EventKind::PeerUp,
                Severity::Info,
                None,
                format!("e{i}"),
                None,
            );
        }
        let events = log.snapshot(10, None, &[]);
        assert_eq!(events.len(), 3, "容量以外的旧事件应被挤出");
        assert_eq!(events.last().unwrap().message, "e4");
        assert_eq!(log.dropped(), 2);
        assert_eq!(log.total(), 5, "seq 单调，不因挤出而回收");
        assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    }

    #[test]
    fn since_and_kind_filters_are_combined() {
        let log = EventLog::new(16);
        log.push(EventKind::PeerUp, Severity::Info, None, "u1", None);
        log.push(EventKind::PeerDown, Severity::Warn, None, "d1", None);
        log.push(EventKind::PeerUp, Severity::Info, None, "u2", None);

        let all_after = log.snapshot(10, Some(1), &[]);
        assert_eq!(all_after.len(), 2);
        let up_only = log.snapshot(10, None, &[EventKind::PeerUp]);
        assert_eq!(up_only.len(), 2);
        let up_after = log.snapshot(10, Some(1), &[EventKind::PeerUp]);
        assert_eq!(up_after.len(), 1);
        assert_eq!(up_after[0].message, "u2");
    }

    #[test]
    fn snapshot_limit_returns_most_recent() {
        let log = EventLog::new(16);
        for i in 0..6 {
            log.push(EventKind::Node, Severity::Info, None, format!("n{i}"), None);
        }
        let last_two = log.snapshot(2, None, &[]);
        assert_eq!(
            last_two
                .iter()
                .map(|e| e.message.as_str())
                .collect::<Vec<_>>(),
            vec!["n4", "n5"]
        );
    }

    #[test]
    fn file_persists_and_resumes_sequence() {
        let dir = temp_dir("persist");
        let log = EventLog::with_file(8, &dir);
        log.push(EventKind::Node, Severity::Info, None, "started", None);
        log.push(EventKind::PeerUp, Severity::Info, None, "peer", None);
        let path = log.file_path().unwrap().to_path_buf();
        assert!(path.exists(), "事件应写入 JSONL");

        let lines = std::fs::read_to_string(&path).unwrap();
        assert_eq!(lines.lines().count(), 2);
        assert!(lines.contains("\"started\""));

        // 重启：读回历史并接续 seq。
        let reopened = EventLog::with_file(8, &dir);
        assert_eq!(reopened.total(), 2, "seq 应从文件接续，不倒退");
        let events = reopened.snapshot(8, None, &[]);
        assert_eq!(events.len(), 2);
        let next = reopened.push(EventKind::Node, Severity::Info, None, "again", None);
        assert_eq!(next.seq, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_after_rotation_crash_preserves_sequence_and_ring() {
        let dir = temp_dir("rotate-crash");
        let log = EventLog::with_file(8, &dir);
        log.push(EventKind::Node, Severity::Info, None, "first", None);
        log.push(EventKind::Node, Severity::Info, None, "second", None);
        let path = log.file_path().unwrap().to_path_buf();
        let rotated = path.with_extension("jsonl.1");
        // 模拟 append_file 刚把当前文件 rename 成 .jsonl.1 后、首次写入新文件前崩溃。
        std::fs::rename(&path, &rotated).unwrap();

        let reopened = EventLog::with_file(8, &dir);
        assert_eq!(
            reopened.total(),
            2,
            "seq 必须从 .jsonl.1 接续，不能重置为 0"
        );
        let events = reopened.snapshot(8, None, &[]);
        assert_eq!(
            events
                .iter()
                .map(|e| e.message.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"],
            "重启后内存环应由 .jsonl.1 补齐"
        );
        let next = reopened.push(EventKind::Node, Severity::Info, None, "third", None);
        assert_eq!(next.seq, 3, "轮转后首个新事件序号必须递增");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_rotates_once_at_cap() {
        let dir = temp_dir("rotate");
        let log = EventLog::with_file(4, &dir);
        let big = "x".repeat(64 * 1024);
        for _ in 0..40 {
            log.push(EventKind::Node, Severity::Info, None, big.clone(), None);
        }
        let path = log.file_path().unwrap().to_path_buf();
        let rotated = path.with_extension("jsonl.1");
        assert!(rotated.exists(), "超上限后应轮转出 .jsonl.1");
        let current = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        assert!(
            current <= MAX_FILE_BYTES,
            "当前文件必须受 MAX_FILE_BYTES 约束，实际 {current}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn instance_scope_tags_events_and_isolates_logs() {
        let home = EventLog::new_for_instance(8, "home");
        let office = EventLog::new_for_instance(8, "office");
        home.emit(
            EventKind::Node,
            Severity::Info,
            None,
            "home-only-probe",
            None,
        );
        office.emit(
            EventKind::Node,
            Severity::Info,
            None,
            "office-only-probe",
            None,
        );

        let home_events = home.snapshot(8, None, &[]);
        assert_eq!(home_events.len(), 1, "每个实例只看到自己的事件");
        assert_eq!(home_events[0].message, "home-only-probe");
        assert_eq!(home_events[0].instance_id.as_deref(), Some("home"));
        assert_eq!(
            office.snapshot(8, None, &[])[0].instance_id.as_deref(),
            Some("office")
        );
        // 单节点日志不带实例字段（JSON 与旧版完全一致）。
        let plain = EventLog::new(8);
        let event = plain.push(EventKind::Node, Severity::Info, None, "plain", None);
        assert!(event.instance_id.is_none());
        assert_eq!(plain.instance(), None);
    }

    #[test]
    fn instance_logs_write_separate_files() {
        let home = temp_dir("home");
        let office = temp_dir("office");
        let a = EventLog::with_file_for_instance(8, &home, "home");
        let b = EventLog::with_file_for_instance(8, &office, "office");
        a.emit(EventKind::Node, Severity::Info, None, "a", None);
        b.emit(EventKind::Node, Severity::Info, None, "b", None);

        let a_text = std::fs::read_to_string(a.file_path().expect("file path")).unwrap_or_default();
        let b_text = std::fs::read_to_string(b.file_path().expect("file path")).unwrap_or_default();
        assert!(a_text.contains("\"instanceId\":\"home\""), "{a_text}");
        assert!(a_text.contains("\"message\":\"a\""));
        assert!(!a_text.contains("\"message\":\"b\""));
        assert!(b_text.contains("\"instanceId\":\"office\""), "{b_text}");
        assert!(!b_text.contains("\"message\":\"a\""));
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&office);
    }

    #[test]
    fn kind_strings_round_trip() {
        for kind in EventKind::ALL {
            assert_eq!(EventKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(EventKind::parse("nope"), None);
    }

    #[test]
    fn detail_is_optional_and_serialized_when_present() {
        let log = EventLog::new(4);
        let e = log.push(
            EventKind::TransportDegraded,
            Severity::Warn,
            Some("0011223344556677".into()),
            "降级 WSS",
            Some("{\"tier\":\"wss\"}".into()),
        );
        let text = serde_json::to_string(&e).unwrap();
        assert!(text.contains("\"peer\":\"0011223344556677\""));
        assert!(text.contains("\"detail\":\"{\\\"tier\\\":\\\"wss\\\"}\""));
        let plain = log.push(EventKind::Node, Severity::Info, None, "x", None);
        let text = serde_json::to_string(&plain).unwrap();
        assert!(!text.contains("peer"), "无对端时不应出现空字段: {text}");
        assert!(!text.contains("detail"));
    }
}
