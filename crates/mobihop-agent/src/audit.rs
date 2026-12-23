//!智能体调用审计（Harmony H1）。
//!
//! 依据：外部归档《MobiHop 远程agent协同模块可行性分析》第六部分（原始文档未随仓库保留）
//! 「日志审计：完整记录哪个设备、哪个用户、通过哪个 Agent、在什么时间执行了什么操作」。
//!
//! **隐私纪律**：
//! - **参数摘要**而非原文 —— 完整参数可能含密钥、令牌、隐私数据；
//!   落盘只保留**长度 + 前若干字符 + 参数名**，且对疑似敏感参数名直接脱敏；
//! - **不记录凭据原文** —— 见 [`redact_param_name`]；
//! - 审计文件权限受限（0600）。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::Principal;

/// 哈希链的创世前序（每份日志从空链开始）。
pub const AUDIT_GENESIS_HASH: &str = "genesis";

/// 审计条目。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    /// 时间戳（Unix 毫秒）。
    pub at_ms: u64,
    /// 调用方节点 ID（16 位十六进制）。
    pub caller_node_id: String,
    /// 调用方节点别名（便于人读；未知则空）。
    pub caller_alias: String,
    /// 工具名（不含命名空间前缀时即原名）。
    pub tool_name: String,
    /// 参数摘要（**脱敏后**）。
    pub args_summary: String,
    /// 结果：`allowed` / `denied` / `done` / `error`。
    pub outcome: String,
    /// 拒绝 / 出错原因（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 调用链 ID（Host 请求 ID / Agent 请求 ID，可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// 关联会话 ID（Host 会话 / Web 反代会话，可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 统一调用主体（Phase C）。老日志缺省为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    /// 调用耗时（毫秒）。仅用于可观测性，**不纳入哈希链**：
    /// 旧日志没有该字段，纳入会让既有链校验失败；调用参数、主体与结果仍由
    /// 哈希链保护。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// 哈希链序号（从 0 开始）。
    #[serde(default)]
    pub seq: u64,
    /// 前一条目的哈希（首条为 `genesis`）。
    #[serde(default)]
    pub prev_hash: String,
    /// 本条目的 SHA-256（空串表示升级前的旧日志，无法回溯校验）。
    #[serde(default)]
    pub hash: String,
}

/// 链状态（进程内串行写，保证 seq/prev 与落盘顺序一致）。
#[derive(Debug)]
struct ChainState {
    seq: u64,
    prev_hash: String,
}

/// 审计链校验报告（导出与诊断共用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainReport {
    /// 可解析的审计条目总数。
    pub entries: usize,
    /// 已带哈希链的条目数。
    pub chained: usize,
    /// 升级前旧格式（可解析为 `AuditEntry` 但无 `hash`）行数（无法回溯校验；
    /// 无法解析的垃圾行直接判 `ok=false`，不计入 `legacy`）。
    pub legacy: usize,
    /// 链是否完整（从首条开始 seq/prev/hash 全部一致）。
    pub ok: bool,
    /// 链头哈希（无链条目时为空串）。
    pub head: String,
    /// 首个不一致原因（ok=true 时为 None）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 审计记录器（线程安全；写 JSONL）。
pub struct AuditLog {
    path: PathBuf,
    /// 内存中的最近条目（便于 RPC / 界面查询）。
    recent: Mutex<Vec<AuditEntry>>,
    /// 内存保留上限（防止无界增长）。
    capacity: usize,
    /// 哈希链状态（从已有文件尾部恢复）。
    chain: Mutex<ChainState>,
    /// A-6：可选事件回调（节点侧注入；把每条审计转成 WS 事件 / 事件时间线）。
    listener: OnceLock<AuditListener>,
    /// E-7：多订阅者广播（MCP HTTP SSE 用它实时推送工具 / 审批事件）。
    events: tokio::sync::broadcast::Sender<AuditEntry>,
}

/// 审计事件回调（类型擦除，避免 `AuditLog` → 控制面状态的循环依赖）。
pub type AuditListener = Arc<dyn Fn(&AuditEntry) + Send + Sync>;

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .field("capacity", &self.capacity)
            .field("listener", &self.listener.get().is_some())
            .finish_non_exhaustive()
    }
}

/// 统计 / 时间线读取审计文件时的行上限（防止大文件把控制台拖死）。
pub const AUDIT_TAIL_LIMIT: usize = 5000;

impl AuditLog {
    /// 创建审计记录器（写 `path` 指定的 JSONL 文件）。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let (seq, prev_hash) = load_chain_head(&path);
        Self {
            path,
            recent: Mutex::new(Vec::new()),
            capacity: 512,
            chain: Mutex::new(ChainState { seq, prev_hash }),
            listener: OnceLock::new(),
            events: tokio::sync::broadcast::channel(64).0,
        }
    }

    /// E-7：订阅审计事件流（每条新审计都会推送；落后时按 lagged 自行重新拉取）。
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<AuditEntry> {
        self.events.subscribe()
    }

    /// A-6：挂上审计事件回调（只能设置一次；重复设置保留先到者）。
    ///
    /// 回调在**释放链锁之后**执行，且 panic 被吞掉 —— 观测侧出故障不得影响
    /// 审计落盘与工具调用主流程。
    pub fn set_listener(&self, listener: AuditListener) {
        if self.listener.set(listener).is_err() {
            tracing::warn!("审计事件回调已设置，忽略重复注入");
        }
    }

    /// 记录一条审计。
    ///
    /// 链字段由记录器统一填写，调用方无法伪造 seq/prev/hash；写入串行化，
    /// 保证文件顺序与链顺序一致。
    pub fn record(&self, mut entry: AuditEntry) {
        {
            let mut chain = self.chain.lock().unwrap_or_else(|e| e.into_inner());
            entry.seq = chain.seq;
            entry.prev_hash = chain.prev_hash.clone();
            entry.hash = compute_hash(&entry);

            // 内存环（保持最近 N 条）。
            {
                let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
                recent.push(entry.clone());
                if recent.len() > self.capacity {
                    let excess = recent.len() - self.capacity;
                    recent.drain(0..excess);
                }
            }
            // 落盘（失败只记录日志，不影响主流程）；失败不推进链，避免制造空洞。
            match self.append_to_file(&entry) {
                Ok(()) => {
                    chain.seq += 1;
                    chain.prev_hash = entry.hash.clone();
                }
                Err(e) => tracing::warn!(error = %e, "审计日志写入失败"),
            }
        }
        // A-6：链锁与内存锁都已释放，再通知观测侧（回调里可能再写事件日志 / 广播）。
        if let Some(listener) = self.listener.get() {
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener(&entry)));
            if result.is_err() {
                tracing::warn!("审计事件回调 panic（已忽略，不影响审计落盘）");
            }
        }
        // E-7：广播给所有订阅者（无订阅者时 `send` 返回 Err，忽略即可）。
        let _ = self.events.send(entry);
    }

    /// 校验当前日志文件的哈希链。
    pub fn verify(&self) -> std::io::Result<AuditChainReport> {
        verify_file(&self.path)
    }

    /// 追加到文件。
    fn append_to_file(&self, entry: &AuditEntry) -> std::io::Result<()> {
        // 自动创建父目录（数据目录可能尚不存在）。
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        // 审计含调用方身份信息：Unix 下创建即 0600，避免先按 umask 创建再收紧的可读窗口。
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&self.path)?;
        writeln!(f, "{line}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// 最近条目（倒序，最新在前）。
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        let start = recent.len().saturating_sub(limit);
        let mut out: Vec<AuditEntry> = recent[start..].to_vec();
        out.reverse();
        out
    }

    /// 审计文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// F-6 / F-4：从 JSONL **文件**读最近 `limit` 条（内存环只有 512 条，统计与
    /// 时间线需要更长的窗口）。按文件顺序返回（最旧在前），坏行跳过并计数。
    ///
    /// 返回 `(条目, 跳过的坏行数)`。文件不存在时返回空。
    ///
    /// 只从文件尾部按块反向读取（不再一次读入整个 JSONL，避免审计文件长大后
    /// 每次统计/时间线查询都整文件读入内存并全量解析）；`skipped` 是实际读取
    /// 范围内的坏行数。
    pub fn read_tail(&self, limit: usize) -> (Vec<AuditEntry>, usize) {
        if limit == 0 {
            return (Vec::new(), 0);
        }
        // 坏行可能占据尾部：按倍数扩大读取窗口，直到凑够 limit 条或读到文件头。
        let mut want = limit.max(16);
        loop {
            let (lines, reached_start) = match read_last_nonempty_lines(&self.path, want) {
                Ok(v) => v,
                Err(_) => return (Vec::new(), 0),
            };
            let mut skipped = 0usize;
            let mut entries: Vec<AuditEntry> = Vec::new();
            for line in &lines {
                match serde_json::from_str::<AuditEntry>(line.trim()) {
                    Ok(entry) => entries.push(entry),
                    Err(_) => skipped += 1,
                }
            }
            let enough = entries.len() >= limit || reached_start;
            if entries.len() > limit {
                entries.drain(..entries.len() - limit);
            }
            if enough || want >= limit.saturating_mul(16) {
                return (entries, skipped);
            }
            want = want.saturating_mul(2);
        }
    }
}

/// 反向按块读取文件末尾至多 `max_lines` 条非空行（按文件顺序，最旧在前）。
///
/// 返回 `(行, 是否读到了文件头)`；`max_lines == 0` 时返回空。
fn read_last_nonempty_lines(path: &Path, max_lines: usize) -> std::io::Result<(Vec<String>, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    if max_lines == 0 {
        return Ok((Vec::new(), true));
    }
    const CHUNK: u64 = 32 * 1024;
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let mut pos = len;
    let mut buf: Vec<u8> = Vec::new();
    let mut newlines = 0usize;
    loop {
        if pos == 0 {
            break;
        }
        let take = CHUNK.min(pos);
        pos -= take;
        file.seek(SeekFrom::Start(pos))?;
        let mut chunk = vec![0u8; take as usize];
        file.read_exact(&mut chunk)?;
        newlines += chunk.iter().filter(|&&b| b == b'\n').count();
        chunk.extend_from_slice(&buf);
        buf = chunk;
        // 多读一条换行的余量：即使尾行为空行/无换行，也保证窗口内有足够行。
        if newlines > max_lines {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.to_string())
        .collect();
    // 未读到文件头时，窗口第一行可能是被块边界截断的半行，丢弃以免误计为坏行。
    if pos > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    if lines.len() > max_lines {
        lines.drain(..lines.len() - max_lines);
    }
    Ok((lines, pos == 0))
}

/// 哈希计算输入（字段顺序固定，不包含 `hash` 自身）。
#[derive(Serialize)]
struct HashPayload<'a> {
    seq: u64,
    prev_hash: &'a str,
    at_ms: u64,
    caller_node_id: &'a str,
    caller_alias: &'a str,
    tool_name: &'a str,
    args_summary: &'a str,
    outcome: &'a str,
    reason: Option<&'a str>,
    call_id: Option<&'a str>,
    session_id: Option<&'a str>,
    principal: Option<&'a Principal>,
}

fn compute_hash(entry: &AuditEntry) -> String {
    let payload = HashPayload {
        seq: entry.seq,
        prev_hash: &entry.prev_hash,
        at_ms: entry.at_ms,
        caller_node_id: &entry.caller_node_id,
        caller_alias: &entry.caller_alias,
        tool_name: &entry.tool_name,
        args_summary: &entry.args_summary,
        outcome: &entry.outcome,
        reason: entry.reason.as_deref(),
        call_id: entry.call_id.as_deref(),
        session_id: entry.session_id.as_deref(),
        principal: entry.principal.as_ref(),
    };
    // serde_json 对结构体按声明顺序输出，跨进程/平台稳定。
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 从文件尾部恢复链状态；旧格式行没有 hash，从头开始新链。
fn load_chain_head(path: &Path) -> (u64, String) {
    // 从尾部反向扫描（不再整文件读入内存）：跳过无法解析的尾部坏行，
    // 遇到旧格式行（无 hash）则从创世重新开始。
    let mut want = 16usize;
    loop {
        let (lines, reached_start) = match read_last_nonempty_lines(path, want) {
            Ok(v) => v,
            Err(_) => return (0, AUDIT_GENESIS_HASH.into()),
        };
        for line in lines.iter().rev() {
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(line.trim()) {
                if !entry.hash.is_empty() {
                    return (entry.seq.saturating_add(1), entry.hash);
                }
                return (0, AUDIT_GENESIS_HASH.into());
            }
        }
        if reached_start || want >= 1 << 20 {
            return (0, AUDIT_GENESIS_HASH.into());
        }
        want = want.saturating_mul(2);
    }
}

/// 校验 JSONL 审计文件的哈希链。
///
/// - 链从 `seq=0 / prev=genesis` 开始，逐条校验 `prevHash` 与重算的 `hash`；
/// - 升级前旧行（可解析为 `AuditEntry` 且无 `hash`）只允许出现在文件**前缀**（首个带链条目之前），计为 `legacy`；
/// - 文件任意位置出现无法解析的垃圾行都判 `ok=false`（链前垃圾行不得伪装成 legacy 前缀）；
/// - 一旦进入首个带链条目，任何坏行或空 `hash`（如伪造的 `"hash": ""`）都判 `ok=false`；
/// - 任一断点写入 `error` 并返回 `ok=false`，不会静默通过。
pub fn verify_file(path: impl AsRef<Path>) -> std::io::Result<AuditChainReport> {
    let file = std::fs::File::open(path.as_ref())?;
    Ok(verify_reader(std::io::BufReader::new(file)))
}

/// 在内存字节上校验哈希链（与 [`verify_file`] 同一套规则）。
///
/// 导出签名时先对同一份字节调用本函数再签名，避免「校验后重读文件」的 TOCTOU 窗口。
pub fn verify_bytes(bytes: &[u8]) -> AuditChainReport {
    verify_reader(std::io::BufReader::new(bytes))
}

fn verify_reader(reader: impl std::io::BufRead) -> AuditChainReport {
    let mut report = AuditChainReport {
        entries: 0,
        chained: 0,
        legacy: 0,
        ok: true,
        head: String::new(),
        error: None,
    };
    let mut expected_seq = 0u64;
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    let mut chain_started = false;
    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(e) => {
                report.ok = false;
                report
                    .error
                    .get_or_insert_with(|| format!("读取审计日志行失败: {e}"));
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
            report.ok = false;
            report.error.get_or_insert_with(|| {
                if chain_started {
                    "链条目之后出现无法解析的坏行".to_string()
                } else {
                    "链条目前的前缀中出现无法解析的行（legacy 仅允许可解析的无 hash AuditEntry）"
                        .to_string()
                }
            });
            continue;
        };
        report.entries += 1;
        if entry.hash.is_empty() {
            if chain_started {
                report.ok = false;
                report
                    .error
                    .get_or_insert_with(|| format!("链条目之后出现空 hash（seq {}）", entry.seq));
            } else {
                report.legacy += 1;
            }
            continue;
        }
        chain_started = true;
        if report.chained == 0 && entry.seq != 0 {
            report.ok = false;
            report
                .error
                .get_or_insert_with(|| format!("链首序号应为 0，实际为 {}", entry.seq));
        }
        if entry.seq != expected_seq {
            report.ok = false;
            report.error.get_or_insert_with(|| {
                format!("序号断裂：期望 {expected_seq}，实际 {}", entry.seq)
            });
        }
        if entry.prev_hash != expected_prev {
            report.ok = false;
            report
                .error
                .get_or_insert_with(|| format!("前序哈希不匹配（seq {}）", entry.seq));
        }
        let recomputed = compute_hash(&entry);
        if recomputed != entry.hash {
            report.ok = false;
            report
                .error
                .get_or_insert_with(|| format!("条目内容被篡改（seq {}）", entry.seq));
        }
        report.chained += 1;
        expected_seq = entry.seq.saturating_add(1);
        expected_prev = entry.hash.clone();
        report.head = entry.hash;
    }
    report
}

/// 生成参数摘要：**不含参数原文**。
///
/// 形如 `a=12, b=<redacted>, c=<3 chars>` —— 只给**长度**与**前缀**，
/// 对疑似敏感参数名完全脱敏。
pub fn summarize_args(args: &serde_json::Value) -> String {
    match args {
        serde_json::Value::Object(map) => {
            let mut parts: Vec<String> = Vec::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_param(k) {
                    parts.push(format!("{k}=<redacted>"));
                    continue;
                }
                let text = match v {
                    serde_json::Value::String(s) => {
                        let count = s.chars().count();
                        if count > 8 {
                            let preview: String = s.chars().take(8).collect();
                            format!("<{count} chars>:{preview}")
                        } else {
                            format!("<{count} chars>")
                        }
                    }
                    other => {
                        let t = other.to_string();
                        format!("<{} chars>", t.chars().count())
                    }
                };
                parts.push(format!("{k}={text}"));
            }
            parts.join(", ")
        }
        serde_json::Value::String(s) => format!("<{} chars>", s.chars().count()),
        serde_json::Value::Null => "null".into(),
        other => format!("<{} chars>", other.to_string().chars().count()),
    }
}

/// 参数名是否疑似敏感（需完全脱敏）。
pub fn is_sensitive_param(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "key",
        "apikey",
        "api_key",
        "credential",
        "auth",
        "session",
        "cookie",
        "private",
        "signature",
        "bearer",
    ]
    .iter()
    .any(|k| n.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tool: &str) -> AuditEntry {
        AuditEntry {
            at_ms: 1_700_000_000_000,
            caller_node_id: "0ad166dd28e151e0".into(),
            caller_alias: "win11".into(),
            tool_name: tool.into(),
            args_summary: String::new(),
            outcome: "done".into(),
            reason: None,
            ..Default::default()
        }
    }

    #[test]
    fn record_appends_jsonl_and_keeps_recent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.record(entry("fs_read"));
        log.record(entry("shell_exec"));
        // 文件两行。
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        // recent 倒序，最新在前。
        let recent = log.recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].tool_name, "shell_exec");
    }

    #[test]
    fn sensitive_params_are_fully_redacted() {
        let args = serde_json::json!({
            "path": "/tmp/x",
            "password": "hunter2",
            "api_key": "sk-123",
            "token": "t"
        });
        let s = summarize_args(&args);
        assert!(s.contains("password=<redacted>"), "{s}");
        assert!(s.contains("api_key=<redacted>"), "{s}");
        assert!(s.contains("token=<redacted>"), "{s}");
        // 普通参数只给长度与前缀。
        assert!(s.contains("path=<6 chars>"), "{s}");
        // 摘要里不得出现密码原文。
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("sk-123"));
    }

    #[test]
    fn sensitive_param_detection() {
        assert!(is_sensitive_param("Password"));
        assert!(is_sensitive_param("apiKey"));
        assert!(is_sensitive_param("session_token"));
        assert!(!is_sensitive_param("path"));
        assert!(!is_sensitive_param("count"));
    }

    #[test]
    fn memory_ring_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("a.jsonl"));
        for i in 0..1000 {
            log.record(entry(&format!("t{i}")));
        }
        assert!(log.recent(10_000).len() <= 512, "内存保留应有上限");
    }

    #[test]
    fn hash_chain_is_verifiable_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.record(entry("fs_read"));
        log.record(entry("shell_exec"));

        let report = log.verify().unwrap();
        assert!(report.ok, "链应完整: {report:?}");
        assert_eq!(report.chained, 2);
        assert_eq!(report.head.len(), 64);

        // 篡改第二条内容但不改 hash ⇒ 必须失败。
        let mut lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        lines[1] = lines[1].replace("shell_exec", "shell_exec_tampered");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let report = AuditLog::new(&path).verify().unwrap();
        assert!(!report.ok, "篡改后链必须失效: {report:?}");
        assert!(report.error.is_some());
    }

    #[test]
    fn duration_is_observable_but_outside_the_hash_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        let mut timed = entry("fs_read");
        timed.duration_ms = Some(7);
        log.record(timed);
        assert!(log.verify().unwrap().ok);

        // durationMs 只用于排障，不纳入 HashPayload：老日志升级后仍可验链。
        // 修改它不会让链失效，修改业务字段才会。
        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let mut value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        value["durationMs"] = serde_json::json!(9999);
        std::fs::write(&path, serde_json::to_string(&value).unwrap() + "\n").unwrap();
        assert!(
            AuditLog::new(&path).verify().unwrap().ok,
            "durationMs 不应参与哈希"
        );

        value["toolName"] = serde_json::json!("fs_write");
        std::fs::write(&path, serde_json::to_string(&value).unwrap() + "\n").unwrap();
        assert!(
            !AuditLog::new(&path).verify().unwrap().ok,
            "业务字段篡改必须被哈希链发现"
        );
    }

    #[test]
    fn chain_continues_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        AuditLog::new(&path).record(entry("first"));
        let reopened = AuditLog::new(&path);
        reopened.record(entry("second"));
        let report = reopened.verify().unwrap();
        assert!(report.ok, "重启后应续链: {report:?}");
        assert_eq!(report.chained, 2);
        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let second: AuditEntry = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(second.seq, 1);
    }

    #[test]
    fn legacy_lines_are_counted_not_silently_chained() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let legacy = entry("old");
        assert!(legacy.hash.is_empty());
        std::fs::write(&path, serde_json::to_string(&legacy).unwrap() + "\n").unwrap();
        let log = AuditLog::new(&path);
        log.record(entry("new"));
        let report = log.verify().unwrap();
        assert!(report.ok, "旧行之后的链仍应完整: {report:?}");
        assert_eq!(report.legacy, 1);
        assert_eq!(report.chained, 1);
    }

    #[test]
    fn unparseable_lines_even_before_chain_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "not-json\n{\"tool\":\"old\"}\n").unwrap();
        let report = verify_file(&path).unwrap();
        assert!(!report.ok, "链前垃圾行必须判 ok=false: {report:?}");
        assert_eq!(report.chained, 0);

        let path2 = dir.path().join("garbage-only.jsonl");
        std::fs::write(&path2, "garbage line 1\ngarbage line 2\n").unwrap();
        let report2 = verify_file(&path2).unwrap();
        assert!(!report2.ok);
        assert!(report2.error.is_some());
    }

    /// P0-6：进入链条目之后，伪造的空 hash 行与坏行必须判 `ok=false`，不能静默归为 legacy。
    #[test]
    fn p06_empty_hash_or_bad_line_after_chain_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.record(entry("fs_read"));
        assert!(log.verify().unwrap().ok);

        // 追加一条伪造的 "hash": "" 条目（序号延续合法位置）⇒ 必须失败。
        let mut forged = entry("shell_exec");
        forged.seq = 1;
        forged.prev_hash = log.verify().unwrap().head;
        forged.hash = String::new();
        let line = serde_json::to_string(&forged).unwrap();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&line);
        text.push('\n');
        std::fs::write(&path, &text).unwrap();
        let report = log.verify().unwrap();
        assert!(!report.ok, "链后空 hash 必须判失败: {report:?}");
        assert_eq!(report.legacy, 0);

        // 恢复合法文件后再追加不可解析坏行 ⇒ 必须失败。
        log.record(entry("fs_read"));
        let mut text = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| !l.contains("\"seq\":1,\"prevHash\":\""))
            .collect::<Vec<_>>()
            .join("\n");
        text.push_str("\nnot-json-after-chain\n");
        std::fs::write(&path, text).unwrap();
        let report = verify_file(&path).unwrap();
        assert!(!report.ok, "链后坏行必须判失败: {report:?}");
    }

    #[test]
    fn reason_is_preserved_for_denials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        let mut e = entry("shell_exec");
        e.outcome = "denied".into();
        e.reason = Some("高危命令黑名单".into());
        log.record(e);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("denied"));
        assert!(text.contains("高危命令黑名单"));
    }

    /// A-6：回调在链锁释放后逐条收到审计，且不得破坏哈希链。
    #[test]
    fn listener_sees_every_entry_and_chain_stays_valid() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("listener.jsonl"));
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = seen.clone();
        log.set_listener(std::sync::Arc::new(move |entry: &AuditEntry| {
            sink.lock().unwrap().push(entry.tool_name.clone())
        }));
        log.record(entry("fs_read"));
        log.record(entry("shell_exec"));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["fs_read".to_string(), "shell_exec".to_string()]
        );
        assert!(log.verify().unwrap().ok, "回调不得影响哈希链");
    }

    /// E-7：订阅者能实时收到每条审计（HTTP SSE 用它推送工具 / 审批事件）。
    #[test]
    fn subscribers_receive_every_entry() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("sse.jsonl"));
        let mut rx = log.subscribe();
        log.record(entry("fs_read"));
        let got = rx.try_recv().expect("订阅者应收到审计事件");
        assert_eq!(got.tool_name, "fs_read");
    }

    /// A-6：回调 panic 被吞掉 —— 观测侧故障不得影响审计落盘与后续写入。
    #[test]
    fn listener_panic_does_not_break_audit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panic.jsonl");
        let log = AuditLog::new(&path);
        log.set_listener(std::sync::Arc::new(|_entry: &AuditEntry| {
            panic!("观测侧故意 panic");
        }));
        log.record(entry("fs_read"));
        log.record(entry("shell_exec"));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        assert!(log.verify().unwrap().ok);
    }

    #[test]
    fn read_tail_and_chain_head_scan_from_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.jsonl");
        let log = AuditLog::new(&path);
        for _ in 0..1500 {
            log.record(entry("fs_read"));
        }
        let (before, _) = log.read_tail(1);
        let last_seq = before[0].seq;
        assert_eq!(log.read_tail(0).0.len(), 0);

        // 尾部追加一条坏行（例如写入中途掉电留下的半行）：read_tail 跳过并计数，
        // 重启后的链头仍从最后一条合法记录续接（不会因整文件 read_to_string 失败而从头开始）。
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f, "{{\"seq\":9999,\"broken\":").unwrap();

        let (tail, skipped) = log.read_tail(3);
        assert_eq!(skipped, 1, "尾部坏行应计入 skipped");
        let seqs: Vec<u64> = tail.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![last_seq - 2, last_seq - 1, last_seq]);

        let reopened = AuditLog::new(&path);
        reopened.record(entry("fs_write"));
        let (after, _) = reopened.read_tail(1);
        assert_eq!(after[0].seq, last_seq + 1, "链头必须从尾部续接");
    }
}
