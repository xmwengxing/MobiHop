use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

const MAX_TAIL_LINES: usize = 1000;
const MAX_TAIL_BYTES: u64 = 256 * 1024;
const MAX_LINE_CHARS: usize = 8192;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogTail {
    pub path: Option<String>,
    pub lines: Vec<String>,
    pub line_count: usize,
    pub truncated: bool,
    pub size_bytes: u64,
    pub updated_at_ms: Option<u64>,
    pub note: String,
}

impl LogTail {
    pub fn unavailable(note: impl Into<String>) -> Self {
        Self {
            path: None,
            lines: Vec::new(),
            line_count: 0,
            truncated: false,
            size_bytes: 0,
            updated_at_ms: None,
            note: note.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogLevelView {
    pub level: Option<String>,
    pub writable: bool,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogLevelUpdate {
    pub level: String,
    #[serde(default)]
    pub confirm: bool,
}

pub trait LevelControl: Send + Sync {
    fn level(&self) -> String;
    fn set_level(&self, level: &str) -> Result<String, String>;
}

pub struct EnvFilterControl {
    handle: tracing_subscriber::reload::Handle<
        tracing_subscriber::EnvFilter,
        tracing_subscriber::Registry,
    >,
    current: std::sync::Mutex<String>,
}

impl EnvFilterControl {
    pub fn new(
        handle: tracing_subscriber::reload::Handle<
            tracing_subscriber::EnvFilter,
            tracing_subscriber::Registry,
        >,
        initial: impl Into<String>,
    ) -> Self {
        Self {
            handle,
            current: std::sync::Mutex::new(initial.into()),
        }
    }
}

impl LevelControl for EnvFilterControl {
    fn level(&self) -> String {
        self.current
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn set_level(&self, level: &str) -> Result<String, String> {
        let filter = tracing_subscriber::EnvFilter::try_new(level)
            .map_err(|error| format!("日志级别或过滤指令非法: {error}"))?;
        self.handle
            .modify(|current| *current = filter)
            .map_err(|error| format!("应用日志级别失败: {error}"))?;
        *self
            .current
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = level.to_string();
        Ok(level.to_string())
    }
}

static LEVEL_CONTROL: OnceLock<Arc<dyn LevelControl>> = OnceLock::new();

pub fn install_level_control(control: Arc<dyn LevelControl>) -> bool {
    LEVEL_CONTROL.set(control).is_ok()
}

pub fn level_control() -> Option<Arc<dyn LevelControl>> {
    LEVEL_CONTROL.get().cloned()
}

pub fn available() -> bool {
    LEVEL_CONTROL.get().is_some()
}

pub fn level_view() -> LogLevelView {
    match level_control() {
        Some(control) => LogLevelView {
            level: Some(control.level()),
            writable: true,
            note: "日志级别可在运行中切换；新级别立即生效，不会重启节点。".into(),
        },
        None => LogLevelView {
            level: None,
            writable: false,
            note: if cfg!(target_os = "android") {
                "Android 嵌入式节点未装配 tracing 重载句柄，日志级别不可热切换；请使用 logcat 查看诊断日志。"
            } else {
                "当前进程未装配 tracing 重载句柄；级别切换不可用，重启后仍按启动参数生效。"
            }
            .into(),
        },
    }
}

pub fn set_level(level: &str) -> Result<LogLevelView, String> {
    let level = level.trim();
    if level.is_empty() {
        return Err("日志级别不能为空".into());
    }
    if level.len() > 256 {
        return Err("日志级别过长（最大 256 字节）".into());
    }
    if level.chars().any(char::is_control) {
        return Err("日志级别包含非法控制字符".into());
    }
    let control = level_control().ok_or_else(|| "当前进程未装配日志级别重载句柄".to_string())?;
    control.set_level(level)?;
    Ok(level_view())
}

pub fn tail_file(path: &Path, limit: usize) -> Result<LogTail, String> {
    if !path.is_file() {
        return Ok(LogTail::unavailable(
            "未发现服务日志文件；前台运行时日志输出到终端，安装为系统服务后写入 service.log。",
        ));
    }
    let metadata = std::fs::metadata(path).map_err(|e| format!("读取日志元数据失败: {e}"))?;
    let size_bytes = metadata.len();
    let updated_at_ms = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64);
    let start = size_bytes.saturating_sub(MAX_TAIL_BYTES);
    let mut file = File::open(path).map_err(|e| format!("打开日志文件失败: {e}"))?;
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("定位日志文件失败: {e}"))?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("读取日志文件失败: {e}"))?;
    let mut lines: Vec<String> = bytes
        .split(|byte| *byte == b'\n')
        .map(|raw| String::from_utf8_lossy(raw).into_owned())
        .collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let truncated_by_bytes = start > 0;
    let mut redactor = LineRedactor::default();
    let mut redacted: Vec<String> = lines
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| redactor.redact(&line))
        .collect();
    if truncated_by_bytes {
        // 窗口可能从私钥块中间开始（BEGIN 标记已被裁掉）：块体是纯 base64 的
        // 长行，前导部分同样按密钥材料处理，直到遇到正常日志行。
        for line in redacted.iter_mut() {
            if line.as_str() == PRIVATE_KEY_PLACEHOLDER || !looks_like_key_body(line) {
                break;
            }
            *line = PRIVATE_KEY_PLACEHOLDER.into();
        }
    }
    let limit = limit.clamp(1, MAX_TAIL_LINES);
    let mut truncated = truncated_by_bytes;
    if redacted.len() > limit {
        redacted = redacted.split_off(redacted.len() - limit);
        truncated = true;
    }
    let note = if truncated {
        format!(
            "仅返回最近 {} 行；更早内容或超长窗口已截断（读取上限 {} KiB）。",
            redacted.len(),
            MAX_TAIL_BYTES / 1024
        )
    } else {
        "已返回当前日志尾部；不含 Token、凭据或邀请链接。".into()
    };
    Ok(LogTail {
        path: Some(path.display().to_string()),
        line_count: redacted.len(),
        lines: redacted,
        truncated,
        size_bytes,
        updated_at_ms,
        note,
    })
}

/// PEM 块体：单行、只含 base64 字符集、足够长，且不是普通日志行。
fn looks_like_key_body(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 32
        && !trimmed.contains(char::is_whitespace)
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
}

fn sensitive_key(key: &str) -> bool {
    matches!(
        key,
        "token"
            | "psk"
            | "secret"
            | "password"
            | "passwd"
            | "enrollment_token"
            | "enrollment-token"
            | "x-enrollment-token"
            | "relay_token"
            | "relay-token"
            | "newpsk"
            | "api_key"
            | "apikey"
    )
}

fn redact_token_value(token: &str) -> Option<String> {
    let lower = token.to_ascii_lowercase();
    for key in [
        "token=",
        "psk=",
        "secret=",
        "password=",
        "enrollment_token=",
        "relay_token=",
    ] {
        if let Some(pos) = lower.find(key) {
            return Some(format!("{}<redacted>", &token[..pos + key.len()]));
        }
    }
    None
}

fn split_key_value(token: &str) -> Option<(&str, bool)> {
    let (index, _separator) = token
        .char_indices()
        .find(|(_, ch)| *ch == '=' || *ch == ':')?;
    let key = token[..index]
        .trim_matches(|ch| ch == '"' || ch == '\'')
        .to_ascii_lowercase();
    if !sensitive_key(&key) {
        return None;
    }
    let has_value = !token[index + 1..]
        .trim_matches(|ch| ch == '"' || ch == '\'')
        .is_empty();
    Some((&token[..=index], has_value))
}

/// 私钥块跨多行（`BEGIN ... PRIVATE KEY-----` 到 `-----END ... PRIVATE KEY-----`），
/// 只按单行判据会放过块体；尾部读取用这个有状态脱敏器整块替换。
#[derive(Default)]
pub struct LineRedactor {
    in_key_block: bool,
}

impl LineRedactor {
    pub fn redact(&mut self, line: &str) -> String {
        // 文件日志层曾默认带 ANSI 颜色码（ESC[..m）：浏览器 <pre> 里渲染成
        // 一个个方块/空白，用户看到「运行日志全是乱码」。读取端先剥离转义
        // 序列再脱敏，存量 service.log 无需轮转即可正常显示。
        let stripped;
        let line = if line.contains('\u{1b}') {
            stripped = strip_ansi_sequences(line);
            &stripped
        } else {
            line
        };
        if self.in_key_block {
            if line.contains("END") && line.contains("PRIVATE KEY") {
                self.in_key_block = false;
            }
            return PRIVATE_KEY_PLACEHOLDER.into();
        }
        if line.contains("PRIVATE KEY") {
            // 只出现 BEGIN 标记（END 在同一行时不会进入块状态）。
            self.in_key_block = line.contains("BEGIN") && !line.contains("END");
            return PRIVATE_KEY_PLACEHOLDER.into();
        }
        redact_single_line(line)
    }
}

/// 剥离 ANSI 转义序列（CSI 颜色/光标码、OSC 超链接等）与其它控制字符（保留制表符）。
///
/// tracing_subscriber 的 fmt 层默认 `ansi=true`：写入 `service.log` 的每一行都带
/// `ESC[36m` 之类颜色码，直接发给 WebUI 的 `<pre>` 会渲染成空格/方块（□）。
/// 写盘层已关闭 ANSI（见 `mobihop-cli` 的日志装配），这里再剥一次以兼容存量日志。
pub fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            match chars.next() {
                Some('[') => {
                    // CSI：参数字节（0x30–0x3F）/中间字节（0x20–0x2F），以
                    // 0x40–0x7E 的最终字节收尾。
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC：以 BEL 或 ST（ESC \）收尾。
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\u{7}' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\u{1b}';
                    }
                }
                // 其它两字节转义（ESC 后跟单个字符）：一并丢弃。
                _ => {}
            }
            continue;
        }
        if ch.is_control() && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

const PRIVATE_KEY_PLACEHOLDER: &str = "<redacted private key material>";

pub fn redact_line(line: &str) -> String {
    LineRedactor::default().redact(line)
}

fn redact_single_line(line: &str) -> String {
    let mut out = Vec::new();
    let mut redact_next = false;
    for token in line.split_whitespace() {
        if redact_next {
            out.push("<redacted>".to_string());
            redact_next = false;
            continue;
        }
        if token.eq_ignore_ascii_case("bearer") {
            out.push(token.to_string());
            redact_next = true;
            continue;
        }
        if token.to_ascii_lowercase().starts_with("mobihop://join/") {
            out.push("<redacted-join-link>".to_string());
            continue;
        }
        if let Some(redacted) = redact_token_value(token) {
            out.push(redacted);
            continue;
        }
        if let Some((prefix, has_value)) = split_key_value(token) {
            out.push(if has_value {
                format!("{prefix}<redacted>")
            } else {
                prefix.to_string()
            });
            redact_next = !has_value;
            continue;
        }
        let clipped: String = token.chars().take(MAX_LINE_CHARS).collect();
        out.push(clipped);
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_shapes() {
        let line = r#"info auth: Authorization: Bearer abc.def token=topsecret psk:"network-secret" invite mobihop://join/v1/eyJwc2siOiJ4In0 enrollment_token=xyz"#;
        let redacted = redact_line(line);
        assert!(!redacted.contains("abc.def"), "{redacted}");
        assert!(!redacted.contains("topsecret"), "{redacted}");
        assert!(!redacted.contains("network-secret"), "{redacted}");
        assert!(!redacted.contains("mobihop://join"), "{redacted}");
        assert!(!redacted.contains("xyz"), "{redacted}");
        assert!(redacted.contains("Bearer <redacted>"), "{redacted}");
        assert!(redacted.contains("token=<redacted>"), "{redacted}");
    }

    #[test]
    fn redacts_multiline_private_key_block() {
        let mut redactor = LineRedactor::default();
        assert_eq!(
            redactor.redact("-----BEGIN PRIVATE KEY-----"),
            PRIVATE_KEY_PLACEHOLDER
        );
        assert_eq!(redactor.redact("MIIEvQIBADANBgkq"), PRIVATE_KEY_PLACEHOLDER);
        assert_eq!(redactor.redact("hkiG9w0BAQEFAASC"), PRIVATE_KEY_PLACEHOLDER);
        assert_eq!(
            redactor.redact("-----END PRIVATE KEY-----"),
            PRIVATE_KEY_PLACEHOLDER
        );
        // 块结束后的普通日志行照常保留。
        let after = redactor.redact("tunnel established peer=abcd");
        assert!(after.contains("tunnel established"), "{after}");
    }

    #[test]
    fn key_body_cut_by_window_is_redacted() {
        let dir = std::env::temp_dir().join(format!("mhp-logs-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("service.log");
        let body = "A".repeat(MAX_TAIL_BYTES as usize + 4096);
        let text = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        std::fs::write(&path, text).unwrap();
        let tail = tail_file(&path, 100).unwrap();
        assert!(tail.truncated);
        assert!(
            !tail.lines.join("\n").contains("AAAAAAAAAAAAAAAA"),
            "窗口从块体中间开始时仍泄露了密钥材料"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_tail_is_explicit() {
        let tail = tail_file(Path::new("does-not-exist.log"), 20).unwrap();
        assert!(tail.path.is_none());
        assert!(tail.lines.is_empty());
        assert!(tail.note.contains("未发现"));
    }

    #[test]
    fn ansi_sequences_are_stripped_before_display() {
        // tracing fmt 层默认 ANSI：颜色码曾原样进 service.log，WebUI 渲染成方块。
        let raw = "\u{1b}[36m2026-12-13T15:20:11\u{1b}[0m \u{1b}[1mINFO\u{1b}[0m \u{1b}[36mmobihop_node\u{1b}[0m: 节点已启动";
        let cleaned = strip_ansi_sequences(raw);
        assert!(!cleaned.contains('\u{1b}'), "{cleaned:?}");
        assert!(cleaned.contains("节点已启动"), "{cleaned}");
        assert!(cleaned.contains("INFO"), "{cleaned}");
        // 脱敏管线同样要吃到剥离后的文本（不能让 ESC 把 token= 遮住绕过脱敏）。
        let redacted = redact_line("\u{1b}[31mtoken=topsecret\u{1b}[0m");
        assert!(!redacted.contains("topsecret"), "{redacted}");
        assert!(!redacted.contains('\u{1b}'), "{redacted:?}");
    }

    #[test]
    fn tail_file_with_ansi_log_reads_clean() {
        let dir = std::env::temp_dir().join(format!("mhp-logs-ansi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("service.log");
        std::fs::write(&path, "\u{1b}[32m启动完成\u{1b}[0m\n第二行 token=abc123\n").unwrap();
        let tail = tail_file(&path, 10).unwrap();
        assert!(
            tail.lines.iter().all(|l| !l.contains('\u{1b}')),
            "{:?}",
            tail.lines
        );
        assert!(tail.lines[0].contains("启动完成"), "{:?}", tail.lines);
        assert!(
            !tail.lines.join("\n").contains("abc123"),
            "{:?}",
            tail.lines
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tail_is_bounded_and_newest_last() {
        let dir = std::env::temp_dir().join(format!("mhp-logs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("service.log");
        let text = (0..50)
            .map(|i| format!("line-{i} token=secret-{i}\n"))
            .collect::<String>();
        std::fs::write(&path, text).unwrap();
        let tail = tail_file(&path, 5).unwrap();
        assert_eq!(tail.line_count, 5);
        assert!(tail.truncated);
        assert!(tail.lines[0].contains("line-45"));
        assert!(tail.lines[4].contains("line-49"));
        assert!(!tail.lines.join("\n").contains("secret-"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
