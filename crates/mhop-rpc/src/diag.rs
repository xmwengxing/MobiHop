//! Phase B：诊断包导出（脱敏 + 单文件 tar，无第三方依赖）。
//!
//! 目标：把「用户说不清哪里坏了」变成「一个文件发过来」。
//! 约束：
//! - **默认只在本机生成**，不上传任何端点；
//! - 导出前逐行脱敏（PSK / token / 私钥 / 邀请 URI / Bearer）；
//! - 容器用 **ustar**（系统 `tar` 可直接解开），不引入压缩/打包依赖；
//! - 解包侧不做任何自动执行：包内只有数据文件。
//!
//! 包结构（`mobihop-diag-<node>-<ts>.tar`）：
//! ```text
//! manifest.json          包格式/生成时间/文件清单/脱敏策略
//! meta.json              版本、平台、节点 ID、网络名
//! status.json            RPC 状态快照（节点未运行时为 {"available":false}）
//! peers.json / routes.json / paths.json
//! events.jsonl           事件环形日志（脱敏后）
//! doctor/latest.json     最近体检报告（可能存在多份）
//! logs/service.log       service.log 尾部（脱敏后）
//! config.node.toml       节点配置（按行脱敏后）
//! ```

use std::path::Path;

use serde::Serialize;

/// 读文件尾部最多 `max_lines` 行（大文件只读尾部 1 MiB，避免整读 service.log）。
pub fn read_tail(path: &Path, max_lines: usize) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    const WINDOW: u64 = 1024 * 1024;
    if len > WINDOW {
        file.seek(SeekFrom::End(-(WINDOW as i64))).ok()?;
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    // service.log 历史行可能带 ANSI 颜色码（fmt 层默认 ansi=true）：导出包里
    // 同样要剥离，否则在任何非终端查看器里都是方块乱码（与日志尾部接口同口径）。
    let lines: Vec<String> = buf.lines().map(crate::logs::strip_ansi_sequences).collect();
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n") + "\n")
}

/// 采集**只来自文件系统**的节（可单测，不依赖运行中的节点）。
///
/// CLI（`mobihop diag export`）与控制 API（`POST /api/v1/diag/export`）**共用这一份**：
/// 验收口径要求「界面导出的包与 CLI 导出的内容一致」，两处各写一份必然漂移。
pub fn collect_files(
    data_dir: &Path,
    config: Option<&Path>,
    log_lines: usize,
    event_lines: usize,
) -> std::io::Result<Vec<DiagSection>> {
    let mut sections = Vec::new();

    // 事件流水（当前 + 轮转文件，拼成一条时间线）。
    let obs = data_dir.join("observability");
    let mut events = String::new();
    if let Some(text) = read_tail(&obs.join("events.jsonl.1"), event_lines / 4) {
        events.push_str(&text);
    }
    if let Some(text) = read_tail(&obs.join("events.jsonl"), event_lines) {
        if !events.is_empty() && !events.ends_with('\n') {
            events.push('\n');
        }
        events.push_str(&text);
    }
    if !events.trim().is_empty() {
        sections.push(DiagSection::text("events.jsonl", &events));
    }

    // 体检报告：最近 3 份。
    if let Ok(entries) = std::fs::read_dir(data_dir.join("doctor")) {
        let mut files: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        for path in files.iter().rev().take(3) {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "report.json".into());
                    sections.push(DiagSection::text(format!("doctor/{name}"), &text));
                }
                // 读不了只影响一个可选节，继续（不因一个坏报告让整包失败）。
                Err(_) => continue,
            }
        }
    }

    // 节点配置（按行脱敏）。
    if let Some(config) = config {
        if let Ok(text) = std::fs::read_to_string(config) {
            sections.push(DiagSection::text("config.node.toml", &text));
        }
        // 服务日志与配置同目录（见 `mobihop service run` 的 service.log）。
        let log = config
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("service.log");
        if let Some(text) = read_tail(&log, log_lines) {
            sections.push(DiagSection::text("logs/service.log", &text));
        }
    }

    Ok(sections)
}

/// 关键字段名：出现这些词且后面跟 `=` / `:` 时，值一律脱敏。
const SECRET_KEYS: &[&str] = &[
    "psk",
    "token",
    "password",
    "passwd",
    "secret",
    "private_key",
    "private-key",
    "api_key",
    "apikey",
];

/// 逐行脱敏。
///
/// 处理顺序：私钥块 → 邀请 URI → Bearer → 关键字段值。
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    for line in text.lines() {
        if in_private_key {
            if line.contains("END") && line.to_ascii_uppercase().contains("PRIVATE KEY") {
                in_private_key = false;
                out.push_str("<redacted: private key block>\n");
            }
            continue;
        }
        if line.contains("BEGIN") && line.to_ascii_uppercase().contains("PRIVATE KEY") {
            in_private_key = true;
            out.push_str("<redacted: private key block>\n");
            continue;
        }
        let mut line = redact_join_uri(line);
        line = redact_bearer(&line);
        line = redact_secret_assignments(&line);
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// `mobihop://join/v1/<payload>` 内含 PSK，等价入网凭据 → 整段替换。
fn redact_join_uri(line: &str) -> String {
    const PREFIX: &str = "mobihop://join/";
    if !line.contains(PREFIX) {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find(PREFIX) {
        out.push_str(&rest[..pos]);
        out.push_str("mobihop://join/v1/<redacted>");
        let tail = &rest[pos + PREFIX.len()..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("Bearer ") {
        out.push_str(&rest[..pos]);
        out.push_str("Bearer <redacted>");
        let tail = &rest[pos + "Bearer ".len()..];
        let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `psk = "..."` / `monitoring_token: abc` 这类赋值。
fn redact_secret_assignments(line: &str) -> String {
    // 取 `=` 与 `:` 中靠前者作为「键 / 值」分界。
    let idx = match (line.find('='), line.find(':')) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return line.to_string(),
    };
    let head = &line[..idx];
    let sep = &line[idx..=idx];
    // 键 = 分隔符前最后一个 token（支持 `- psk = ...` / `"psk": ...` / `psk=`）。
    let key = head
        .split_whitespace()
        .last()
        .unwrap_or_default()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == '{')
        .to_ascii_lowercase();
    if key.is_empty() || !SECRET_KEYS.iter().any(|s| key.contains(s)) {
        return line.to_string();
    }
    format!("{head}{sep} <redacted>")
}

/// 包内一个文件。
#[derive(Debug, Clone)]
pub struct DiagSection {
    pub name: String,
    pub bytes: Vec<u8>,
}

impl DiagSection {
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            bytes: bytes.into(),
        }
    }

    /// 文本节（自动脱敏）。
    pub fn text(name: impl Into<String>, text: &str) -> Self {
        Self::new(name, redact(text).into_bytes())
    }

    /// JSON 节（**不再做行级脱敏**）。
    ///
    /// 真机验收发现的缺陷：对结构化节再跑一次 `redact` 会把 `manifest.json`
    /// 自己的脱敏策略文案（如 `mobihop://join/…`）也替换掉，读起来像“未脱敏”。
    /// 结构化节只由本机生成（状态/peer/路由快照与清单），不承载秘密；
    /// 外部文本（日志/配置/事件）仍走 `text()` 的逐行脱敏。
    pub fn json<T: Serialize>(name: impl Into<String>, value: &T) -> Result<Self, String> {
        let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        Ok(Self::new(name, text.into_bytes()))
    }
}

/// 写 ustar 归档（无压缩）。
pub fn write_tar(path: &Path, sections: &[DiagSection]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, tar_bytes(sections)?)
}

/// 把若干节打成 ustar 字节（与 [`write_tar`] **同一份实现**，只是不落盘）。
///
/// 控制 API 用它把诊断包直接回给浏览器：写盘再读回既多一次 I/O，
/// 又会在节点上留下用户没要求生成的文件。
pub fn tar_bytes(sections: &[DiagSection]) -> std::io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    for section in sections {
        write_entry(&mut buf, &section.name, &section.bytes)?;
    }
    buf.extend_from_slice(&[0u8; 1024]);
    Ok(buf)
}

fn write_entry(buf: &mut Vec<u8>, name: &str, data: &[u8]) -> std::io::Result<()> {
    if name.starts_with('/') || name.split('/').any(|c| c == "..") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("诊断包内路径非法: {name}"),
        ));
    }
    let (prefix, short_name) = split_name(name)?;
    let mut header = [0u8; 512];

    write_field(&mut header[0..100], short_name.as_bytes());
    write_octal(&mut header[100..108], 0o644); // mode
    write_octal(&mut header[108..116], 0); // uid
    write_octal(&mut header[116..124], 0); // gid
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], now_secs());
    header[156] = b'0'; // typeflag: regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    write_field(&mut header[265..297], b"mobihop");
    write_field(&mut header[297..329], b"mobihop");
    if let Some(prefix) = prefix {
        write_field(&mut header[345..500], prefix.as_bytes()); // prefix[155]
    }

    // 校验和：计算时校验和字段按空格处理。
    header[148..156].fill(b' ');
    let sum: u64 = header.iter().map(|b| *b as u64).sum();
    let chksum = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(chksum.as_bytes());

    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    buf.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

/// ustar 的 name 上限 100 字节；超出时按 `/` 拆分到 prefix（155 字节）。
fn split_name(name: &str) -> std::io::Result<(Option<String>, String)> {
    if name.len() <= 100 {
        return Ok((None, name.to_string()));
    }
    let mut best: Option<(String, String)> = None;
    for (idx, _) in name.match_indices('/') {
        let (prefix, rest) = name.split_at(idx);
        let rest = rest.trim_start_matches('/');
        if !rest.is_empty() && rest.len() <= 100 && prefix.len() <= 155 {
            best = Some((prefix.to_string(), rest.to_string()));
        }
    }
    best.map(|(prefix, rest)| (Some(prefix), rest))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("路径过长，无法写入 ustar 头: {name}"),
            )
        })
}

fn write_field(field: &mut [u8], value: &[u8]) {
    let n = value.len().min(field.len());
    field[..n].copy_from_slice(&value[..n]);
}

fn write_octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    // 取低 digits 位（溢出时保底用全 7）。
    let text = if text.len() > digits {
        "7".repeat(digits)
    } else {
        text
    };
    write_field(field, text.as_bytes());
    field[field.len() - 1] = 0;
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 包清单（`manifest.json`）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagManifest {
    pub format: &'static str,
    pub generated_ms: u64,
    pub node_id: Option<String>,
    pub network_name: Option<String>,
    pub mobihop_version: &'static str,
    /// `{"files":[{"name","bytes"}]}`
    pub files: Vec<DiagFileInfo>,
    /// 脱敏策略说明（给接收方看的，不是承诺）。
    pub redaction: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagFileInfo {
    pub name: String,
    pub bytes: usize,
}

impl DiagManifest {
    pub fn new(node_id: Option<String>, network_name: Option<String>) -> Self {
        Self {
            format: "mobihop-diag/1",
            generated_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            node_id,
            network_name,
            mobihop_version: env!("CARGO_PKG_VERSION"),
            files: Vec::new(),
            redaction: vec![
                "PSK / token / password / secret / private key 的值替换为 <redacted>",
                "mobihop://join/... 邀请 URI（内含 PSK）整段替换",
                "Authorization: Bearer <token> 替换为 <redacted>",
            ],
        }
    }

    pub fn with_files(mut self, sections: &[DiagSection]) -> Self {
        self.files = sections
            .iter()
            .map(|s| DiagFileInfo {
                name: s.name.clone(),
                bytes: s.bytes.len(),
            })
            .collect();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_assignments() {
        let src =
            "network_name = \"home\"\npsk = \"deadbeef\"\nmonitoring_token: abc123\nmtu = 1400\n";
        let out = redact(src);
        assert!(
            out.contains("network_name = \"home\""),
            "非秘密字段必须保留"
        );
        assert!(out.contains("psk = <redacted>"));
        assert!(out.contains("monitoring_token: <redacted>"));
        assert!(!out.contains("deadbeef"));
        assert!(!out.contains("abc123"));
        assert!(out.contains("mtu = 1400"));
    }

    #[test]
    fn redacts_single_assignment_line() {
        assert_eq!(
            redact_secret_assignments("psk = \"deadbeef\""),
            "psk = <redacted>"
        );
        assert_eq!(
            redact_secret_assignments("monitoring_token: abc123"),
            "monitoring_token: <redacted>"
        );
        assert_eq!(redact_secret_assignments("mtu = 1400"), "mtu = 1400");
    }

    #[test]
    fn redacts_invite_uri_and_bearer() {
        let line =
            "join: mobihop://join/v1/eyJwc2siOiJ4In0= done; header=Authorization: Bearer abc.def";
        let out = redact(line);
        assert!(out.contains("mobihop://join/v1/<redacted>"));
        assert!(!out.contains("eyJwc2siOiJ4In0"));
        assert!(out.contains("Bearer <redacted>"));
        assert!(!out.contains("abc.def"));
    }

    #[test]
    fn redacts_private_key_block() {
        let src =
            "before\n-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----\nafter\n";
        let out = redact(src);
        assert!(out.contains("before") && out.contains("after"));
        assert!(!out.contains("AAAA") && !out.contains("BBBB"));
        assert_eq!(out.matches("private key block").count(), 2);
    }

    #[test]
    fn keeps_diagnostics_that_merely_mention_tokens() {
        // 只有「键 + 分隔符」才脱敏；解释性文字必须留下，否则诊断价值归零。
        let line = "token 文件缺失，无法读取 mhop-rpc.token（权限 0600）";
        assert_eq!(redact(line).trim_end(), line);
    }

    #[test]
    fn tar_round_trip_header_and_payload() {
        let dir = std::env::temp_dir().join(format!("mh-diag-tar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bundle.tar");
        let sections = [
            DiagSection::new("manifest.json", b"{}".to_vec()),
            DiagSection::new("logs/service.log", b"hello\nworld".to_vec()),
            DiagSection::new("a/b/c.txt", vec![7u8; 700]),
        ];
        write_tar(&path, &sections).unwrap();
        let bytes = std::fs::read(&path).unwrap();

        // 末尾两个全零块。
        assert!(bytes.len() >= 1024);
        assert_eq!(&bytes[bytes.len() - 1024..], &[0u8; 1024]);

        // 第一块：名字 + 大小 + 校验和自校验。
        let header = &bytes[0..512];
        let name = String::from_utf8_lossy(&header[0..100])
            .trim_end_matches('\0')
            .to_string();
        assert_eq!(name, "manifest.json");
        let size = parse_octal(&header[124..136]);
        assert_eq!(size, 2);
        let stored = parse_octal(&header[148..156]);
        let mut copy = header.to_vec();
        copy[148..156].fill(b' ');
        let computed: u64 = copy.iter().map(|b| *b as u64).sum();
        assert_eq!(stored, computed, "ustar 校验和必须自洽");

        // 第二个文件的偏移 = 512 + ceil(2/512)*512 = 1024。
        let second = &bytes[1024..1536];
        assert_eq!(
            String::from_utf8_lossy(&second[0..100]).trim_end_matches('\0'),
            "logs/service.log"
        );
        assert_eq!(parse_octal(&second[124..136]), 11);
        assert!(bytes[1536..1536 + 11].starts_with(b"hello\nworld"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn parse_octal(field: &[u8]) -> u64 {
        let text: String = field
            .iter()
            .take_while(|b| **b != 0 && **b != b' ')
            .map(|b| *b as char)
            .collect();
        u64::from_str_radix(text.trim(), 8).unwrap_or(0)
    }

    #[test]
    fn tar_rejects_traversal_names() {
        let dir = std::env::temp_dir().join(format!("mh-diag-tar-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = write_tar(
            &dir.join("x.tar"),
            &[DiagSection::new("../evil", b"x".to_vec())],
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 真机验收发现的缺陷：结构化节曾被再跑一次行级脱敏，
    /// 把自己的脱敏策略文案（`mobihop://join/…`、`Bearer <token>`）也改掉。
    #[test]
    fn structured_sections_keep_policy_text_intact() {
        let manifest = DiagManifest::new(None, None);
        let section = DiagSection::json("manifest.json", &manifest).unwrap();
        let text = String::from_utf8_lossy(&section.bytes);
        assert!(
            text.contains("mobihop://join/"),
            "清单里的策略说明不能被二次替换: {text}"
        );
        assert!(text.contains("Bearer <token>"), "Bearer 说明应保留原文");
    }

    #[test]
    fn manifest_lists_files_and_redaction_policy() {
        let sections = [
            DiagSection::new("meta.json", b"{}".to_vec()),
            DiagSection::new("events.jsonl", b"line".to_vec()),
        ];
        let manifest =
            DiagManifest::new(Some("0011".into()), Some("home".into())).with_files(&sections);
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(json.contains("mobihop-diag/1"));
        assert!(json.contains("\"bytes\":4"));
        assert!(json.contains("redaction"));
    }
}
