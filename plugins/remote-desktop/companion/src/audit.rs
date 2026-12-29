//! RD3 本地审计日志（追加写 JSONL，严格脱敏）。
//!
//! 安全不变量（`安全边界说明` §5 & §7）：
//! - 记录时间、事件类型、session_id、对端地址、权限、字节数/帧数、结束原因；
//! - **绝不**记录 token、邀请串、按键内容、鼠标坐标、画面帧；
//! - 文件仅当前用户可读写（Unix `0600`）。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;

use crate::session::now_epoch_ms;

#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub ts_ms: u64,
    pub event: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frames_sent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 线程安全追加写 JSONL 审计器。
pub struct AuditLog {
    path: Option<PathBuf>,
    /// 内存环形缓冲（最近 64 条，供本机状态/单测查询，不含任何敏感凭据）。
    recent: Mutex<Vec<AuditRecord>>,
    write_lock: Mutex<()>,
}

impl AuditLog {
    /// 打开指定路径的审计文件（自动建父目录）；`None` 表示仅内存记录（单测用）。
    pub fn open(path: Option<PathBuf>) -> Self {
        if let Some(p) = &path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
        }
        Self {
            path,
            recent: Mutex::new(Vec::new()),
            write_lock: Mutex::new(()),
        }
    }

    /// 默认用户级审计路径（优先 MRD_DATA_DIR，保证锁屏切 SYSTEM 代理后写入同一审计文件）。
    pub fn default_path() -> Option<PathBuf> {
        if let Some(dir) = crate::companion_data_dir() {
            return Some(dir.join("audit.jsonl"));
        }
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("TEMP"))
            .map(PathBuf::from)?;
        #[cfg(not(windows))]
        let base = std::env::var_os("XDG_STATE_HOME")
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state").into())
            })
            .map(PathBuf::from)?;
        Some(
            base.join("MobiHop")
                .join("remote-desktop")
                .join("audit.jsonl"),
        )
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 写入一条脱敏审计记录；`reason` 会过滤任何疑似 `mrd1.` 邀请串。
    pub fn record(&self, mut entry: AuditRecord) {
        if entry.ts_ms == 0 {
            entry.ts_ms = now_epoch_ms();
        }
        if let Some(ref mut reason) = entry.reason {
            *reason = sanitize_text(reason);
        }
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Some(path) = &self.path {
                let _guard = self.write_lock.lock().unwrap();
                let mut opts = OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                if let Ok(mut file) = opts.open(path) {
                    let _ = writeln!(file, "{line}");
                }
            }
        }
        let mut recent = self.recent.lock().unwrap();
        if recent.len() >= 64 {
            recent.remove(0);
        }
        recent.push(entry);
    }

    pub fn recent(&self) -> Vec<AuditRecord> {
        self.recent.lock().unwrap().clone()
    }
}

/// 防止误将邀请串/长凭据写入审计文本。
pub fn sanitize_text(input: &str) -> String {
    if input.contains("mrd1.") {
        return "<redacted_invite>".to_string();
    }
    let trimmed = input.trim();
    if trimmed.len() > 256 {
        // 按 UTF-8 字符边界安全截断，绝不在多字节字符中间切片导致 panic。
        let end = trimmed.floor_char_boundary(256);
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_writes_jsonl_and_redacts_invites() {
        let dir = std::env::temp_dir().join(format!("mrd-audit-test-{}", now_epoch_ms()));
        let file = dir.join("audit.jsonl");
        let log = AuditLog::open(Some(file.clone()));
        log.record(AuditRecord {
            ts_ms: 12345,
            event: "auth_rejected".into(),
            session_id: "mrd-abc".into(),
            peer_addr: Some("10.77.0.5:55555".into()),
            display: Some(0),
            permissions: None,
            frames_sent: None,
            bytes_sent: None,
            reason: Some("bad invite mrd1.super-secret-token".into()),
        });
        log.record(AuditRecord {
            ts_ms: 12346,
            event: "session_ended".into(),
            session_id: "mrd-abc".into(),
            peer_addr: Some("10.77.0.5:55555".into()),
            display: Some(0),
            permissions: Some(vec!["view".into()]),
            frames_sent: Some(100),
            bytes_sent: Some(500_000),
            reason: Some("viewer_stopped".into()),
        });

        let content = fs::read_to_string(&file).unwrap();
        assert!(!content.contains("super-secret-token"));
        assert!(content.contains("<redacted_invite>"));
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["event"], "session_ended");
        assert_eq!(second["frames_sent"], 100);
        assert_eq!(second["bytes_sent"], 500_000);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_text_truncates_multibyte_without_panic() {
        // 300 字节中文（100 个 3 字节字符），256 不是字符边界。
        let input = "中".repeat(100);
        let out = sanitize_text(&input);
        assert!(out.ends_with("..."));
        assert!(out.len() <= 259);
        assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        // 混合长度边界同样安全
        for pad in 0..8 {
            let s = format!("{}{}", "a".repeat(pad), "错".repeat(120));
            let out = sanitize_text(&s);
            assert!(out.ends_with("..."));
        }
    }
}
