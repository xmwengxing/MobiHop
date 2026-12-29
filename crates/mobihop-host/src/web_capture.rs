//! Phase R-3：托管 WebUI 启动输出解析器（端口与 DSH 一次性启动 Token URL 捕获）。
//!
//! 当节点按需启动托管 WebUI（如 `dsh web --no-open --port 0`、`opencode serve --hostname 127.0.0.1 --port 0`）时，
//! 本模块监听进程前若干秒的输出（最多 32 KiB），从中提取本机回环地址与初始路径（含 DSH
//! 启动 URL 中的一次性 `?token=...`），供授权调用方初始化浏览器会话。
//!
//! 安全纪律：
//! - 只接受本机回环地址（`127.0.0.1` / `localhost` / `::1`；`0.0.0.0` 归一为 `127.0.0.1`），
//!   忽略任何外部域名/公网 IP，杜绝日志注入 SSRF；
//! - `launch_path` 可能含一次性启动令牌，**绝不写入日志、审计或诊断包**。

use std::time::Duration;

use crate::harness::probe_loopback_ports;
use crate::session::{SessionManager, SessionOutput};

/// 启动输出解析上限（字节）。
const MAX_CAPTURE_BYTES: usize = 32 * 1024;
/// 托管 WebUI 启动默认等待时长（Node.js Harness 如 `dsh web` 带插件冷启动常需 15–25s）。
pub const DEFAULT_WEB_LAUNCH_TIMEOUT: Duration = Duration::from_secs(40);
/// 捕获到根路径 URL 后，等待同一启动输出中紧邻的密码行（如 OpenCode `server password ...`）的短暂宽限。
const PASSWORD_LINE_GRACE: Duration = Duration::from_millis(500);

/// 从托管 WebUI 启动输出中捕获到的本机回环入口。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedWebLaunch {
    /// 供 `WebProxySpec.target` 使用的严格回环基址，如 `http://127.0.0.1:3080`。
    pub target_origin: String,
    /// 实际监听端口。
    pub port: u16,
    /// 首个导航路径（以 `/` 开头，可含一次性启动查询串如 `/?token=...` 或 `/?password=...`）。
    pub launch_path: String,
}

/// 剥离常见 ANSI CSI 转义序列（如 `\x1b[32m`），避免着色终端输出干扰 URL 识别。
fn strip_ansi(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// 从任意一段日志文本中提取第一个合法的本机回环 HTTP URL。
pub fn parse_local_web_url(raw: &str) -> Option<CapturedWebLaunch> {
    let clean = strip_ansi(raw);
    let mut search = clean.as_str();
    while let Some(idx) = search.find("http://") {
        let rest = &search[idx..];
        let token_len = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';')
            })
            .unwrap_or(rest.len());
        let candidate = rest[..token_len].trim_end_matches('.');
        if let Some(parsed) = parse_single_loopback_url(candidate) {
            return Some(parsed);
        }
        search = &rest["http://".len()..];
    }
    None
}

fn parse_single_loopback_url(url: &str) -> Option<CapturedWebLaunch> {
    let after_scheme = url.strip_prefix("http://")?;
    let (authority, path_and_query) = match after_scheme.find(['/', '?']) {
        Some(pos) => (&after_scheme[..pos], &after_scheme[pos..]),
        None => (after_scheme, ""),
    };
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail.strip_prefix(':')?;
        (h.to_ascii_lowercase(), p)
    } else {
        let (h, p) = authority.rsplit_once(':')?;
        (h.to_ascii_lowercase(), p)
    };
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let is_local = host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host == "0.0.0.0"
        || host == "::"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    if !is_local {
        return None;
    }
    let launch_path = if path_and_query.is_empty() {
        "/".to_string()
    } else if path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else {
        path_and_query.to_string()
    };
    // 严格校验无控制字符与反斜杠。
    if launch_path.contains('\\')
        || launch_path.starts_with("//")
        || launch_path.chars().any(char::is_control)
    {
        return None;
    }
    Some(CapturedWebLaunch {
        target_origin: format!("http://127.0.0.1:{port}"),
        port,
        launch_path,
    })
}

/// 从启动输出中解析 OpenCode 等 Harness 打印的 `server password <token>`。
///
/// 该密码等价于一次性登录凭据：只拼入 `launch_path` 交给前端引导登录，绝不写入日志/审计。
pub fn parse_server_password(raw: &str) -> Option<String> {
    let clean = strip_ansi(raw);
    for line in clean.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("server password") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let token = rest.trim();
        if !token.is_empty() && !token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Some(token.to_string());
        }
    }
    None
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 把捕获到的服务器密码并入 launch path 的查询串（供 OpenCode WebUI 自动登录）。
pub fn attach_launch_password(launch: &mut CapturedWebLaunch, password: &str) {
    let password = password.trim();
    if password.is_empty()
        || launch
            .launch_path
            .to_ascii_lowercase()
            .contains("password=")
    {
        return;
    }
    let encoded = encode_query_component(password);
    let (base, fragment) = match launch.launch_path.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (launch.launch_path.as_str(), None),
    };
    let separator = if base.contains('?') { '&' } else { '?' };
    launch.launch_path = match fragment {
        Some(fragment) => format!("{base}{separator}password={encoded}#{fragment}"),
        None => format!("{base}{separator}password={encoded}"),
    };
}

/// 监听托管 WebUI 会话的启动输出，捕获监听端口/启动路径，并在需要时合并紧邻的服务器密码。
pub async fn wait_for_web_launch(
    sessions: &SessionManager,
    session_id: &str,
    fallback_ports: &[u16],
    timeout: Duration,
) -> Option<CapturedWebLaunch> {
    let (history, mut rx) = sessions.subscribe(session_id).ok()?;
    let mut buf = String::new();
    if !history.is_empty() {
        buf.push_str(&String::from_utf8_lossy(&history));
    }
    let mut pending_url: Option<CapturedWebLaunch> = None;
    let mut pending_since: Option<tokio::time::Instant> = None;

    let reconcile = |buf: &str,
                     pending_url: &mut Option<CapturedWebLaunch>,
                     pending_since: &mut Option<tokio::time::Instant>|
     -> Option<CapturedWebLaunch> {
        let mut found = parse_local_web_url(buf)?;
        if let Some(password) = parse_server_password(buf) {
            attach_launch_password(&mut found, &password);
            return Some(found);
        }
        // 只有根路径可能紧跟一行 `server password ...`；带查询串的入口（如 DSH token URL）
        // 可立即返回，避免无谓延迟。其余情况最多等待一个短宽限窗口。
        if found.launch_path != "/" {
            return Some(found);
        }
        if pending_url.is_none() {
            *pending_url = Some(found);
            *pending_since = Some(tokio::time::Instant::now());
        }
        None
    };

    if let Some(done) = reconcile(&buf, &mut pending_url, &mut pending_since) {
        return Some(done);
    }

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut wait_until = deadline;
        if let Some(since) = pending_since {
            wait_until = wait_until.min(since + PASSWORD_LINE_GRACE);
        }
        let now = tokio::time::Instant::now();
        if wait_until <= now {
            if let Some(url) = pending_url.take() {
                return Some(url);
            }
            break;
        }
        match tokio::time::timeout(wait_until - now, rx.recv()).await {
            Ok(Ok(SessionOutput::Data(bytes))) | Ok(Ok(SessionOutput::Stderr(bytes))) => {
                if buf.len() < MAX_CAPTURE_BYTES {
                    let take = (MAX_CAPTURE_BYTES - buf.len()).min(bytes.len());
                    buf.push_str(&String::from_utf8_lossy(&bytes[..take]));
                }
                if let Some(done) = reconcile(&buf, &mut pending_url, &mut pending_since) {
                    return Some(done);
                }
            }
            Ok(Ok(SessionOutput::Exit(_)))
            | Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                break;
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Err(_) => {
                if let Some(url) = pending_url.take() {
                    return Some(url);
                }
                break;
            }
        }
    }

    if let Some(url) = pending_url.take() {
        return Some(url);
    }
    if let Some(password) = parse_server_password(&buf) {
        if let Some(mut found) = parse_local_web_url(&buf) {
            attach_launch_password(&mut found, &password);
            return Some(found);
        }
    }

    // 输出未打印 URL（或被截断）时，回退探测内置已知回环默认端口。
    let open = probe_loopback_ports(fallback_ports).await;
    open.first().copied().map(|port| CapturedWebLaunch {
        target_origin: format!("http://127.0.0.1:{port}"),
        port,
        launch_path: "/".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dsh_launch_url_with_ansi_and_token_query() {
        let log = "\x1b[32mDeepSeek Harness ready!\x1b[0m\nOpen: \x1b[1mhttp://127.0.0.1:3080/?token=abc_123-XYZ\x1b[0m\n";
        let got = parse_local_web_url(log).expect("应捕获 DSH 启动 URL");
        assert_eq!(got.target_origin, "http://127.0.0.1:3080");
        assert_eq!(got.port, 3080);
        assert_eq!(got.launch_path, "/?token=abc_123-XYZ");
    }

    #[test]
    fn parses_opencode_and_normalizes_wildcard_to_loopback() {
        let log = "Server listening on http://0.0.0.0:4096/app\n";
        let got = parse_local_web_url(log).expect("应捕获 OpenCode Web URL");
        assert_eq!(got.target_origin, "http://127.0.0.1:4096");
        assert_eq!(got.port, 4096);
        assert_eq!(got.launch_path, "/app");
    }

    #[test]
    fn ignores_non_loopback_urls_to_prevent_log_ssrf() {
        let log = "Docs at http://example.com:8080/docs\nEvil http://192.168.1.50:9000/\n";
        assert!(parse_local_web_url(log).is_none());
    }

    #[test]
    fn parses_opencode_server_password_and_builds_launch_path() {
        let log = "server listening on http://127.0.0.1:53142\nserver password abc_DEF-123.~\n";
        let mut launch = parse_local_web_url(log).expect("应捕获 OpenCode 地址");
        let password = parse_server_password(log).expect("应捕获 OpenCode 服务器密码");
        assert_eq!(password, "abc_DEF-123.~");
        attach_launch_password(&mut launch, &password);
        assert_eq!(launch.launch_path, "/?password=abc_DEF-123.~");
    }

    #[test]
    fn encodes_server_password_into_query_string() {
        let mut launch = CapturedWebLaunch {
            target_origin: "http://127.0.0.1:4096".into(),
            port: 4096,
            launch_path: "/".into(),
        };
        attach_launch_password(&mut launch, "a+b/c=中");
        assert_eq!(launch.launch_path, "/?password=a%2Bb%2Fc%3D%E4%B8%AD");
        // 已有查询串用 & 追加，且不重复写入。
        let mut url = CapturedWebLaunch {
            target_origin: "http://127.0.0.1:4096".into(),
            port: 4096,
            launch_path: "/app?foo=1".into(),
        };
        attach_launch_password(&mut url, "secret");
        attach_launch_password(&mut url, "secret2");
        assert_eq!(url.launch_path, "/app?foo=1&password=secret");
    }

    #[test]
    fn ignores_malformed_server_password_lines() {
        assert!(parse_server_password("server password\n").is_none());
        assert!(parse_server_password("server password has space\n").is_none());
        assert!(parse_server_password("not server password abc\n").is_none());
    }

    #[test]
    fn parses_real_opencode_serve_and_dsh_web_outputs() {
        let opencode = "server listening on http://127.0.0.1:53142\nserver password secret\n";
        let got_oc = parse_local_web_url(opencode).expect("应捕获 opencode serve 地址");
        assert_eq!(got_oc.target_origin, "http://127.0.0.1:53142");
        assert_eq!(got_oc.port, 53142);
        assert_eq!(got_oc.launch_path, "/");

        let dsh = "dsh inspector: devtools://devtools/bundled/inspector.html?ws=127.0.0.1:9229/x\ndsh web: http://127.0.0.1:54321/?token=0123456789abcdef\n";
        let got_dsh = parse_local_web_url(dsh).expect("应捕获 dsh web 启动 URL");
        assert_eq!(got_dsh.target_origin, "http://127.0.0.1:54321");
        assert_eq!(got_dsh.port, 54321);
        assert_eq!(got_dsh.launch_path, "/?token=0123456789abcdef");
    }
}
