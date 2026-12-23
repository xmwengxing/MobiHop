//! RD3 Host 本地同意与控制面板服务（仅绑定 `127.0.0.1:0`）。
//!
//! 安全边界：
//! - 仅回环监听；强 CSP（`frame-ancestors 'none'`）；`Cache-Control: no-store`；
//! - 所有 `/api/*` 必须携带一次性内存 `X-Mrd-Token`（常量时间比较）；
//! - 所有 `POST` 写操作额外校验 `Origin == http://127.0.0.1:<port>`，防御 CSRF；
//! - 邀请串仅在 `Waiting` 状态返回，进入 `Streaming` 或停止后即清除。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::audit::AuditLog;
use crate::host::{HostState, HostStatusSnapshot};
use crate::session::{ct_eq_str, random_token_128};

const PANEL_HTML: &str = include_str!("../assets/host_panel.html");

pub struct ConsentHooks {
    pub snapshot: Arc<dyn Fn() -> HostStatusSnapshot + Send + Sync>,
    pub set_control: Arc<dyn Fn(bool) + Send + Sync>,
    pub stop_session: Arc<dyn Fn() + Send + Sync>,
    pub audit: Arc<AuditLog>,
    /// 邀请串槽位；进入 Streaming 或停止后由 Host 侧 `zeroize` 并清空。
    pub invite_slot: Arc<Mutex<Option<String>>>,
}

pub struct ConsentPanel {
    pub url: String,
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ConsentPanel {
    pub async fn start(hooks: ConsentHooks) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind consent panel: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("panel local_addr: {e}"))?;
        let url = format!("http://127.0.0.1:{}/", local_addr.port());
        let expected_origin = format!("http://127.0.0.1:{}", local_addr.port());
        let expected_host = format!("127.0.0.1:{}", local_addr.port());
        let panel_token = random_token_128();
        let stop = Arc::new(AtomicBool::new(false));

        let task = {
            let stop = stop.clone();
            tokio::spawn(async move {
                serve_panel(
                    listener,
                    expected_origin,
                    expected_host,
                    panel_token,
                    hooks,
                    stop,
                )
                .await;
            })
        };

        Ok(Self {
            url,
            local_addr,
            stop,
            task: Some(task),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

impl Drop for ConsentPanel {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 单个连接最多允许 16 个并发处理，避免慢连接阻塞同意面板（即使面板被刻意卡住，主接受循环也不受影响）。
const MAX_INFLIGHT_CONNECTIONS: usize = 16;

async fn serve_panel(
    listener: TcpListener,
    expected_origin: String,
    expected_host: String,
    panel_token: String,
    hooks: ConsentHooks,
    stop: Arc<AtomicBool>,
) {
    let hooks = Arc::new(hooks);
    let expected_origin = Arc::new(expected_origin);
    let expected_host = Arc::new(expected_host);
    let panel_token = Arc::new(panel_token);
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_CONNECTIONS));
    while !stop.load(Ordering::Relaxed) {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
        };
        let Ok((stream, _)) = accepted else { continue };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            // 超过并发上限时直接拒绝，不阻塞接受循环。
            drop(stream);
            continue;
        };
        let hooks = hooks.clone();
        let expected_origin = expected_origin.clone();
        let expected_host = expected_host.clone();
        let panel_token = panel_token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_panel_conn(
                stream,
                &expected_origin,
                &expected_host,
                &panel_token,
                &hooks,
            )
            .await;
        });
    }
}

async fn handle_panel_conn(
    stream: TcpStream,
    expected_origin: &str,
    expected_host: &str,
    panel_token: &str,
    hooks: &ConsentHooks,
) {
    let Ok(req) = read_req(stream).await else {
        return;
    };
    let PanelReq {
        method,
        path,
        headers,
        mut stream,
    } = req;
    // DNS Rebinding 防御：所有路由（含 GET /）必须严格匹配本机 Host。
    if !host_ok(&headers, expected_host) {
        write_status(&mut stream, "403 Forbidden", "{}").await;
        return;
    }
    // Fetch Metadata 同源约束（现代浏览器必带）；非浏览器客户端不带该头时回落 Host/Origin 校验。
    if let Some(site) = find_header(&headers, "sec-fetch-site") {
        if !matches!(site, "same-origin" | "none") {
            write_status(&mut stream, "403 Forbidden", "{}").await;
            return;
        }
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let html = PANEL_HTML.replace("__MRD_PANEL_TOKEN__", panel_token);
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 X-Frame-Options: DENY\r\n\
                 Connection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        ("GET", "/api/state") => {
            if !token_ok(&headers, panel_token) {
                write_status(&mut stream, "403 Forbidden", "{}").await;
                return;
            }
            let snap = (hooks.snapshot)();
            let invite = if snap.state == HostState::Waiting {
                hooks.invite_slot.lock().unwrap().clone()
            } else {
                None
            };
            let body = json!({
                "snapshot": snap,
                "invite": invite,
                "audit": hooks.audit.recent(),
            })
            .to_string();
            write_status(&mut stream, "200 OK", &body).await;
        }
        ("POST", "/api/grant-control") => {
            if !token_ok(&headers, panel_token) || !origin_ok(&headers, expected_origin) {
                write_status(&mut stream, "403 Forbidden", "{}").await;
                return;
            }
            (hooks.set_control)(true);
            write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
        }
        ("POST", "/api/revoke-control") => {
            if !token_ok(&headers, panel_token) || !origin_ok(&headers, expected_origin) {
                write_status(&mut stream, "403 Forbidden", "{}").await;
                return;
            }
            (hooks.set_control)(false);
            write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
        }
        ("POST", "/api/stop") => {
            if !token_ok(&headers, panel_token) || !origin_ok(&headers, expected_origin) {
                write_status(&mut stream, "403 Forbidden", "{}").await;
                return;
            }
            (hooks.stop_session)();
            write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
        }
        _ => {
            write_status(&mut stream, "404 Not Found", "{}").await;
        }
    }
}

fn host_ok(headers: &[(String, String)], expected_host: &str) -> bool {
    find_header(headers, "host")
        .map(|h| h.eq_ignore_ascii_case(expected_host))
        .unwrap_or(false)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn token_ok(headers: &[(String, String)], expected: &str) -> bool {
    find_header(headers, "x-mrd-token")
        .map(|t| ct_eq_str(t, expected))
        .unwrap_or(false)
}

fn origin_ok(headers: &[(String, String)], expected_origin: &str) -> bool {
    find_header(headers, "origin")
        .map(|o| o.eq_ignore_ascii_case(expected_origin))
        .unwrap_or(false)
}

async fn write_status(stream: &mut TcpStream, status: &str, json_body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

struct PanelReq {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    stream: TcpStream,
}

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_TOTAL_BYTES: usize = 32 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(3);

async fn read_req(stream: TcpStream) -> Result<PanelReq, String> {
    tokio::time::timeout(HEADER_READ_TIMEOUT, read_req_inner(stream))
        .await
        .map_err(|_| "timeout")?
}

async fn read_req_inner(stream: TcpStream) -> Result<PanelReq, String> {
    let mut reader = BufReader::new(stream.take(MAX_HEADER_TOTAL_BYTES as u64));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("eof".into());
    }
    if line.len() > MAX_HEADER_LINE_BYTES || !line.ends_with('\n') {
        return Err("request line too long".into());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let mut headers = Vec::new();
    let mut total = n;
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        total += n;
        if total > MAX_HEADER_TOTAL_BYTES || line.len() > MAX_HEADER_LINE_BYTES {
            return Err("header too large".into());
        }
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        if headers.len() > 64 {
            return Err("too many headers".into());
        }
    }
    let stream = reader.into_inner().into_inner();
    Ok(PanelReq {
        method,
        path,
        headers,
        stream,
    })
}
