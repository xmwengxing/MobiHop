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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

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
        let panel_token = random_token_128();
        let stop = Arc::new(AtomicBool::new(false));

        let task = {
            let stop = stop.clone();
            tokio::spawn(async move {
                serve_panel(listener, expected_origin, panel_token, hooks, stop).await;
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

async fn serve_panel(
    listener: TcpListener,
    expected_origin: String,
    mut panel_token: String,
    hooks: ConsentHooks,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
        };
        let Ok((stream, _)) = accepted else { continue };
        let Ok(req) = read_req(stream).await else {
            continue;
        };
        let PanelReq {
            method,
            path,
            headers,
            mut stream,
        } = req;
        match (method.as_str(), path.as_str()) {
            ("GET", "/") => {
                let html = PANEL_HTML.replace("__MRD_PANEL_TOKEN__", &panel_token);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html; charset=utf-8\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store\r\n\
                     Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n\
                     X-Content-Type-Options: nosniff\r\n\
                     Connection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            ("GET", "/api/state") => {
                if !token_ok(&headers, &panel_token) {
                    write_status(&mut stream, "403 Forbidden", "{}").await;
                    continue;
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
                if !token_ok(&headers, &panel_token) || !origin_ok(&headers, &expected_origin) {
                    write_status(&mut stream, "403 Forbidden", "{}").await;
                    continue;
                }
                (hooks.set_control)(true);
                write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
            }
            ("POST", "/api/revoke-control") => {
                if !token_ok(&headers, &panel_token) || !origin_ok(&headers, &expected_origin) {
                    write_status(&mut stream, "403 Forbidden", "{}").await;
                    continue;
                }
                (hooks.set_control)(false);
                write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
            }
            ("POST", "/api/stop") => {
                if !token_ok(&headers, &panel_token) || !origin_ok(&headers, &expected_origin) {
                    write_status(&mut stream, "403 Forbidden", "{}").await;
                    continue;
                }
                (hooks.stop_session)();
                write_status(&mut stream, "200 OK", r#"{"ok":true}"#).await;
            }
            _ => {
                write_status(&mut stream, "404 Not Found", "{}").await;
            }
        }
    }
    panel_token.zeroize();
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

async fn read_req(stream: TcpStream) -> Result<PanelReq, String> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .map_err(|_| "timeout")?
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("eof".into());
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
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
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
    Ok(PanelReq {
        method,
        path,
        headers,
        stream: reader.into_inner(),
    })
}
