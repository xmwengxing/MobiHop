//! `mobihop relay-deploy` CLI 端到端集成测试（启动真实 CLI 二进制）：
//! - `parse` 在节点未运行、Token 文件不存在、插件未安装时纯本地离线成功；
//! - 重型命令通过 `MHOP_API_BASE` 走本地 HTTP API（携带 Bearer），不自行拉起 Companion；
//! - 节点未运行时给出明确“请先启动节点”指引；队列满（HTTP 429 code=busy）非零退出；
//! - CLI 输出（stdout/stderr）绝不回显 Cloudflare API Token 明文。

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONTROL_TOKEN: &str = "cli-test-local-bearer-token-abcdef";
const BIN: &str = env!("CARGO_BIN_EXE_mobihop");

struct MockApi {
    base: String,
    requests: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl MockApi {
    fn requests(&self) -> Vec<(String, String, String)> {
        self.requests.lock().unwrap().clone()
    }
}

/// 在 127.0.0.1 随机端口启动极简 HTTP/1.1 JSON 服务模拟节点控制 API。
async fn start_mock_api() -> MockApi {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let req_log = requests.clone();
    let poll_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pc = poll_counter.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let req_log = req_log.clone();
            let pc = pc.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut cl = 0usize;
                for line in lines {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = buf[header_end..].to_vec();
                while body.len() < cl {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                req_log.lock().unwrap().push((
                    method.clone(),
                    path.clone(),
                    String::from_utf8_lossy(&body).to_string(),
                ));

                let head_lower = head.to_ascii_lowercase();
                let auth_ok = head_lower.contains(&format!(
                    "authorization: bearer {}",
                    CONTROL_TOKEN.to_ascii_lowercase()
                ));
                let (status, payload): (u16, Value) = if !auth_ok {
                    (401, json!({"code":"unauthorized","message":"bad token"}))
                } else if method == "POST" && path == "/api/v1/relay-deploy/jobs" {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    if v["kind"] == "self_hosted_prepare"
                        && v["payload"]["publicAddr"] == json!("203.0.113.10")
                    {
                        // 固定抛 busy 场景由独立端点模式控制：这里按 kind 触发 busy 便于单测断言。
                        (
                            429,
                            json!({"ok":false,"code":"busy","busy":true,"message":"作业队列已满（4+16）"}),
                        )
                    } else {
                        (200, json!({"jobId":"job-cf-e2e","state":"queued"}))
                    }
                } else if method == "GET" && path == "/api/v1/relay-deploy/jobs/job-cf-e2e" {
                    let n = pc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 0 {
                        (
                            200,
                            json!({"jobId":"job-cf-e2e","state":"running","progress":"上传中","percent":40}),
                        )
                    } else {
                        (
                            200,
                            json!({"jobId":"job-cf-e2e","state":"succeeded","result":{"ok":true,"domain":"relay.example.com","wssEndpoint":"wss://relay.example.com/mesh"}}),
                        )
                    }
                } else if method == "POST" && path == "/api/v1/relay/deploy/apply" {
                    (
                        200,
                        json!({"ok":true,"appliedFields":["relays"],"requiresRestart":true,"warnings":[],"config":{"revision":"abc"}}),
                    )
                } else {
                    (404, json!({"code":"not_found","message":"unknown route"}))
                };

                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    _ => "Status",
                };
                let body_bytes = payload.to_string().into_bytes();
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body_bytes).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    MockApi { base, requests }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "mhop-cli-rd-e2e-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 运行真实 CLI 子进程并限时收集输出（绝不挂死测试）。
async fn run_cli(
    args: Vec<String>,
    data_dir: &std::path::Path,
    api_base: Option<&str>,
) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.args(args)
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
    if let Some(base) = api_base {
        cmd.env("MHOP_API_BASE", base);
    } else {
        cmd.env("MHOP_API_BASE", "http://127.0.0.1:1");
    }
    tokio::time::timeout(Duration::from_secs(25), cmd.output())
        .await
        .expect("CLI 命令必须在 25 秒内结束")
        .expect("启动 mobihop CLI")
}

#[tokio::test]
async fn parse_works_purely_offline_without_node_token_or_plugin() {
    let dir = temp_dir("parse-offline");
    // 指向关闭端口 + 空数据目录（无 mhop-rpc.token、无插件）也必须成功。
    let out = run_cli(
        vec![
            "relay-deploy".into(),
            "parse".into(),
            "--output".into(),
            "MOBIHOP_RELAY_NODE_ID=0123456789abcdef\nMOBIHOP_RELAY_ADDR=203.0.113.10:52018\nMOBIHOP_RELAY_TOKEN=offline-tok-abcdef123\n[[relays]]\naddr = \"203.0.113.10:52018\"\nblind = false\n".into(),
            "--json".into(),
        ],
        &dir,
        Some("http://127.0.0.1:1"),
    )
    .await;
    assert!(
        out.status.success(),
        "离线 parse 应成功，stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["blind"], json!(false));
    assert_eq!(v["relayToken"], json!("offline-tok-abcdef123"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn heavy_job_uses_node_api_with_bearer_and_never_prints_cf_token() {
    let api = start_mock_api().await;
    let dir = temp_dir("cf-via-api");
    std::fs::write(
        dir.join(mhop_rpc::auth::TOKEN_FILE),
        format!("{CONTROL_TOKEN}\n"),
    )
    .unwrap();

    let cf_secret = "CF_PLAIN_SECRET_TOKEN_DO_NOT_PRINT_99887766";
    let out = run_cli(
        vec![
            "relay-deploy".into(),
            "cloudflare".into(),
            "--api-token".into(),
            cf_secret.into(),
            "--account-id".into(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "--domain".into(),
            "relay.example.com".into(),
            "--yes".into(),
            "--json".into(),
        ],
        &dir,
        Some(&api.base),
    )
    .await;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "部署作业经 API 应成功：stderr={stderr}\nstdout={stdout}"
    );
    assert!(
        !stdout.contains(cf_secret),
        "stdout 泄露了 CF Token：{stdout}"
    );
    assert!(
        !stderr.contains(cf_secret),
        "stderr 泄露了 CF Token：{stderr}"
    );

    let v: Value =
        serde_json::from_slice(&out.stdout).expect("stdout 是合法 JSON（进度走 stderr）");
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["domain"], json!("relay.example.com"));

    let reqs = api.requests();
    assert!(
        reqs.iter().any(|(m, p, b)| m == "POST"
            && p == "/api/v1/relay-deploy/jobs"
            && b.contains("\"cf_deploy\"")
            && b.contains(cf_secret)),
        "CLI 必须把作业提交到本地控制 API：{reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|(m, p, _)| m == "GET" && p == "/api/v1/relay-deploy/jobs/job-cf-e2e"),
        "CLI 必须轮询 GET /api/v1/relay-deploy/jobs/<jobId>：{reqs:?}"
    );
    assert!(
        !reqs
            .iter()
            .any(|(_, p, _)| p.contains("relay-deploy/jobs/parse_output")),
        "parse 之外的请求不应走本地自起进程"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unreachable_node_gives_start_node_guidance_and_busy_maps_nonzero() {
    // 1) 节点未运行（端口 1 拒绝连接）但有 token 文件 -> 明确指引先启动节点。
    let dir = temp_dir("node-down");
    std::fs::write(dir.join(mhop_rpc::auth::TOKEN_FILE), CONTROL_TOKEN).unwrap();
    let out = run_cli(
        vec![
            "relay-deploy".into(),
            "self-hosted".into(),
            "--public-addr".into(),
            "203.0.113.20".into(),
        ],
        &dir,
        Some("http://127.0.0.1:1"),
    )
    .await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("请先启动节点") && stderr.contains("无法连接节点本地控制 API"),
        "应明确指引启动节点，实际 stderr={stderr}"
    );
    assert!(
        stderr.contains("relay-deploy parse"),
        "应提示可离线 parse：{stderr}"
    );

    // 2) 队列满（mock 对 publicAddr=203.0.113.10 返回 HTTP 429 code=busy）-> 非零退出并明确提示 busy。
    let api = start_mock_api().await;
    let out_busy = run_cli(
        vec![
            "relay-deploy".into(),
            "self-hosted".into(),
            "--public-addr".into(),
            "203.0.113.10".into(),
            "--json".into(),
        ],
        &dir,
        Some(&api.base),
    )
    .await;
    assert!(!out_busy.status.success(), "429 busy 必须非零退出");
    let stderr_busy = String::from_utf8_lossy(&out_busy.stderr);
    assert!(
        stderr_busy.contains("busy") || stderr_busy.contains("队列已满"),
        "应包含 busy/队列已满说明：{stderr_busy}"
    );

    // 3) apply 仍走 Core 配置写路径 /api/v1/relay/deploy/apply。
    let out_apply = run_cli(
        vec![
            "relay-deploy".into(),
            "apply".into(),
            "--kind".into(),
            "selfHosted".into(),
            "--addr".into(),
            "1.2.3.4:52018".into(),
            "--yes".into(),
            "--json".into(),
        ],
        &dir,
        Some(&api.base),
    )
    .await;
    assert!(
        out_apply.status.success(),
        "apply 应成功：{}",
        String::from_utf8_lossy(&out_apply.stderr)
    );
    assert!(api
        .requests()
        .iter()
        .any(|(m, p, _)| m == "POST" && p == "/api/v1/relay/deploy/apply"));

    let _ = std::fs::remove_dir_all(&dir);
}
