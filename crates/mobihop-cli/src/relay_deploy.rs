//! `mobihop relay-deploy`：重型作业走节点本地控制 API，纯解析完全本地离线完成。
//!
//! Phase 3 收口后的行为（单 Companion 原则）：
//! - `cloudflare` / `rollback` / `instances` / `self-hosted`：
//!   通过节点本地控制 API（Bearer 鉴权）`POST /api/v1/relay-deploy/jobs` 提交作业并轮询
//!   `GET /api/v1/relay-deploy/jobs/{jobId}`。节点上的 `NativeCompanionManager` 把请求路由到
//!   **唯一长期运行的 Companion**，CLI **绝不自行启动第二个 Companion 进程**；
//!   节点未运行时明确报错并指引启动节点（同时提示纯解析可离线运行）。
//! - `parse`：直接调用共享契约解析器 `mhop_rpc::relay_deploy::parse_relay_output`，
//!   **不需要节点运行、不需要插件安装/启用、不需要读取控制 Token**，也不发起任何网络请求。
//! - `apply`：仍走 Core 唯一配置写路径 `POST /api/v1/relay/deploy/apply`。
//!
//! 纪律：
//! - Cloudflare 令牌只从参数 / 环境变量读，经回环 Bearer 鉴权请求传给节点 Companion；
//!   绝不打印到 stdout/stderr、绝不写入错误消息；
//! - 写操作必须显式 `--yes`（等价于 API 的 `confirm=true`）。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::RelayDeployAction;

/// 本地控制 API 的默认地址（与 `mhop-rpc::DEFAULT_LISTEN` 一致）。
const DEFAULT_API_BASE: &str = "http://127.0.0.1:19900";
/// 单个 HTTP 请求（提交/轮询/取消）超时（作业本身在后台异步执行，不受此限制）。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// 等待作业完成的总上限（15 分钟）。
const JOB_WAIT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// 执行 `relay-deploy` 子命令。
pub async fn run(action: RelayDeployAction) -> Result<()> {
    match action {
        RelayDeployAction::Cloudflare {
            api_token,
            account_id,
            domain,
            worker_name,
            d1_name,
            signaling_only,
            yes,
            data_dir,
            json: as_json,
        } => {
            let token =
                required_env_or_arg(api_token, "MH_CLOUDFLARE_TOKEN", "Cloudflare API Token")?;
            let account = required_env_or_arg(
                account_id,
                "MH_CLOUDFLARE_ACCOUNT_ID",
                "Cloudflare 账号 ID（32 位 hex）",
            )?;
            if !yes {
                anyhow::bail!(
                    "部署会在 Cloudflare 上创建 Worker / D1 / 自定义域。确认后加 --yes 重试。"
                );
            }
            let mut payload = json!({
                "confirm": true,
                "apiToken": token,
                "accountId": account,
                "domain": domain,
            });
            if let Some(w) = worker_name {
                payload["workerName"] = json!(w);
            }
            if let Some(d) = d1_name {
                payload["d1Name"] = json!(d);
            }
            if signaling_only {
                payload["signalingOnly"] = json!(true);
            }
            let result = run_node_job(&data_dir, "cf_deploy", payload).await?;
            print_result(&result, as_json)
        }
        RelayDeployAction::SelfHosted {
            public_addr,
            port,
            blind,
            data_dir,
            json: as_json,
        } => {
            let payload = json!({
                "confirm": true,
                "publicAddr": public_addr,
                "port": port,
                "blind": blind,
            });
            let result = run_node_job(&data_dir, "self_hosted_prepare", payload).await?;
            print_result(&result, as_json)
        }
        RelayDeployAction::Rollback {
            api_token,
            account_id,
            worker_name,
            version_number,
            yes,
            data_dir,
            json: as_json,
        } => {
            let token =
                required_env_or_arg(api_token, "MH_CLOUDFLARE_TOKEN", "Cloudflare API Token")?;
            let account = required_env_or_arg(
                account_id,
                "MH_CLOUDFLARE_ACCOUNT_ID",
                "Cloudflare 账号 ID（32 位 hex）",
            )?;
            if !yes {
                anyhow::bail!("回滚会改变线上 Worker 的生效版本，请显式加 --yes 确认");
            }
            let mut payload = json!({
                "confirm": true,
                "apiToken": token,
                "accountId": account,
            });
            if let Some(w) = worker_name {
                payload["workerName"] = json!(w);
            }
            if let Some(n) = version_number {
                payload["versionNumber"] = json!(n);
            }
            let result = run_node_job(&data_dir, "cf_rollback", payload).await?;
            print_result(&result, as_json)
        }
        RelayDeployAction::Instances {
            api_token,
            account_id,
            data_dir,
            json: as_json,
        } => {
            let token =
                required_env_or_arg(api_token, "MH_CLOUDFLARE_TOKEN", "Cloudflare API Token")?;
            let account = required_env_or_arg(
                account_id,
                "MH_CLOUDFLARE_ACCOUNT_ID",
                "Cloudflare 账号 ID（32 位 hex）",
            )?;
            let payload = json!({ "apiToken": token, "accountId": account });
            let result = run_node_job(&data_dir, "cf_instances", payload).await?;
            print_result(&result, as_json)
        }
        RelayDeployAction::Apply {
            kind,
            addr,
            node_id,
            blind,
            yes,
            data_dir,
            json: as_json,
        } => {
            if !yes {
                anyhow::bail!("写入到达点会改写本机配置，请显式加 --yes 确认");
            }
            let mut body = json!({
                "confirm": true,
                "kind": kind,
                "addr": addr,
            });
            if let Some(id) = node_id {
                body["nodeId"] = json!(id);
            }
            if let Some(b) = blind {
                body["blind"] = json!(b);
            }
            // 配置写入仍走 Core 唯一写路径（POST /api/v1/relay/deploy/apply）。
            let token = read_token(&data_dir)?;
            let base = api_base();
            let resp = send_json(
                &http_client()?,
                &token,
                "POST",
                &format!("{base}/api/v1/relay/deploy/apply"),
                Some(&body),
            )
            .await?;
            print_result(&resp, as_json)
        }
        RelayDeployAction::Parse {
            output,
            json: as_json,
            ..
        } => {
            let text = match output {
                Some(o) => o,
                None => {
                    use std::io::Read as _;
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .context("读取 stdin 失败")?;
                    buf
                }
            };
            let result = parse_local(&text)?;
            print_result(&result, as_json)
        }
    }
}

fn parse_local(text: &str) -> Result<Value> {
    let parsed = mhop_rpc::relay_deploy::parse_relay_output(text);
    serde_json::to_value(parsed).context("序列化解析结果失败")
}

fn required_env_or_arg(arg: Option<String>, env_key: &str, label: &str) -> Result<String> {
    arg.or_else(|| std::env::var(env_key).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .with_context(|| format!("缺少{label}（--api-token / --account-id 或环境变量 {env_key}）"))
}

/// 经节点本地控制 API 把作业交给唯一长期 Companion 执行并轮询到终态。
async fn run_node_job(data_dir: &Option<PathBuf>, kind: &str, payload: Value) -> Result<Value> {
    let token = read_token(data_dir).context("读取控制 API Token 失败（重型命令需要正在运行的节点与有效 Token；纯解析请用 mobihop relay-deploy parse）")?;
    let base = api_base();
    let client = http_client()?;
    let submit_url = format!("{base}/api/v1/relay-deploy/jobs");
    let submit_body = json!({ "kind": kind, "payload": payload });

    let submitted = send_json(&client, &token, "POST", &submit_url, Some(&submit_body))
        .await
        .map_err(|e| friendly_node_unreachable_or_http(&base, e))?;
    let job_id = submitted
        .get("jobId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("节点未返回有效 jobId：{}", summarize_nonsecret(&submitted))
        })?
        .to_string();

    eprintln!("[relay-deploy] 作业已提交到节点 Companion：jobId={job_id}");
    let deadline = Instant::now() + JOB_WAIT_TIMEOUT;
    let mut last_progress = String::new();
    loop {
        if Instant::now() > deadline {
            anyhow::bail!(
                "等待作业完成超时（15 分钟）；作业仍在节点上运行，jobId={job_id}（可用节点 API 继续查询或取消）"
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let poll_url = format!("{base}/api/v1/relay-deploy/jobs/{job_id}");
        let status = match send_json(&client, &token, "GET", &poll_url, None).await {
            Ok(s) => s,
            Err(e) => {
                return Err(friendly_node_unreachable_or_http(&base, e)).with_context(|| {
                    format!("轮询作业状态失败（jobId={job_id}，作业可能仍在节点后台运行）")
                });
            }
        };
        let state = status.get("state").and_then(Value::as_str).unwrap_or("");
        let progress = status
            .get("progress")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let percent = status.get("percent").and_then(Value::as_u64).unwrap_or(0);
        if progress != last_progress {
            eprintln!("[relay-deploy] {progress}（{percent}%）");
            last_progress = progress;
        }

        match state {
            "succeeded" => return Ok(status.get("result").cloned().unwrap_or(Value::Null)),
            "failed" => {
                let err = status.get("error").cloned().unwrap_or(Value::Null);
                let code = err.get("code").and_then(Value::as_str).unwrap_or("failed");
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("未知错误");
                let partial = format_partial_notes(&status);
                anyhow::bail!("中继部署作业失败（{code}）：{msg}{partial}");
            }
            "cancelled" => {
                let partial = format_partial_notes(&status);
                if partial.is_empty() {
                    anyhow::bail!("中继部署作业已取消");
                } else {
                    anyhow::bail!("中继部署作业已取消（存在部分变更/补偿记录）：{partial}");
                }
            }
            "interrupted" => {
                let msg = status
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("Companion 重启导致作业中断");
                anyhow::bail!("中继部署作业已中断：{msg}");
            }
            "queued" | "running" => continue,
            other => {
                anyhow::bail!("作业返回了未知状态：{other:?}（jobId={job_id}）");
            }
        }
    }
}

fn format_partial_notes(status: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(arr) = status.get("partialChanges").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                parts.push(format!("部分变更：{s}"));
            }
        }
    }
    if let Some(arr) = status.get("compensation").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                parts.push(format!("补偿记录：{s}"));
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("（{}）", parts.join("；"))
    }
}

/// 非秘密摘要（错误里不打印整个响应，防止意外回显大段 payload/敏感字段）。
fn summarize_nonsecret(v: &Value) -> String {
    serde_json::to_string(&json!({
        "code": v.get("code"),
        "state": v.get("state"),
        "message": v.get("message"),
    }))
    .unwrap_or_else(|_| "<non-serializable>".into())
}

#[derive(Debug)]
struct HttpFailure {
    status: u16,
    code: String,
    message: String,
    transport_error: bool,
}

impl std::fmt::Display for HttpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.transport_error {
            write!(f, "{}", self.message)
        } else {
            write!(f, "HTTP {} ({}): {}", self.status, self.code, self.message)
        }
    }
}

impl std::error::Error for HttpFailure {}

fn friendly_node_unreachable_or_http(base: &str, err: anyhow::Error) -> anyhow::Error {
    if let Some(hf) = err.downcast_ref::<HttpFailure>() {
        if hf.transport_error {
            return anyhow::anyhow!(
                "无法连接节点本地控制 API（{base}）：中继部署重型命令复用节点上唯一长期运行的 Companion，请先启动节点（或打开桌面端）后重试。\n\
                 若只想离线解析部署输出，可用无需节点的：mobihop relay-deploy parse --output \"<部署输出>\"\n\
                 底层原因：{}",
                hf.message
            );
        }
        if hf.status == 401 {
            return anyhow::anyhow!(
                "节点控制 API 鉴权失败（HTTP 401）：请确认 --data-dir 指向正在运行的节点数据目录（{hf}）"
            );
        }
    }
    anyhow::anyhow!("{err:#}")
}

async fn send_json(
    client: &reqwest::Client,
    token: &str,
    method: &str,
    url: &str,
    body: Option<&Value>,
) -> Result<Value, anyhow::Error> {
    let mut req = match method {
        "GET" => client.get(url),
        _ => client.post(url),
    }
    .header("Authorization", format!("Bearer {token}"))
    .header("Content-Type", "application/json");
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req.send().await.map_err(|e| {
        let msg = if e.is_connect() || e.is_timeout() {
            format!("连接失败或超时：{e}")
        } else {
            format!("HTTP 客户端错误：{e}")
        };
        anyhow::Error::new(HttpFailure {
            status: 0,
            code: "transport".into(),
            message: msg,
            transport_error: true,
        })
    })?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| {
        anyhow::Error::new(HttpFailure {
            status,
            code: "read_body".into(),
            message: format!("读取响应体失败：{e}"),
            transport_error: false,
        })
    })?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    if !(200..300).contains(&status) {
        let code = value
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("http_error")
            .to_string();
        let message = value
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| text.chars().take(300).collect());
        return Err(anyhow::Error::new(HttpFailure {
            status,
            code,
            message,
            transport_error: false,
        }));
    }
    Ok(value)
}

fn http_client() -> Result<reqwest::Client> {
    // rustls-no-provider 构建下显式确保进程级 crypto provider 已安装（幂等）。
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        // 控制 API 只走回环直连，不走环境代理，不跟随跳转转发 Authorization。
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .context("构建控制 API HTTP 客户端失败")
}

/// 读控制 API 的 Bearer Token（与节点同一个文件）。
fn read_token(data_dir: &Option<PathBuf>) -> Result<String> {
    let dir = crate::resolve_data_dir(data_dir.clone());
    let path = dir.join(mhop_rpc::auth::TOKEN_FILE);
    let token = std::fs::read_to_string(&path)
        .with_context(|| format!("读取控制 API Token 失败：{}", path.display()))?
        .trim()
        .to_string();
    if token.is_empty() {
        anyhow::bail!("控制 API Token 文件为空：{}", path.display());
    }
    Ok(token)
}

/// 规范化控制 API 地址（环境变量可能带首尾空白或末尾 `/`）。
fn normalize_api_base(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// 控制 API 的地址（`MHOP_API_BASE` 可覆盖）。
fn api_base() -> String {
    std::env::var("MHOP_API_BASE")
        .ok()
        .and_then(|v| normalize_api_base(&v))
        .unwrap_or_else(|| DEFAULT_API_BASE.to_string())
}

/// 打印结果；API / 作业返回错误码或解析失败时返回 Err（非零退出码，便于脚本判断）。
fn print_result(resp: &Value, as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(resp).context("序列化结果 JSON 失败")?
        );
    }
    if let Some(code) = resp.get("code").and_then(Value::as_str) {
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let msg = resp.get("message").and_then(Value::as_str).unwrap_or("");
            anyhow::bail!("中继部署失败（{code}）：{msg}");
        }
    }
    let parse_failed = resp.get("ok").and_then(Value::as_bool) == Some(false);
    if as_json {
        if parse_failed {
            anyhow::bail!("未能从部署输出中解析出中继到达点");
        }
        return Ok(());
    }
    if let Some(endpoint) = resp.get("endpoint") {
        println!("到达点地址   : {}", str_of(endpoint, "addr"));
        println!("是否盲中继   : {}", bool_of(endpoint, "blind"));
        if let Some(id) = endpoint.get("nodeId").and_then(Value::as_str) {
            println!("中继 NodeId  : {id}");
        }
        if let Some(note) = endpoint.get("note").and_then(Value::as_str) {
            println!("说明         : {note}");
        }
        if let Some(snippet) = endpoint.get("configSnippet").and_then(Value::as_str) {
            println!();
            println!("可直接粘贴到 node.toml：");
            for line in snippet.lines() {
                println!("  {line}");
            }
        }
    }
    if let Some(cmd) = resp.get("installCommand").and_then(Value::as_str) {
        println!();
        println!("安装命令：");
        for line in cmd.lines() {
            println!("  {line}");
        }
    }
    // 仅解析结果（含 configSnippet）打印解析标签；`apply` 结果不冒称“解析结果”。
    if resp.get("configSnippet").is_some() {
        if let Some(ok) = resp.get("ok").and_then(Value::as_bool) {
            println!("解析结果     : {}", if ok { "成功" } else { "未能识别" });
            if let Some(id) = resp.get("nodeId").and_then(Value::as_str) {
                println!("中继 NodeId  : {id}");
            }
            if let Some(addr) = resp.get("addr").and_then(Value::as_str) {
                println!("到达点地址   : {addr}");
            }
            if let Some(blind) = resp.get("blind").and_then(Value::as_bool) {
                println!("是否盲中继   : {blind}");
            }
            if let Some(snippet) = resp.get("configSnippet").and_then(Value::as_str) {
                println!();
                println!("可直接粘贴到 node.toml：");
                for line in snippet.lines() {
                    println!("  {line}");
                }
            }
        }
    }
    if let Some(hint) = resp.get("pasteHint").and_then(Value::as_str) {
        println!();
        println!("下一步：{hint}");
    }
    if let Some(fields) = resp.get("appliedFields").and_then(Value::as_array) {
        let names: Vec<String> = fields
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        println!("已写入字段   : {}", names.join("、"));
        if let Some(restart) = resp.get("requiresRestart").and_then(Value::as_bool) {
            println!(
                "是否需重启   : {}",
                if restart {
                    "是（准入令牌等字段需重启节点生效）"
                } else {
                    "否（立即生效）"
                }
            );
        }
    }
    if let Some(instances) = resp.get("instances").and_then(Value::as_array) {
        println!("现存实例     : {}", instances.len());
        for item in instances {
            let name = item
                .get("workerName")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let verified = item
                .get("verifiedRelay")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let suffix = if !verified {
                " [未确认中继身份]"
            } else if item
                .get("hasMonitorDb")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "（有监控库）"
            } else {
                ""
            };
            let domains: Vec<String> = item
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            println!("  - {name}{suffix} {}", domains.join("、"));
        }
    }
    if let Some(version) = resp.get("rolledBackTo").and_then(Value::as_u64) {
        println!("已回滚到版本 : v{version}");
    }
    if let Some(url) = resp.get("dashboardUrl").and_then(Value::as_str) {
        println!();
        println!("监测台       : {url}");
    }
    if let Some(pw) = resp.get("monitorPassword").and_then(Value::as_str) {
        println!("监测台密码   : {pw}   （只显示这一次，请立即保存）");
    }
    if let Some(tok) = resp.get("monitorTokenMasked").and_then(Value::as_str) {
        println!("上报令牌     : {tok}   （明文在受限秘密库里，不回显）");
    }
    if let Some(msg) = resp.get("message").and_then(Value::as_str) {
        println!();
        println!("{msg}");
    }
    if let Some(warnings) = resp.get("warnings").and_then(Value::as_array) {
        if !warnings.is_empty() {
            println!();
            println!("提示：");
            for w in warnings {
                if let Some(s) = w.as_str() {
                    println!("  - {s}");
                }
            }
        }
    }
    if parse_failed {
        let msg = resp.get("message").and_then(Value::as_str).unwrap_or("");
        anyhow::bail!("未能从部署输出中解析出中继到达点：{msg}");
    }
    Ok(())
}

/// 取字符串字段。
fn str_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// 取布尔字段。
fn bool_of(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_api_base_trims_whitespace_and_trailing_slash() {
        assert_eq!(
            normalize_api_base("  http://127.0.0.1:19900/ ").as_deref(),
            Some("http://127.0.0.1:19900")
        );
        assert_eq!(normalize_api_base("   "), None);
        assert_eq!(normalize_api_base("/"), None);
        assert_eq!(
            normalize_api_base("http://127.0.0.1:19900///").as_deref(),
            Some("http://127.0.0.1:19900")
        );
    }

    #[test]
    fn print_result_fails_on_api_error_code_and_failed_parse() {
        let error = print_result(
            &json!({ "code": "invalid_request", "ok": false, "message": "bad" }),
            true,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("invalid_request") || error.to_string().contains("解析")
        );

        let error = print_result(&json!({ "ok": false, "message": "未识别" }), false).unwrap_err();
        assert!(error.to_string().contains("未识别"));

        assert!(print_result(
            &json!({ "ok": true, "nodeId": "aabbccddeeff0011", "addr": "1.2.3.4:52018", "blind": true, "configSnippet": "[[relays]]" }),
            false
        )
        .is_ok());

        // apply 结果带 `ok: true` + `appliedFields` 不被误判为解析失败，也不打印解析标签。
        assert!(print_result(
            &json!({ "ok": true, "appliedFields": ["relays"], "requiresRestart": true }),
            false
        )
        .is_ok());
    }

    #[test]
    fn parse_local_uses_shared_contract_pure_function() {
        let blind = parse_local("MOBIHOP_RELAY_ADDR=203.0.113.10:52018\nblind = true").unwrap();
        assert_eq!(blind["ok"], json!(true));
        assert_eq!(blind["blind"], json!(true));
        assert!(blind["relayToken"].is_null());

        let token_out = "MOBIHOP_RELAY_NODE_ID=0123456789abcdef\nMOBIHOP_RELAY_ADDR=203.0.113.10:52018\nMOBIHOP_RELAY_TOKEN=tok-abcdef123456\n[[relays]]\naddr = \"203.0.113.10:52018\"\nblind = false\n";
        let non_blind = parse_local(token_out).unwrap();
        assert_eq!(non_blind["ok"], json!(true));
        assert_eq!(non_blind["blind"], json!(false));
        assert_eq!(non_blind["relayToken"], json!("tok-abcdef123456"));
    }
}
