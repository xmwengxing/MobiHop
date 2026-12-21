//! R8 / Phase 4：`mobihop relay-deploy` 的实现。
//!
//! Phase 4 起，重型中继部署能力（Cloudflare 部署/回滚/删除/账号管理、VPS 命令生成、
//! 输出解析、边缘优选与压测）已迁移到官方内置插件 `com.mobihop.relay-deploy`；
//! Core 只保留轻量只读接口与配置写入接口（`POST /api/v1/relay/deploy/apply`）。
//!
//! 因此本命令的行为：
//! - 检测本机数据目录中插件是否已安装并启用（`LoadedPlugin::load` 会复核状态、授权与包哈希）；
//! - 已启用：启动其 Companion 进程，经 JSON-RPC 工具 `job_start` / `job_status` 执行并等待结果；
//! - 未安装/未启用：明确失败并给出安装、启用命令（不伪造成功、不回退到已删除的 Core 后端）；
//! - `apply` 仍然走节点本地控制 API 的 `POST /api/v1/relay/deploy/apply`（Core 唯一写路径）。
//!
//! 纪律：
//! - Cloudflare 令牌**只从参数 / 环境变量读**，绝不打印、绝不落盘；
//! - 部署是写操作，必须显式 `--yes`（等价于 API 的 `confirm=true`）。

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::RelayDeployAction;

/// 本地控制 API 的默认地址（与 `mhop-rpc::DEFAULT_LISTEN` 一致）。
const DEFAULT_API_BASE: &str = "http://127.0.0.1:19900";

/// 官方内置插件 ID（与 `plugins/relay-deploy/plugin/mhop-plugin.toml` 一致）。
const RELAY_PLUGIN_ID: &str = "com.mobihop.relay-deploy";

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
            let token = api_token
                .or_else(|| std::env::var("MH_CLOUDFLARE_TOKEN").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare API Token（--api-token 或环境变量 MH_CLOUDFLARE_TOKEN）",
                )?;
            let account = account_id
                .or_else(|| std::env::var("MH_CLOUDFLARE_ACCOUNT_ID").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare 账号 ID（--account-id 或环境变量 MH_CLOUDFLARE_ACCOUNT_ID）",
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
            let result = run_plugin_job(&data_dir, "cf_deploy", payload).await?;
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
            let result = run_plugin_job(&data_dir, "self_hosted_prepare", payload).await?;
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
            let token = api_token
                .or_else(|| std::env::var("MH_CLOUDFLARE_TOKEN").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare API Token（--api-token 或环境变量 MH_CLOUDFLARE_TOKEN）",
                )?;
            let account = account_id
                .or_else(|| std::env::var("MH_CLOUDFLARE_ACCOUNT_ID").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare 账号 ID（--account-id 或环境变量 MH_CLOUDFLARE_ACCOUNT_ID）",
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
            let result = run_plugin_job(&data_dir, "cf_rollback", payload).await?;
            print_result(&result, as_json)
        }
        RelayDeployAction::Instances {
            api_token,
            account_id,
            data_dir,
            json: as_json,
        } => {
            let token = api_token
                .or_else(|| std::env::var("MH_CLOUDFLARE_TOKEN").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare API Token（--api-token 或环境变量 MH_CLOUDFLARE_TOKEN）",
                )?;
            let account = account_id
                .or_else(|| std::env::var("MH_CLOUDFLARE_ACCOUNT_ID").ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .context(
                    "缺少 Cloudflare 账号 ID（--account-id 或环境变量 MH_CLOUDFLARE_ACCOUNT_ID）",
                )?;
            let payload = json!({ "apiToken": token, "accountId": account });
            let result = run_plugin_job(&data_dir, "cf_instances", payload).await?;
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
            let resp = post(&data_dir, "/api/v1/relay/deploy/apply", &body).await?;
            print_result(&resp, as_json)
        }
        RelayDeployAction::Parse {
            output,
            data_dir,
            json: as_json,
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
            let payload = json!({ "output": text });
            let result = run_plugin_job(&data_dir, "parse_output", payload).await?;
            print_result(&result, as_json)
        }
    }
}

/// 经官方内置插件的 Companion 异步作业引擎执行一次重型操作。
///
/// - 未安装 / 未启用 / 授权不全 / 包被替换：直接失败并给出安装与启用命令；
/// - 作业执行：`job_start` → 轮询 `job_status`，直到 succeeded / failed / cancelled。
async fn run_plugin_job(data_dir: &Option<PathBuf>, kind: &str, payload: Value) -> Result<Value> {
    let dir = crate::resolve_data_dir(data_dir.clone());
    let loaded = mhop_plugin_runtime::LoadedPlugin::load(&dir, RELAY_PLUGIN_ID).map_err(|e| {
        anyhow::anyhow!(
            "中继部署的重型操作已迁移到官方内置插件「中继部署」（{RELAY_PLUGIN_ID}），\
             但当前数据目录 {} 中该插件未安装或未启用（{e}）。\n\
             请先安装并启用插件：\n  \
             mobihop plugin install <plugins/relay-deploy/dist/package> --data-dir <数据目录>\n  \
             mobihop plugin enable {RELAY_PLUGIN_ID} --grant-all --allow-unsigned --data-dir <数据目录>\n\
             （或在 WebUI「插件 → 获取插件」安装后审阅权限并启用，再在插件界面中操作）",
            dir.display()
        )
    })?;
    let mut companion = mhop_plugin_runtime::NativeCompanion::start(&loaded)
        .map_err(|e| anyhow::anyhow!("启动中继部署插件 Companion 失败：{e}"))?;
    let started = companion
        .call_tool("job_start", &json!({ "kind": kind, "payload": payload }))
        .map_err(|e| anyhow::anyhow!("提交作业失败：{e}"))?;
    let job_id = started
        .get("jobId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("Companion 未返回 jobId：{started}"))?
        .to_string();
    let mut result = Value::Null;
    let mut completed = false;
    for _ in 0..1800 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let status = companion
            .call_tool("job_status", &json!({ "jobId": job_id }))
            .map_err(|e| anyhow::anyhow!("查询作业状态失败：{e}"))?;
        match status.get("state").and_then(Value::as_str) {
            Some("succeeded") => {
                result = status.get("result").cloned().unwrap_or(Value::Null);
                completed = true;
                break;
            }
            Some("failed") => {
                let error = status.get("error").cloned().unwrap_or(Value::Null);
                let code = error
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("failed");
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("未知错误");
                companion.stop();
                anyhow::bail!("作业失败（{code}）：{message}");
            }
            Some("cancelled") => {
                companion.stop();
                anyhow::bail!("作业已取消");
            }
            Some("running") => continue,
            other => {
                companion.stop();
                anyhow::bail!("作业状态异常：{other:?}");
            }
        }
    }
    companion.stop();
    if !completed {
        anyhow::bail!("等待作业完成超时（15 分钟）");
    }
    Ok(result)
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

/// 发一次 POST。
async fn post(data_dir: &Option<PathBuf>, path: &str, body: &Value) -> Result<Value> {
    let token = read_token(data_dir)?;
    let base = api_base();
    let url = format!("{base}{path}");
    mobihop_node::control_client::http_post_json(&base, path, &token, body)
        .await
        .map_err(|e| anyhow::anyhow!("调用控制 API 失败（{url}）：{e}"))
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
        let msg = resp.get("message").and_then(Value::as_str).unwrap_or("");
        anyhow::bail!("中继部署失败（{code}）：{msg}");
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
    // parse_output 的结果：顶层 ok / nodeId / addr / blind / configSnippet。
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
    if let Some(hint) = resp.get("pasteHint").and_then(Value::as_str) {
        println!();
        println!("下一步：{hint}");
    }
    // R8 缺口 1：apply 的结果要让人一眼看出「写到哪了」。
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
                    "是"
                } else {
                    "否（立即生效）"
                }
            );
        }
    }
    // R8 缺口 4：instances 的结果列出每个实例。
    if let Some(instances) = resp.get("instances").and_then(Value::as_array) {
        println!("现存实例     : {}", instances.len());
        for item in instances {
            let name = item
                .get("workerName")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let domains: Vec<String> = item
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let db = if item
                .get("hasMonitorDb")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "（有监控库）"
            } else {
                ""
            };
            println!("  - {name}{db} {}", domains.join("、"));
        }
    }
    // R8 缺口 5：rollback 的结果。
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
        println!("上报令牌     : {tok}   （明文在受限文件里，不回显）");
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
            &json!({ "code": "invalid_request", "message": "bad" }),
            true,
        )
        .unwrap_err();
        assert!(error.to_string().contains("invalid_request"));

        let error = print_result(&json!({ "ok": false, "message": "未识别" }), false).unwrap_err();
        assert!(error.to_string().contains("未识别"));

        assert!(print_result(
            &json!({ "ok": true, "nodeId": "aabbccddeeff0011", "addr": "1.2.3.4:52018", "blind": true, "configSnippet": "[[relays]]" }),
            false
        )
        .is_ok());
    }
}
