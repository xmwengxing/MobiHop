//! Phase E：升级清单、验签、升级与「健康检查失败自动回滚」的 CLI 入口。
//!
//! 全程**离线优先**：清单与产物都是本地文件，不联网下载；签名用发布私钥
//! （32 字节 Ed25519 种子），校验用发布公钥。健康检查只打本机回环 `http://`，
//! 因此不需要 TLS 依赖。
//!
//! 命令：
//! - `mobihop update manifest`：生成并签名 `mobihop-update.json`（发布脚本用）
//! - `mobihop update verify`  ：校验签名（可选校验本地产物 sha256/size）
//! - `mobihop update apply`   ：验签 → 备份 `.prev` → 替换 → 健康检查 → 失败回滚
//! - `mobihop update rollback`：手工回滚到 `.prev`

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mobihop_bundle::update::{
    self, ApplyOptions, UpdateArtifact, UpdateError, UpdateManifest, UPDATE_MANIFEST_FILE,
};
use mobihop_crypto::identity::{IdentityKey, IdentityPublicKey};

/// 升级子命令。
#[derive(clap::Subcommand, Debug)]
pub enum UpdateAction {
    /// 生成并签名升级清单（发布脚本用）
    Manifest {
        /// 版本号
        #[arg(long)]
        version: String,
        /// 渠道（stable / beta）
        #[arg(long, default_value = "stable")]
        channel: String,
        /// 产品名
        #[arg(long, default_value = "MobiHop")]
        product: String,
        /// 发布说明文件（纯文本；缺省为空）
        #[arg(long)]
        notes: Option<PathBuf>,
        /// 允许升级的最低版本
        #[arg(long, default_value = "0.0.0")]
        min_version: String,
        /// 产物：`os,arch,kind,path`（可重复；os=windows|linux，kind=setup-exe|deb|binary）
        #[arg(long = "artifact", value_name = "OS,ARCH,KIND,PATH")]
        artifacts: Vec<String>,
        /// 发布私钥：32 字节十六进制，或 `@文件`（文件内是同一串十六进制）
        #[arg(long)]
        sign_key: String,
        /// 输出路径（缺省 ./mobihop-update.json）
        #[arg(long)]
        out: Option<PathBuf>,
        /// 输出 JSON（便于流水线）
        #[arg(long)]
        json: bool,
    },
    /// 校验清单签名（可选：同时校验本地产物）
    Verify {
        /// 清单路径
        #[arg(long)]
        manifest: PathBuf,
        /// 发布公钥：32 字节十六进制，或 `@文件`
        #[arg(long)]
        pubkey: String,
        /// 产物所在目录：与清单里 url 同名的文件会被逐个校验
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 应用升级（验签 → 备份 → 替换 → 健康检查 → 失败自动回滚）
    Apply {
        /// 清单路径
        #[arg(long)]
        manifest: PathBuf,
        /// 发布公钥：32 字节十六进制，或 `@文件`
        #[arg(long)]
        pubkey: String,
        /// 本地产物路径
        #[arg(long)]
        artifact: PathBuf,
        /// 目标系统（缺省当前系统）
        #[arg(long)]
        os: Option<String>,
        /// 目标架构（缺省当前架构）
        #[arg(long)]
        arch: Option<String>,
        /// 产物类型（缺省不限制）
        #[arg(long)]
        kind: Option<String>,
        /// 被替换的可执行文件（缺省当前进程的 exe）
        #[arg(long)]
        target: Option<PathBuf>,
        /// 健康检查地址（只支持 http:// 回环）
        #[arg(long, default_value = "http://127.0.0.1:19900/api/v1/status")]
        health_url: String,
        /// 数据目录（读取 `mhop-rpc.token`，并写升级历史）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 升级前后重启系统服务（Windows: `sc`；Linux: `systemctl restart mobihop`）
        #[arg(long)]
        restart_service: bool,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 手工回滚到 `<target>.prev`
    Rollback {
        /// 被替换的可执行文件（缺省当前进程的 exe）
        #[arg(long)]
        target: Option<PathBuf>,
    },
}

/// 分发升级子命令。
pub fn run(action: UpdateAction) -> Result<()> {
    match action {
        UpdateAction::Manifest {
            version,
            channel,
            product,
            notes,
            min_version,
            artifacts,
            sign_key,
            out,
            json,
        } => run_manifest(
            version,
            channel,
            product,
            notes,
            min_version,
            artifacts,
            sign_key,
            out,
            json,
        ),
        UpdateAction::Verify {
            manifest,
            pubkey,
            dir,
            json,
        } => run_verify(manifest, pubkey, dir, json),
        UpdateAction::Apply {
            manifest,
            pubkey,
            artifact,
            os,
            arch,
            kind,
            target,
            health_url,
            data_dir,
            restart_service,
            json,
        } => run_apply(
            manifest,
            pubkey,
            artifact,
            os,
            arch,
            kind,
            target,
            health_url,
            data_dir,
            restart_service,
            json,
        ),
        UpdateAction::Rollback { target } => {
            let target = match target {
                Some(path) => path,
                None => std::env::current_exe().context("无法确定当前可执行文件")?,
            };
            let previous = update::rollback(&target).map_err(|error| anyhow::anyhow!("{error}"))?;
            println!("已回滚：{} ← {}", target.display(), previous.display());
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// manifest
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_manifest(
    version: String,
    channel: String,
    product: String,
    notes: Option<PathBuf>,
    min_version: String,
    artifacts: Vec<String>,
    sign_key: String,
    out: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    if artifacts.is_empty() {
        bail!("至少需要一个 --artifact os,arch,kind,path");
    }
    let key = IdentityKey::from_bytes(&read_key32(&sign_key)?);
    let mut manifest = UpdateManifest::new(product, version, channel);
    manifest.min_version = min_version;
    manifest.released_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if let Some(notes_path) = notes {
        manifest.notes = std::fs::read_to_string(&notes_path)
            .with_context(|| format!("读取发布说明 {}", notes_path.display()))?;
    }

    for spec in &artifacts {
        let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
        if parts.len() != 4 {
            bail!("--artifact 需要 4 段（os,arch,kind,path），实际：{spec}");
        }
        let path = PathBuf::from(parts[3]);
        let (sha256, size) = update::sha256_file(&path)
            .map_err(|error| anyhow::anyhow!("计算 {} 哈希失败：{error}", path.display()))?;
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "artifact".into());
        manifest = manifest.with_artifact(UpdateArtifact {
            os: parts[0].to_string(),
            arch: parts[1].to_string(),
            kind: parts[2].to_string(),
            url: file_name,
            sha256,
            size,
        });
    }

    manifest
        .sign(&key)
        .map_err(|error| anyhow::anyhow!("签名失败：{error}"))?;
    let out = out.unwrap_or_else(|| PathBuf::from(UPDATE_MANIFEST_FILE));
    std::fs::write(&out, manifest.to_pretty_json()?)
        .with_context(|| format!("写入清单 {}", out.display()))?;

    if json {
        println!("{}", manifest.to_pretty_json()?);
    } else {
        println!("已生成签名清单：{}", out.display());
        println!(
            "  版本：{} · 渠道：{} · 产物 {} 个",
            manifest.version,
            manifest.channel,
            manifest.artifacts.len()
        );
        println!(
            "  发布公钥：{}（分发给客户端做验签）",
            update::hex_encode(&key.public().to_bytes())
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

fn run_verify(
    manifest_path: PathBuf,
    pubkey: String,
    dir: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    let manifest = UpdateManifest::read(&manifest_path)
        .map_err(|error| anyhow::anyhow!("读取清单失败：{error}"))?;
    let public = IdentityPublicKey::from_bytes(&read_key32(&pubkey)?)
        .map_err(|_| anyhow::anyhow!("公钥非法（需要 32 字节 Ed25519 压缩公钥）"))?;
    manifest
        .verify_signature(&public)
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    // 可选的产物校验：按清单 url 的文件名在 --dir 下找同名文件。
    let (checked, failures) = match &dir {
        Some(dir) => check_artifacts_in_dir(&manifest, dir),
        None => (Vec::new(), Vec::new()),
    };

    if json {
        let payload = serde_json::json!({
            "product": manifest.product,
            "version": manifest.version,
            "channel": manifest.channel,
            "signature": "verified",
            "artifactsVerified": failures.is_empty(),
            "artifacts": checked.iter().map(|(name, ok, detail)| serde_json::json!({
                "file": name, "verified": ok, "detail": detail
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "清单签名有效：{} {}（{}）",
            manifest.product, manifest.version, manifest.channel
        );
        for (name, ok, detail) in &checked {
            println!("  {} {}：{}", if *ok { "✓" } else { "✗" }, name, detail);
        }
        if dir.is_none() {
            for artifact in &manifest.artifacts {
                println!(
                    "  · {}/{}/{}/{}（{} 字节）",
                    artifact.os, artifact.arch, artifact.kind, artifact.url, artifact.size
                );
            }
        }
    }
    if !failures.is_empty() {
        // 「产物 sha256/size 全对才通过」：缺产物、文件名非法或校验不符都必须非零退出。
        bail!(
            "产物校验失败（{} 项）：{}",
            failures.len(),
            failures.join("；")
        );
    }
    Ok(())
}

/// 从清单 `url` 里取出产物文件名，拒绝空名、路径分隔符与 `..` / 盘符 / 冒号（ADS）。
fn artifact_file_name(url: &str) -> Result<String> {
    let name = url.rsplit('/').next().unwrap_or("").trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
    {
        bail!("清单产物文件名非法：{url}");
    }
    Ok(name.to_string())
}

/// 在 `dir` 下逐个校验清单产物；返回（逐项结果, 失败摘要）。不提前 bail，便于 JSON 也输出完整结果。
fn check_artifacts_in_dir(
    manifest: &UpdateManifest,
    dir: &Path,
) -> (Vec<(String, bool, String)>, Vec<String>) {
    let mut checked: Vec<(String, bool, String)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for artifact in &manifest.artifacts {
        let name = match artifact_file_name(&artifact.url) {
            Ok(name) => name,
            Err(error) => {
                let detail = error.to_string();
                failures.push(detail.clone());
                checked.push((artifact.url.clone(), false, detail));
                continue;
            }
        };
        let path = dir.join(&name);
        if !path.is_file() {
            let detail = "产物缺失".to_string();
            failures.push(format!("{name}：{detail}"));
            checked.push((name, false, detail));
            continue;
        }
        match manifest.verify_artifact(artifact, &path) {
            Ok(()) => checked.push((
                name,
                true,
                format!("sha256 与大小一致（{} 字节）", artifact.size),
            )),
            Err(error) => {
                let detail = error.to_string();
                failures.push(format!("{name}：{detail}"));
                checked.push((name, false, detail));
            }
        }
    }
    (checked, failures)
}

// ---------------------------------------------------------------------------
// apply / rollback
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_apply(
    manifest_path: PathBuf,
    pubkey: String,
    artifact_path: PathBuf,
    os: Option<String>,
    arch: Option<String>,
    kind: Option<String>,
    target: Option<PathBuf>,
    health_url: String,
    data_dir: Option<PathBuf>,
    restart_service: bool,
    json: bool,
) -> Result<()> {
    let manifest = UpdateManifest::read(&manifest_path)
        .map_err(|error| anyhow::anyhow!("读取清单失败：{error}"))?;
    let public = read_key32(&pubkey)?;
    let os = os.unwrap_or_else(host_os);
    let arch = arch.unwrap_or_else(host_arch);
    let artifact = manifest
        .select(&os, &arch, kind.as_deref())
        .ok_or_else(|| anyhow::anyhow!("清单里没有 {os}/{arch} 的产物"))?
        .clone();

    let target = match target {
        Some(path) => path,
        None => std::env::current_exe().context("无法确定当前可执行文件")?,
    };
    // `apply` 只会把产物**整文件覆盖**到目标路径，因此只接受裸二进制。
    // 把 .deb / setup.exe 覆盖到 /usr/bin/mobihop 会得到一个损坏的可执行文件，
    // 这类产物必须交给系统包管理器或安装程序。
    if artifact.kind != "binary" {
        anyhow::bail!(
            "apply 只支持 kind=binary 的裸二进制产物，收到 kind={}；deb/setup-exe 请用 dpkg -i 或运行安装程序完成升级",
            artifact.kind
        );
    }
    let data_dir = super::resolve_data_dir(data_dir);
    let token = std::fs::read_to_string(data_dir.join(mhop_rpc::auth::TOKEN_FILE))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());

    let probe = || -> Result<(), String> { health_probe(&health_url, token.as_deref()) };
    // 落盘后重启服务，再探健康检查；启动时间由 `apply_update_with` 的重试兜住。
    let restart = || -> Result<(), String> {
        if restart_service {
            restart_system_service().map_err(|error| error.to_string())
        } else {
            Ok(())
        }
    };
    let result = update::apply_update_with(
        &ApplyOptions {
            manifest: &manifest,
            public_key: public,
            artifact: &artifact,
            artifact_path: &artifact_path,
            target: &target,
        },
        restart,
        probe,
    );

    match result {
        Ok(report) => {
            record_history(
                &data_dir,
                &manifest.version,
                report.previous.as_deref(),
                "ok",
                "",
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "result": "ok",
                        "version": report.version,
                        "previous": report.previous.map(|p| p.display().to_string()),
                        "health": report.health,
                    }))?
                );
            } else {
                println!("升级完成：{}", report.version);
                println!("  {}", report.health);
                if let Some(previous) = report.previous {
                    println!(
                        "  上一版已备份：{}（可用 update rollback 手工回退）",
                        previous.display()
                    );
                }
            }
            Ok(())
        }
        Err(error) => {
            let (rolled_back, detail) = match &error {
                UpdateError::HealthFailed {
                    rolled_back,
                    detail,
                } => (*rolled_back, detail.clone()),
                other => (false, other.to_string()),
            };
            record_history(
                &data_dir,
                &manifest.version,
                Some(&update::previous_path(&target)),
                if rolled_back { "rolled-back" } else { "failed" },
                &detail,
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "result": if rolled_back { "rolled-back" } else { "failed" },
                        "error": error.to_string(),
                    }))?
                );
            }
            bail!("{error}");
        }
    }
}

/// 健康检查目标（解析后的连接地址、Host 头与请求路径）。
#[derive(Debug, PartialEq, Eq)]
struct HealthTarget {
    addr: String,
    host_header: String,
    path: String,
}

/// 解析并校验健康检查 URL：只允许明文 http + 本机回环（IPv4 / localhost / `[::1]`）。
fn parse_health_target(url: &str) -> Result<HealthTarget, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("只支持 http:// 健康检查地址：{url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if path.contains(['\r', '\n']) {
        return Err("健康检查地址路径不允许含换行".to_string());
    }
    if authority.is_empty() {
        return Err("健康检查地址缺少主机名".to_string());
    }
    let (host, port): (&str, Option<&str>) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| format!("健康检查地址方括号不匹配：{authority}"))?;
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else {
            return Err(format!("健康检查地址端口格式非法：{authority}"));
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || port.is_empty() || host.contains(':') {
            return Err(format!("健康检查地址格式非法：{authority}"));
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    let host_ok = host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost");
    if !host_ok {
        return Err(format!("健康检查只允许本机回环地址，收到 {host}"));
    }
    let has_port = port.is_some();
    let port = match port {
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("健康检查端口非法：{port}"))?,
        None => 80,
    };
    let host = host.to_ascii_lowercase();
    let (addr, host_header) = if host.contains(':') {
        (
            format!("[{host}]:{port}"),
            if has_port {
                format!("[{host}]:{port}")
            } else {
                format!("[{host}]")
            },
        )
    } else {
        (format!("{host}:{port}"), format!("{host}:{port}"))
    };
    Ok(HealthTarget {
        addr,
        host_header,
        path: path.to_string(),
    })
}

/// 健康检查：本机回环 `http://`（带 Bearer Token），期望 2xx。
///
/// 只支持明文 http + 回环主机：升级探测是本机内部动作，不需要也不应该走 TLS 或代理。
fn health_probe(url: &str, token: Option<&str>) -> Result<(), String> {
    let target = parse_health_target(url)?;
    if let Some(value) = token {
        if value.contains(['\r', '\n']) {
            return Err("健康检查 Bearer Token 不允许含换行".to_string());
        }
    }
    let mut stream = TcpStream::connect(&target.addr)
        .map_err(|error| format!("连接 {} 失败：{error}", target.addr))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| format!("设置超时失败：{error}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| format!("设置超时失败：{error}"))?;

    let auth = token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{auth}Connection: close\r\n\r\n",
        target.path, target.host_header
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("发送健康检查请求失败：{error}"))?;

    // 读到第一行（状态行）即可，避免把整个响应体拉下来；TCP 可能把状态行拆成多包，这里循环读到换行。
    let mut raw = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while raw.len() < 512 {
        let want = (512 - raw.len()).min(chunk.len());
        let read = stream
            .read(&mut chunk[..want])
            .map_err(|error| format!("读取健康检查响应失败：{error}"))?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.contains(&b'\n') {
            break;
        }
    }
    let response = String::from_utf8_lossy(&raw);
    let status_line = response.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("无法解析健康检查响应：{status_line}"))?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("健康检查返回 HTTP {status}（{status_line}）"))
    }
}

/// 解析 `sc query` 输出里的服务状态码（1=STOPPED … 4=RUNNING；兼容中英文系统）。
#[cfg(any(windows, test))]
fn parse_sc_state(output: &str) -> Option<u32> {
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("STATE") || trimmed.starts_with("状态") {
            let after_colon = trimmed
                .split_once(':')
                .map(|(_, value)| value)
                .unwrap_or("");
            if let Some(code) = after_colon
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<u32>().ok())
            {
                return Some(code);
            }
        }
    }
    None
}

/// 重启系统服务（升级后让健康检查跑到新二进制上）。
///
/// Windows 用系统目录下的 `sc.exe`（需要管理员；失败如实返回），Linux 用
/// `systemctl restart mobihop`，macOS 用 launchctl。
fn restart_system_service() -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::time::Instant;
        // CREATE_NO_WINDOW：不弹控制台（安装/升级路径不允许出现前台终端）。
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // 用绝对路径，避免 PATH 里的同名 `sc`（例如 Git/MSYS 工具）截走系统命令。
        let sc_exe = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32")
            .join("sc.exe");
        let run_sc = |args: &[&str]| -> Result<std::process::Output> {
            std::process::Command::new(&sc_exe)
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .with_context(|| format!("执行 sc.exe {} 失败", args.join(" ")))
        };
        let stop_ok = run_sc(&["stop", "MobiHop"])
            .map(|out| out.status.success())
            .unwrap_or(false);
        if stop_ok {
            // 等服务真正进入 STOPPED，避免 STOP_PENDING 期间 sc start 直接失败（1056/1062）。
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let out = run_sc(&["query", "MobiHop"])?;
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if !out.status.success() {
                    bail!(
                        "sc query MobiHop 失败（服务未安装或需要管理员权限）：{}",
                        text.trim()
                    );
                }
                if parse_sc_state(&text) == Some(1) || Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        let mut last_error = String::new();
        for attempt in 0..8 {
            let out = run_sc(&["start", "MobiHop"])?;
            if out.status.success() {
                return Ok(());
            }
            last_error = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .trim()
            .to_string();
            std::thread::sleep(Duration::from_millis(if attempt < 4 { 300 } else { 600 }));
        }
        bail!("sc start MobiHop 失败（需要管理员权限或服务未安装）：{last_error}")
    }
    #[cfg(target_os = "macos")]
    {
        mobihop_node::service::control("restart").context("重启 LaunchDaemon 失败（需要 root）")?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let status = std::process::Command::new("systemctl")
            .args(["restart", "mobihop"])
            .status()
            .context("执行 systemctl restart mobihop 失败")?;
        if !status.success() {
            bail!("systemctl restart mobihop 返回失败（需要 root）");
        }
        Ok(())
    }
}

/// 追加一条升级历史（只记版本与结果，不含密钥/Token）。
fn record_history(
    data_dir: &Path,
    version: &str,
    previous: Option<&Path>,
    result: &str,
    detail: &str,
) {
    let line = serde_json::json!({
        "atMs": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
        "version": version,
        "previous": previous.map(|p| p.display().to_string()),
        "result": result,
        "detail": detail,
    });
    let path = data_dir.join("update-history.jsonl");
    let _ = std::fs::create_dir_all(data_dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// 读取 32 字节密钥：直接十六进制，或 `@文件`（文件内含十六进制）。
fn read_key32(value: &str) -> Result<[u8; 32]> {
    let text = if let Some(path) = value.strip_prefix('@') {
        std::fs::read_to_string(path).with_context(|| format!("读取密钥文件 {path}"))?
    } else {
        value.to_string()
    };
    let bytes = update::hex_decode(&text).map_err(|error| anyhow::anyhow!("{error}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("需要 32 字节（64 个十六进制字符）"))
}

/// 当前系统名（与清单里的 `os` 对齐）。
fn host_os() -> String {
    if cfg!(windows) {
        "windows".into()
    } else if cfg!(target_os = "macos") {
        "macos".into()
    } else {
        "linux".into()
    }
}

/// 当前架构名（与清单里的 `arch` 对齐）。
fn host_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64".into(),
        "aarch64" => "aarch64".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mobihop-update-{label}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn artifact_with_url(url: &str, sha256: String, size: u64) -> UpdateArtifact {
        UpdateArtifact {
            os: "windows".into(),
            arch: "x86_64".into(),
            kind: "binary".into(),
            url: url.into(),
            sha256,
            size,
        }
    }

    #[test]
    fn health_target_accepts_loopback_and_rejects_remote() {
        let t = parse_health_target("http://127.0.0.1:19900/api/v1/status").unwrap();
        assert_eq!(t.addr, "127.0.0.1:19900");
        assert_eq!(t.host_header, "127.0.0.1:19900");
        assert_eq!(t.path, "/api/v1/status");

        let t = parse_health_target("http://LOCALHOST/status").unwrap();
        assert_eq!(t.addr, "localhost:80");
        assert_eq!(t.path, "/status");

        let t = parse_health_target("http://[::1]:19900/api/v1/status").unwrap();
        assert_eq!(t.addr, "[::1]:19900");
        assert_eq!(t.host_header, "[::1]:19900");

        let t = parse_health_target("http://[::1]/api/v1/status").unwrap();
        assert_eq!(t.addr, "[::1]:80");
        assert_eq!(t.host_header, "[::1]");

        for bad in [
            "https://127.0.0.1:19900/api",
            "http://example.com:19900/api",
            "http://127.0.0.1.evil.com/api",
            "http://127.0.0.1:notaport/api",
            "http://[::1/api",
            "http://[fe80::1]:80/api",
            "http:///api",
            "http://127.0.0.1:19900/bad\r\nX: y",
        ] {
            assert!(parse_health_target(bad).is_err(), "应当拒绝：{bad}");
        }
    }

    #[test]
    fn health_probe_handles_split_status_line_and_non_2xx() {
        use std::io::{Read as _, Write as _};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            stream.write_all(b"HTTP/1.1 ").unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(40));
            stream
                .write_all(b"200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
        });
        let url = format!("http://{addr}/api/v1/status");
        assert!(health_probe(&url, Some("token")).is_ok());
        handle.join().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let url = format!("http://{addr}/api/v1/status");
        let error = health_probe(&url, None).unwrap_err();
        assert!(error.contains("HTTP 503"), "错误应含状态码：{error}");
        handle.join().unwrap();
    }

    #[test]
    fn parse_sc_state_handles_english_and_chinese() {
        let english = "SERVICE_NAME: MobiHop\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : 4  RUNNING\n";
        assert_eq!(parse_sc_state(english), Some(4));
        assert_eq!(parse_sc_state("状态                : 1  已停止\n"), Some(1));
        assert_eq!(parse_sc_state("SERVICE_NAME: MobiHop\n"), None);
    }

    #[test]
    fn artifact_file_name_rejects_traversal_and_accepts_basename() {
        assert_eq!(
            artifact_file_name("https://example.com/dist/app.bin").unwrap(),
            "app.bin"
        );
        assert_eq!(artifact_file_name("app.bin").unwrap(), "app.bin");
        for bad in ["", "a/..", "dir/", "C:evil.bin", "dir\\evil.bin"] {
            assert!(artifact_file_name(bad).is_err(), "应当拒绝：{bad}");
        }
    }

    #[test]
    fn check_artifacts_detects_missing_and_tampered_files() {
        let dir = temp_dir("artifacts");
        let file = dir.join("app.bin");
        std::fs::write(&file, b"hello").unwrap();
        let (sha, size) = update::sha256_file(&file).unwrap();
        let manifest = UpdateManifest::new("MobiHop", "1.0.0", "stable").with_artifact(
            artifact_with_url("https://example.com/dist/app.bin", sha, size),
        );

        let (checked, failures) = check_artifacts_in_dir(&manifest, &dir);
        assert_eq!(checked.len(), 1);
        assert!(checked[0].1, "完整产物应通过");
        assert!(failures.is_empty());

        std::fs::write(&file, b"tampered").unwrap();
        let (checked, failures) = check_artifacts_in_dir(&manifest, &dir);
        assert!(!checked[0].1);
        assert_eq!(failures.len(), 1);

        std::fs::remove_file(&file).unwrap();
        let (checked, failures) = check_artifacts_in_dir(&manifest, &dir);
        assert!(!checked[0].1);
        assert_eq!(checked[0].2, "产物缺失");
        assert_eq!(failures.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_fails_when_artifact_missing_but_passes_when_present() {
        let dir = temp_dir("verify");
        let key = IdentityKey::from_bytes(&[7u8; 32]);
        let src = dir.join("app.bin");
        std::fs::write(&src, b"binary-bytes").unwrap();
        let (sha, size) = update::sha256_file(&src).unwrap();
        let mut manifest = UpdateManifest::new("MobiHop", "1.0.0", "stable").with_artifact(
            artifact_with_url("https://example.com/dist/app.bin", sha, size),
        );
        manifest.sign(&key).unwrap();
        let manifest_path = dir.join("update.json");
        std::fs::write(&manifest_path, manifest.to_pretty_json().unwrap()).unwrap();
        let pubkey = update::hex_encode(&key.public().to_bytes());
        let artifacts_dir = dir.join("artifacts");
        std::fs::create_dir_all(&artifacts_dir).unwrap();
        std::fs::copy(&src, artifacts_dir.join("app.bin")).unwrap();

        assert!(run_verify(
            manifest_path.clone(),
            pubkey.clone(),
            Some(artifacts_dir.clone()),
            true
        )
        .is_ok());

        std::fs::remove_file(artifacts_dir.join("app.bin")).unwrap();
        let error = run_verify(manifest_path, pubkey, Some(artifacts_dir), false).unwrap_err();
        assert!(
            error.to_string().contains("产物缺失"),
            "缺产物必须失败：{error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_os_matches_platform() {
        #[cfg(windows)]
        assert_eq!(host_os(), "windows");
        #[cfg(target_os = "macos")]
        assert_eq!(host_os(), "macos");
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(host_os(), "linux");
    }
}
