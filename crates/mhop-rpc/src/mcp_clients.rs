//! H-9 + Phase R-1：MCP 客户端**自动发现 + 一键注入**（赋能「智能体协同」）。
//!
//! 现状升级（Phase R-1）：
//! 在原有 4 个 IDE 客户端（Claude Code / Cursor / Windsurf / Cline）基础上，
//! 与 `mobihop-host` 本机 Harness 识别中心共享客户端目录，新增主流 CLI Harness：
//! - **OpenCode**：`~/.config/opencode/opencode.json`（`mcp.mobihop`，`type: "local"`，`command: [...]`）
//! - **OpenAI Codex CLI**：`~/.codex/config.toml`（TOML `[mcp_servers.mobihop]`，无损 `toml_edit` 保注释）
//! - **Gemini CLI**：`~/.gemini/settings.json`（`mcpServers.mobihop`）
//! - **Qwen Code**：`~/.qwen/settings.json`（`mcpServers.mobihop`）
//!
//! 信任边界：
//! - 必须显式 `confirm`；只增改 MobiHop 自己的条目，其余配置与注释原样保留；
//! - 写盘前先备份，原子替换；文件不存在或格式非法时**拒绝**（绝不覆盖用户配置）；
//! - 路径只来自本模块的**固定白名单**（不接受请求里传路径，避免任意文件写入）；
//! - 响应里回显解析到的家目录，且优先采用 `HostConfig.session_env`（应对 Windows 服务账户）。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 进程内串行化 MCP 配置读-改-写（防止两个并发 HTTP 请求同时改同一配置文件互相覆盖）。
static MCP_WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// 临时文件与备份文件唯一序号（跨多次调用不重用，避免覆盖历史备份或并发写同一 tmp）。
static MCP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_write_seq() -> u64 {
    MCP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// 同目录唯一临时文件写入 + fsync + 原子 rename（失败时清理临时文件）。
fn atomic_replace_file(path: &Path, content: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mcp-config".to_string());
    let seq = next_write_seq();
    let tmp = path.with_file_name(format!(
        ".{file_name}.mobihop-tmp-{}-{seq}",
        std::process::id()
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子替换配置失败（{}）：{error}", path.display()));
    }
    Ok(())
}

/// 写唯一备份文件（`create_new` 独占创建，绝不覆盖既有历史备份）。
fn write_unique_backup(path: &Path, ext: &str, text: &str) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let seq = next_write_seq();
    let backup_path =
        path.with_extension(format!("mobihop-bak-{}-{seq}.{ext}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup_path)
        .map_err(|e| format!("创建备份文件失败（{}）：{e}", backup_path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("写备份失败（{}）：{e}", backup_path.display()))?;
    Ok(backup_path)
}

/// 客户端配置文件格式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientConfigFormat {
    /// 标准 JSON `mcpServers.<name>`（Claude Code / Cursor / Windsurf / Gemini CLI / Qwen Code / Cline）。
    JsonMcpServers,
    /// OpenCode JSON `mcp.<name>`（`type: "local"`, `command: [bin, ...args]`, `enabled: true`）。
    JsonOpencodeMcp,
    /// Codex CLI TOML `[mcp_servers.<name>]`（`command = "..."`, `args = [...]`）。
    TomlMcpServers,
}

impl ClientConfigFormat {
    /// 用于 `/api/v1/agent/mcp-config` 响应的 `format` 字段（`"json"` / `"toml"`）。
    pub fn snippet_format(self) -> &'static str {
        match self {
            Self::JsonMcpServers | Self::JsonOpencodeMcp => "json",
            Self::TomlMcpServers => "toml",
        }
    }
}

/// 一个受支持的 MCP 客户端。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientTarget {
    pub id: &'static str,
    pub label: &'static str,
    /// 相对家目录的路径段。
    pub relative_path: &'static [&'static str],
    /// 是否支持一键注入（路径不确定的客户端只做发现）。
    pub injectable: bool,
    /// 配置文件格式。
    pub config_format: ClientConfigFormat,
    pub note: Option<&'static str>,
}

/// 受支持的客户端（路径取各客户端的**用户级**配置；项目级配置仍需手动粘贴）。
pub fn targets() -> Vec<ClientTarget> {
    vec![
        ClientTarget {
            id: "claude-code",
            label: "Claude Code",
            relative_path: &[".claude.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: Some("用户级配置；项目级 .mcp.json 仍需手动粘贴"),
        },
        ClientTarget {
            id: "cursor",
            label: "Cursor / Cursor Agent CLI",
            relative_path: &[".cursor", "mcp.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: Some(
                "用户级配置（与 Cursor Agent CLI 共用）；项目级 .cursor/mcp.json 仍需手动粘贴",
            ),
        },
        ClientTarget {
            id: "windsurf",
            label: "Windsurf",
            relative_path: &[".codeium", "windsurf", "mcp_config.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: None,
        },
        ClientTarget {
            id: "cline",
            label: "Cline",
            relative_path: &[],
            injectable: false,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: Some("配置路径随 VS Code 插件目录与 profile 变化，只做提示，请手动粘贴片段"),
        },
        ClientTarget {
            id: "opencode",
            label: "OpenCode",
            relative_path: &[".config", "opencode", "opencode.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonOpencodeMcp,
            note: Some("用户级配置（mcp.mobihop）；若使用 opencode.jsonc 请手动粘贴片段"),
        },
        ClientTarget {
            id: "codex",
            label: "OpenAI Codex CLI",
            relative_path: &[".codex", "config.toml"],
            injectable: true,
            config_format: ClientConfigFormat::TomlMcpServers,
            note: Some("用户级 TOML 配置（[mcp_servers.mobihop]），无损保留原有注释"),
        },
        ClientTarget {
            id: "gemini-cli",
            label: "Gemini CLI",
            relative_path: &[".gemini", "settings.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: Some("用户级配置；项目级 .gemini/settings.json 仍需手动粘贴"),
        },
        ClientTarget {
            id: "qwen-code",
            label: "Qwen Code",
            relative_path: &[".qwen", "settings.json"],
            injectable: true,
            config_format: ClientConfigFormat::JsonMcpServers,
            note: Some("用户级配置；项目级 .qwen/settings.json 仍需手动粘贴"),
        },
    ]
}

/// 按 id 查找受支持的客户端。
pub fn find_target(id: &str) -> Option<ClientTarget> {
    targets().into_iter().find(|t| t.id == id)
}

/// 发现结果。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedClient {
    pub id: &'static str,
    pub label: &'static str,
    /// 解析到的绝对路径（不可注入的客户端为 `null`）。
    pub path: Option<String>,
    pub exists: bool,
    /// 已存在 `mobihop` 条目。
    pub configured: bool,
    pub injectable: bool,
    pub config_format: ClientConfigFormat,
    pub note: Option<&'static str>,
    /// 读取 / 解析失败时的原因（不静默）。
    pub error: Option<String>,
}

/// 注入结果。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InjectOutcome {
    /// `created` / `updated` / `unchanged`。
    pub outcome: String,
    pub path: String,
    pub backup: Option<String>,
}

/// 解析家目录（`HOME` 优先，其次 `USERPROFILE`）。
pub fn resolve_home() -> Option<PathBuf> {
    resolve_home_with_override(None)
}

/// 解析家目录：优先显式覆盖（如 `HostConfig.session_env` 中的 `agent_home`），其次环境变量。
pub fn resolve_home_with_override(override_home: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = override_home {
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(key) {
            if !value.is_empty() {
                return Some(PathBuf::from(value));
            }
        }
    }
    None
}

fn target_path(home: &Path, target: &ClientTarget) -> Option<PathBuf> {
    if target.relative_path.is_empty() {
        return None;
    }
    let mut path = home.to_path_buf();
    for segment in target.relative_path {
        path.push(segment);
    }
    Some(path)
}

/// 为指定客户端渲染可直接复制粘贴的配置片段（格式与一键注入完全同源）。
pub fn render_snippet(
    client_id: &str,
    command: &str,
    args: &[String],
) -> Result<(String, &'static str), String> {
    let target = find_target(client_id).ok_or_else(|| format!("未知客户端: {client_id}"))?;
    match target.config_format {
        ClientConfigFormat::JsonMcpServers => {
            let value = serde_json::json!({
                "mcpServers": {
                    "mobihop": {
                        "command": command,
                        "args": args,
                    }
                }
            });
            let mut text = serde_json::to_string_pretty(&value)
                .map_err(|e| format!("序列化 JSON 片段失败: {e}"))?;
            text.push('\n');
            Ok((text, target.config_format.snippet_format()))
        }
        ClientConfigFormat::JsonOpencodeMcp => {
            let mut full_cmd = Vec::with_capacity(1 + args.len());
            full_cmd.push(command.to_string());
            full_cmd.extend(args.iter().cloned());
            let value = serde_json::json!({
                "mcp": {
                    "mobihop": {
                        "type": "local",
                        "command": full_cmd,
                        "enabled": true,
                    }
                }
            });
            let mut text = serde_json::to_string_pretty(&value)
                .map_err(|e| format!("序列化 OpenCode 片段失败: {e}"))?;
            text.push('\n');
            Ok((text, target.config_format.snippet_format()))
        }
        ClientConfigFormat::TomlMcpServers => {
            let mut doc = toml_edit::DocumentMut::new();
            let mut mcp_servers = toml_edit::Table::new();
            mcp_servers.set_implicit(true);
            let mut entry = toml_edit::Table::new();
            entry["command"] = toml_edit::value(command);
            let mut toml_args = toml_edit::Array::new();
            for arg in args {
                toml_args.push(arg.as_str());
            }
            entry["args"] = toml_edit::value(toml_args);
            mcp_servers.insert("mobihop", toml_edit::Item::Table(entry));
            doc.insert("mcp_servers", toml_edit::Item::Table(mcp_servers));
            let mut text = doc.to_string();
            if !text.ends_with('\n') {
                text.push('\n');
            }
            Ok((text, target.config_format.snippet_format()))
        }
    }
}

/// 读取客户端配置文件是否已有 `mobihop` 条目（文件解析失败如实返回错误）。
fn read_entry(path: &Path, format: ClientConfigFormat) -> Result<bool, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    match format {
        ClientConfigFormat::JsonMcpServers => {
            let root: Value =
                serde_json::from_str(&text).map_err(|e| format!("不是合法 JSON：{e}"))?;
            let Some(object) = root.as_object() else {
                return Err("配置根节点不是 JSON 对象".into());
            };
            Ok(object
                .get("mcpServers")
                .and_then(|servers| servers.get("mobihop"))
                .is_some())
        }
        ClientConfigFormat::JsonOpencodeMcp => {
            let root: Value =
                serde_json::from_str(&text).map_err(|e| format!("不是合法 JSON：{e}"))?;
            let Some(object) = root.as_object() else {
                return Err("配置根节点不是 JSON 对象".into());
            };
            Ok(object
                .get("mcp")
                .and_then(|servers| servers.get("mobihop"))
                .is_some())
        }
        ClientConfigFormat::TomlMcpServers => {
            let doc: toml_edit::DocumentMut =
                text.parse().map_err(|e| format!("不是合法 TOML：{e}"))?;
            Ok(doc
                .get("mcp_servers")
                .and_then(|t| t.as_table())
                .and_then(|t| t.get("mobihop"))
                .is_some())
        }
    }
}

/// 发现本机已安装 / 已配置的 MCP 客户端。
pub fn detect(home: &Path) -> Vec<DetectedClient> {
    targets()
        .into_iter()
        .map(|target| {
            let Some(path) = target_path(home, &target) else {
                return DetectedClient {
                    id: target.id,
                    label: target.label,
                    path: None,
                    exists: false,
                    configured: false,
                    injectable: false,
                    config_format: target.config_format,
                    note: target.note,
                    error: None,
                };
            };
            let exists = path.is_file();
            let (configured, error) = if exists {
                match read_entry(&path, target.config_format) {
                    Ok(found) => (found, None),
                    Err(reason) => (false, Some(reason)),
                }
            } else {
                (false, None)
            };
            DetectedClient {
                id: target.id,
                label: target.label,
                path: Some(path.display().to_string()),
                exists,
                configured,
                injectable: target.injectable,
                config_format: target.config_format,
                note: target.note,
                error,
            }
        })
        .collect()
}

/// 注入 `mobihop` MCP 条目（只改这一个条目；写前备份；原子替换）。
///
/// `entry` 为标准 `{ "command": "mobihop", "args": [...] }`，本函数按目标客户端的
/// `config_format` 自动适配为标准 `mcpServers`、OpenCode `mcp` 或 Codex TOML `mcp_servers`。
pub fn inject(home: &Path, client_id: &str, entry: &Value) -> Result<InjectOutcome, String> {
    let target = find_target(client_id).ok_or_else(|| format!("未知客户端：{client_id}"))?;
    if !target.injectable {
        return Err(format!(
            "{} 的配置路径不固定，不支持一键注入，请手动粘贴片段",
            target.label
        ));
    }
    let _lock = MCP_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = target_path(home, &target).ok_or_else(|| "客户端路径为空".to_string())?;
    if !path.is_file() {
        // 首次注入：客户端尚未生成用户级 profile 时创建最小合法配置文件（仅新建，不覆盖）。
        // 使用 create_new 防 TOCTOU 覆盖其它进程刚写入的配置。
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建配置目录失败：{}：{e}", parent.display()))?;
        }
        let initial = match target.config_format {
            ClientConfigFormat::TomlMcpServers => "",
            ClientConfigFormat::JsonMcpServers | ClientConfigFormat::JsonOpencodeMcp => "{}\n",
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                use std::io::Write as _;
                file.write_all(initial.as_bytes())
                    .map_err(|e| format!("写入初始配置失败：{}：{e}", path.display()))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // 外部进程恰好同时创建了该文件：继续走下方读改写流程。
            }
            Err(error) => {
                return Err(format!("创建配置文件失败：{}：{error}", path.display()));
            }
        }
    }
    match target.config_format {
        ClientConfigFormat::JsonMcpServers => inject_json_key(&path, "mcpServers", entry),
        ClientConfigFormat::JsonOpencodeMcp => {
            let opencode_entry = to_opencode_entry(entry)?;
            inject_json_key(&path, "mcp", &opencode_entry)
        }
        ClientConfigFormat::TomlMcpServers => inject_codex_toml(&path, entry),
    }
}

/// 移除 `mobihop` MCP 条目（只删本模块自己的条目；写前备份；原子替换）。
pub fn remove(home: &Path, client_id: &str) -> Result<InjectOutcome, String> {
    let target = find_target(client_id).ok_or_else(|| format!("未知客户端：{client_id}"))?;
    if !target.injectable {
        return Err(format!(
            "{} 的配置路径不固定，不支持一键移除，请手动编辑",
            target.label
        ));
    }
    let _lock = MCP_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = target_path(home, &target).ok_or_else(|| "客户端路径为空".to_string())?;
    if !path.is_file() {
        return Ok(InjectOutcome {
            outcome: "unchanged".into(),
            path: path.display().to_string(),
            backup: None,
        });
    }
    match target.config_format {
        ClientConfigFormat::JsonMcpServers => remove_json_key(&path, "mcpServers"),
        ClientConfigFormat::JsonOpencodeMcp => remove_json_key(&path, "mcp"),
        ClientConfigFormat::TomlMcpServers => remove_codex_toml(&path),
    }
}

fn remove_json_key(path: &Path, container_key: &str) -> Result<InjectOutcome, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    let mut root: Value = serde_json::from_str(&text).map_err(|e| format!("不是合法 JSON：{e}"))?;
    let Some(object) = root.as_object_mut() else {
        return Err("配置根节点不是 JSON 对象，拒绝覆盖".into());
    };
    let removed = object
        .get_mut(container_key)
        .and_then(Value::as_object_mut)
        .is_some_and(|servers| servers.remove("mobihop").is_some());
    if !removed {
        return Ok(InjectOutcome {
            outcome: "unchanged".into(),
            path: path.display().to_string(),
            backup: None,
        });
    }
    let backup_path = write_unique_backup(path, "json", &text)?;
    let rendered = serde_json::to_string_pretty(&root).map_err(|e| format!("序列化失败：{e}"))?;
    atomic_replace_file(path, format!("{rendered}\n").as_bytes())?;
    Ok(InjectOutcome {
        outcome: "removed".into(),
        path: path.display().to_string(),
        backup: Some(backup_path.display().to_string()),
    })
}

fn remove_codex_toml(path: &Path) -> Result<InjectOutcome, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    let mut doc: toml_edit::DocumentMut =
        text.parse().map_err(|e| format!("不是合法 TOML：{e}"))?;
    let removed = doc
        .get_mut("mcp_servers")
        .and_then(toml_edit::Item::as_table_mut)
        .is_some_and(|servers| servers.remove("mobihop").is_some());
    if !removed {
        return Ok(InjectOutcome {
            outcome: "unchanged".into(),
            path: path.display().to_string(),
            backup: None,
        });
    }
    let backup_path = write_unique_backup(path, "toml", &text)?;
    let mut rendered = doc.to_string();
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    atomic_replace_file(path, rendered.as_bytes())?;
    Ok(InjectOutcome {
        outcome: "removed".into(),
        path: path.display().to_string(),
        backup: Some(backup_path.display().to_string()),
    })
}

fn to_opencode_entry(entry: &Value) -> Result<Value, String> {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "MCP 条目缺少 command".to_string())?;
    let mut full = vec![Value::String(command.to_string())];
    if let Some(args) = entry.get("args").and_then(Value::as_array) {
        full.extend(args.iter().cloned());
    }
    Ok(serde_json::json!({
        "type": "local",
        "command": full,
        "enabled": true,
    }))
}

fn inject_json_key(
    path: &Path,
    container_key: &str,
    entry: &Value,
) -> Result<InjectOutcome, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    let mut root: Value = serde_json::from_str(&text).map_err(|e| format!("不是合法 JSON：{e}"))?;
    let Some(object) = root.as_object_mut() else {
        return Err("配置根节点不是 JSON 对象，拒绝覆盖".into());
    };
    let servers = object
        .entry(container_key.to_string())
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(servers) = servers.as_object_mut() else {
        return Err(format!("{container_key} 不是 JSON 对象，拒绝覆盖"));
    };
    let outcome = match servers.get("mobihop") {
        Some(existing) if existing == entry => "unchanged",
        Some(_) => "updated",
        None => "created",
    };
    let mut backup = None;
    if outcome != "unchanged" {
        let backup_path = write_unique_backup(path, "json", &text)?;
        backup = Some(backup_path.display().to_string());
        servers.insert("mobihop".into(), entry.clone());
        let rendered =
            serde_json::to_string_pretty(&root).map_err(|e| format!("序列化失败：{e}"))?;
        atomic_replace_file(path, format!("{rendered}\n").as_bytes())?;
    }
    Ok(InjectOutcome {
        outcome: outcome.into(),
        path: path.display().to_string(),
        backup,
    })
}

fn inject_codex_toml(path: &Path, entry: &Value) -> Result<InjectOutcome, String> {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "MCP 条目缺少 command".to_string())?;
    let args: Vec<String> = entry
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let text = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    let mut doc: toml_edit::DocumentMut =
        text.parse().map_err(|e| format!("不是合法 TOML：{e}"))?;

    if !doc.contains_key("mcp_servers") {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        doc.insert("mcp_servers", toml_edit::Item::Table(table));
    }
    let Some(servers) = doc["mcp_servers"].as_table_mut() else {
        return Err("mcp_servers 不是 TOML 表，拒绝覆盖".into());
    };

    let outcome = match servers.get("mobihop") {
        Some(existing) if toml_entry_matches(existing, command, &args) => "unchanged",
        Some(_) => "updated",
        None => "created",
    };

    let mut backup = None;
    if outcome != "unchanged" {
        let backup_path = write_unique_backup(path, "toml", &text)?;
        backup = Some(backup_path.display().to_string());

        let mut mobihop_table = toml_edit::Table::new();
        mobihop_table["command"] = toml_edit::value(command);
        let mut arr = toml_edit::Array::new();
        for arg in &args {
            arr.push(arg.as_str());
        }
        mobihop_table["args"] = toml_edit::value(arr);
        servers.insert("mobihop", toml_edit::Item::Table(mobihop_table));

        let mut rendered = doc.to_string();
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        atomic_replace_file(path, rendered.as_bytes())?;
    }

    Ok(InjectOutcome {
        outcome: outcome.into(),
        path: path.display().to_string(),
        backup,
    })
}

fn toml_entry_matches(item: &toml_edit::Item, command: &str, args: &[String]) -> bool {
    let Some(table) = item.as_table() else {
        return false;
    };
    let cmd_ok = table
        .get("command")
        .and_then(|v| v.as_str())
        .is_some_and(|c| c == command);
    if !cmd_ok {
        return false;
    }
    let existing_args: Vec<&str> = table
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    existing_args.len() == args.len()
        && existing_args
            .iter()
            .zip(args.iter())
            .all(|(a, b)| *a == b.as_str())
}

/// `POST /api/v1/agent/mcp-clients/{client}/inject` 请求。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InjectRequest {
    /// 写用户配置文件必须显式确认。
    #[serde(default)]
    pub confirm: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Value {
        serde_json::json!({ "command": "mobihop", "args": ["mcp-bridge", "--config", "/tmp/node.toml"] })
    }

    #[test]
    fn detect_reports_missing_files_without_guessing() {
        let dir = tempfile::tempdir().unwrap();
        let found = detect(dir.path());
        assert_eq!(found.len(), 8);
        for client in &found {
            assert!(!client.exists, "{} 不应被报成存在", client.id);
            assert!(!client.configured);
        }
        let cline = found.iter().find(|c| c.id == "cline").unwrap();
        assert!(!cline.injectable, "Cline 路径不固定，不得声称可注入");
        assert!(cline.path.is_none());
    }

    #[test]
    fn inject_creates_backup_and_only_touches_our_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".claude.json");
        std::fs::write(
            &path,
            r#"{"otherKey":{"keep":true},"mcpServers":{"other":{"command":"x"}}}"#,
        )
        .unwrap();
        let outcome = inject(dir.path(), "claude-code", &entry()).unwrap();
        assert_eq!(outcome.outcome, "created");
        assert!(outcome.backup.is_some(), "写盘前必须备份");
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["otherKey"]["keep"], true, "其它键必须原样保留");
        assert_eq!(after["mcpServers"]["other"]["command"], "x");
        assert_eq!(after["mcpServers"]["mobihop"]["command"], "mobihop");

        // 再注入一次：内容相同 ⇒ unchanged，且不再写备份。
        let again = inject(dir.path(), "claude-code", &entry()).unwrap();
        assert_eq!(again.outcome, "unchanged");
        assert!(again.backup.is_none());
    }

    #[test]
    fn inject_opencode_uses_mcp_local_command_array() {
        let dir = tempfile::tempdir().unwrap();
        let opencode_dir = dir.path().join(".config").join("opencode");
        std::fs::create_dir_all(&opencode_dir).unwrap();
        let path = opencode_dir.join("opencode.json");
        std::fs::write(
            &path,
            r#"{"theme":"dark","mcp":{"other":{"type":"local","command":["x"]}}}"#,
        )
        .unwrap();

        let outcome = inject(dir.path(), "opencode", &entry()).unwrap();
        assert_eq!(outcome.outcome, "created");
        assert!(outcome.backup.is_some());
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["theme"], "dark");
        assert_eq!(after["mcp"]["other"]["type"], "local");
        assert_eq!(after["mcp"]["mobihop"]["type"], "local");
        assert_eq!(after["mcp"]["mobihop"]["enabled"], true);
        assert_eq!(
            after["mcp"]["mobihop"]["command"],
            serde_json::json!(["mobihop", "mcp-bridge", "--config", "/tmp/node.toml"])
        );

        let detected = detect(dir.path());
        let oc = detected.iter().find(|c| c.id == "opencode").unwrap();
        assert!(oc.exists && oc.configured);

        let again = inject(dir.path(), "opencode", &entry()).unwrap();
        assert_eq!(again.outcome, "unchanged");
    }

    #[test]
    fn inject_codex_toml_preserves_comments_and_other_tables() {
        let dir = tempfile::tempdir().unwrap();
        let codex_dir = dir.path().join(".codex");
        std::fs::create_dir_all(&codex_dir).unwrap();
        let path = codex_dir.join("config.toml");
        std::fs::write(
            &path,
            "# user comment must survive\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"uvx\"\nargs = [\"demo\"]\n",
        )
        .unwrap();

        let outcome = inject(dir.path(), "codex", &entry()).unwrap();
        assert_eq!(outcome.outcome, "created");
        assert!(outcome.backup.is_some());
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("# user comment must survive"), "{after}");
        assert!(after.contains("model = \"o3\""), "{after}");
        assert!(after.contains("[mcp_servers.other]"), "{after}");
        assert!(after.contains("[mcp_servers.mobihop]"), "{after}");
        assert!(after.contains("command = \"mobihop\""), "{after}");

        let detected = detect(dir.path());
        let codex = detected.iter().find(|c| c.id == "codex").unwrap();
        assert!(codex.exists && codex.configured);

        // 幂等再注入 ⇒ unchanged。
        let again = inject(dir.path(), "codex", &entry()).unwrap();
        assert_eq!(again.outcome, "unchanged");
        assert!(again.backup.is_none());
    }

    #[test]
    fn inject_gemini_and_qwen_use_standard_mcp_servers() {
        let dir = tempfile::tempdir().unwrap();
        for (client, subdir) in [("gemini-cli", ".gemini"), ("qwen-code", ".qwen")] {
            let folder = dir.path().join(subdir);
            std::fs::create_dir_all(&folder).unwrap();
            let path = folder.join("settings.json");
            std::fs::write(&path, r#"{"theme":"Dracula"}"#).unwrap();

            let outcome = inject(dir.path(), client, &entry()).unwrap();
            assert_eq!(outcome.outcome, "created");
            let after: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(after["theme"], "Dracula");
            assert_eq!(after["mcpServers"]["mobihop"]["command"], "mobihop");
        }
    }

    #[test]
    fn render_snippet_supports_json_opencode_and_codex_toml() {
        let args = vec![
            "mcp-bridge".into(),
            "--config".into(),
            "C:/mock/node.toml".into(),
        ];
        let (oc_cfg, oc_fmt) = render_snippet("opencode", "mobihop", &args).unwrap();
        assert_eq!(oc_fmt, "json");
        let parsed: Value = serde_json::from_str(&oc_cfg).unwrap();
        assert_eq!(parsed["mcp"]["mobihop"]["type"], "local");
        assert_eq!(parsed["mcp"]["mobihop"]["command"][0], "mobihop");

        let (codex_cfg, codex_fmt) = render_snippet("codex", "mobihop", &args).unwrap();
        assert_eq!(codex_fmt, "toml");
        let parsed: toml_edit::DocumentMut = codex_cfg.parse().unwrap();
        assert_eq!(
            parsed["mcp_servers"]["mobihop"]["command"].as_str(),
            Some("mobihop")
        );
    }

    #[test]
    fn inject_updates_when_entry_differs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".claude.json");
        std::fs::write(&path, r#"{"mcpServers":{"mobihop":{"command":"old"}}}"#).unwrap();
        let outcome = inject(dir.path(), "claude-code", &entry()).unwrap();
        assert_eq!(outcome.outcome, "updated");
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["mcpServers"]["mobihop"]["command"], "mobihop");
    }

    #[test]
    fn inject_refuses_broken_json_and_creates_missing_profile() {
        let dir = tempfile::tempdir().unwrap();
        // 首次注入：profile 不存在时创建最小合法文件并写入 mobihop 条目。
        let outcome = inject(dir.path(), "claude-code", &entry()).unwrap();
        assert_eq!(outcome.outcome, "created");
        let created: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join(".claude.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(created["mcpServers"]["mobihop"]["command"], "mobihop");
        // 非法 JSON ⇒ 拒绝覆盖。
        let path = dir.path().join(".claude.json");
        std::fs::write(&path, "{ not json").unwrap();
        let err = inject(dir.path(), "claude-code", &entry()).unwrap_err();
        assert!(err.contains("不是合法 JSON"), "{err}");
        // 根节点不是对象 ⇒ 拒绝。
        std::fs::write(&path, "[1,2,3]").unwrap();
        let err = inject(dir.path(), "claude-code", &entry()).unwrap_err();
        assert!(err.contains("不是 JSON 对象"), "{err}");
    }

    #[test]
    fn inject_rejects_unknown_and_non_injectable_clients() {
        let dir = tempfile::tempdir().unwrap();
        assert!(inject(dir.path(), "nope", &entry())
            .unwrap_err()
            .contains("未知客户端"));
        assert!(inject(dir.path(), "cline", &entry())
            .unwrap_err()
            .contains("不支持一键注入"));
    }

    #[test]
    fn detect_reports_parse_errors_instead_of_hiding_them() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".claude.json"), "{ broken").unwrap();
        let found = detect(dir.path());
        let claude = found.iter().find(|c| c.id == "claude-code").unwrap();
        assert!(claude.exists);
        assert!(!claude.configured);
        assert!(claude.error.as_deref().unwrap().contains("不是合法 JSON"));
    }

    #[test]
    fn remove_only_deletes_our_entry_and_keeps_other_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".claude.json");
        std::fs::write(
            &path,
            r#"{"otherKey":{"keep":true},"mcpServers":{"other":{"command":"x"}}}"#,
        )
        .unwrap();
        inject(dir.path(), "claude-code", &entry()).unwrap();
        let outcome = remove(dir.path(), "claude-code").unwrap();
        assert_eq!(outcome.outcome, "removed");
        assert!(outcome.backup.is_some());
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["otherKey"]["keep"], true);
        assert_eq!(after["mcpServers"]["other"]["command"], "x");
        assert!(after["mcpServers"].get("mobihop").is_none());
        // 再次移除：unchanged，不再写备份。
        let again = remove(dir.path(), "claude-code").unwrap();
        assert_eq!(again.outcome, "unchanged");
        assert!(again.backup.is_none());
    }

    #[test]
    fn remove_codex_toml_preserves_comments_and_other_tables() {
        let dir = tempfile::tempdir().unwrap();
        let codex_dir = dir.path().join(".codex");
        std::fs::create_dir_all(&codex_dir).unwrap();
        let path = codex_dir.join("config.toml");
        std::fs::write(
            &path,
            "# user comment\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"uvx\"\n",
        )
        .unwrap();
        inject(dir.path(), "codex", &entry()).unwrap();
        let outcome = remove(dir.path(), "codex").unwrap();
        assert_eq!(outcome.outcome, "removed");
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("# user comment"), "{after}");
        assert!(after.contains("[mcp_servers.other]"), "{after}");
        assert!(!after.contains("mobihop"), "{after}");
    }
}
