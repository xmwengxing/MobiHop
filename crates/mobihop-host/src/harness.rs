//! Phase R-1：本机智能体（Harness）识别中心与持久化注册表。
//!
//! 职责：
//! 1. 为第一轮 8 款主流 Harness（OpenCode / DeepSeek Harness / Claude Code / Codex CLI /
//!    Gemini CLI / Pi / Qwen Code / Cursor Agent CLI）+ 通用 Shell / ACP 提供声明式画像
//!    （探测命令、TUI / WebUI 启动参数、常见 Web 端口、Cookie 隔离标记、MCP 协同关联）；
//! 2. 支持用户登记自定义 CLI Harness 与已运行的外部 WebUI（支持「回环隧道」与「网内直连」）；
//! 3. 持久化到 `<data_dir>/harnesses.json`（原子写盘），默认零信任（`ShareScope::LocalOnly`），
//!    用户显式切到 `MeshShared` 才会被组网内其他设备发现；
//! 4. 并发扫描本机可执行文件（同时兼容 Windows 服务账户下按 `agent_home` / `session_env`
//!    补查用户态安装目录）与本地回环 WebUI 端口，不伪造安装状态。

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use hyper::Uri;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::error::{now_ms, HostError, HostResult};
use crate::providers::{self, AgentCapabilities, ProviderInfo};
use crate::HostConfig;

/// 持久化文件名（位于节点 `data_dir` 下）。
pub const HARNESS_FILE: &str = "harnesses.json";
/// 单个 CLI 版本探测超时（秒；Node.js CLI 在 Windows 冷启动/杀软扫描下可达 5–8s，并发执行不累加）。
const SCAN_CMD_TIMEOUT: Duration = Duration::from_secs(10);
/// 本地回环端口探测超时（毫秒）。
const PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(150);
/// 自定义 Harness 数量上限，防止误配膨胀。
pub const MAX_CUSTOM_HARNESSES: usize = 32;

/// Harness 来源分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    /// 核心内置的第一轮主流 Harness 或通用 ACP/Shell。
    Builtin,
    /// 用户手工登记的自定义 CLI / TUI Harness。
    CustomCli,
    /// 用户登记的已运行外部 WebUI 或远程控制插件入口。
    ExternalWeb,
}

/// 组网共享范围（默认仅本机，零信任基线）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareScope {
    #[default]
    LocalOnly,
    MeshShared,
}

/// 外部 WebUI 接入方式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAccessMode {
    /// 目标仅监听本机回环（如 `127.0.0.1:3080`），经 MobiHop 受控加密隧道转发。
    #[default]
    Tunnel,
    /// 目标已开放网内端口（如 `0.0.0.0:4096` 或 Mesh 虚拟 IP），组网内直接经虚拟 IP 访问。
    MeshDirect,
}

/// 已运行外部 WebUI / 远程控制插件规格。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalWebSpec {
    /// 基础 URL，如 `http://127.0.0.1:3080` 或 `http://0.0.0.0:4096`。
    pub url: String,
    #[serde(default)]
    pub access_mode: WebAccessMode,
    /// 可选启动子路径（如 `/app`）；严禁长期存放敏感明文令牌。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 内置 Harness 的 WebUI 运行画像（只读元数据，供 R-3 托管启动与端口发现使用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessWebProfile {
    /// 托管启动 WebUI 时的推荐 argv（数组，绝不拼 shell）。
    pub launch_argv: Vec<String>,
    /// 本机常见的默认监听端口（用于探测已手动运行的实例）。
    pub default_ports: Vec<u16>,
    /// 上游是否依赖浏览器 Cookie 维持登录态（如 DeepSeek Harness 的 token→Cookie 换取）。
    pub requires_cookie_isolation: bool,
    /// 上游是否拒绝绑定 `0.0.0.0`、要求通过回环隧道或指定接口地址访问。
    pub loopback_only_upstream: bool,
}

/// 持久化在 `<data_dir>/harnesses.json` 中的单条 Harness 记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessRecord {
    pub id: String,
    pub kind: HarnessKind,
    pub label: String,
    pub enabled: bool,
    #[serde(default)]
    pub share_scope: ShareScope,
    #[serde(default)]
    pub tui_argv: Vec<String>,
    #[serde(default)]
    pub web_argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_web: Option<ExternalWebSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace: Option<String>,
    /// 关联的 MCP 客户端 ID（与 `mhop_rpc::mcp_clients` 对应，赋能「智能体协同」）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// 单条 Harness 的本机扫描结果（不猜测、不伪造）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessScanResult {
    pub harness_id: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub probe_command: Vec<String>,
    /// 探测到本机回环正在监听的匹配端口。
    #[serde(default)]
    pub detected_web_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub scanned_at_ms: u64,
}

/// 面向控制 API 与前端展示的完整 Harness 视图。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessView {
    pub id: String,
    pub kind: HarnessKind,
    pub label: String,
    pub enabled: bool,
    pub share_scope: ShareScope,
    pub tui_argv: Vec<String>,
    pub web_argv: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_web: Option<ExternalWebSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub updated_at_ms: u64,
    pub capabilities: AgentCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_profile: Option<HarnessWebProfile>,
    pub official: bool,
    pub requires_explicit_argv: bool,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan: Option<HarnessScanResult>,
}

/// 创建自定义 Harness 的输入。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomHarnessInput {
    /// 可选自定义 id（不填则由 `label` 规范化生成 `custom-<slug>`）。
    #[serde(default)]
    pub id: Option<String>,
    pub kind: HarnessKind,
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub share_scope: ShareScope,
    #[serde(default)]
    pub tui_argv: Vec<String>,
    #[serde(default)]
    pub web_argv: Vec<String>,
    #[serde(default)]
    pub external_web: Option<ExternalWebSpec>,
    #[serde(default)]
    pub default_workspace: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// 更新已有 Harness（内置或自定义）的输入。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HarnessUpdateInput {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub share_scope: Option<ShareScope>,
    #[serde(default)]
    pub tui_argv: Option<Vec<String>>,
    #[serde(default)]
    pub web_argv: Option<Vec<String>>,
    /// 传入 `Some(Some(spec))` 更新，传入 `Some(None)` 清空；`None` 保持不变。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub external_web: Option<Option<ExternalWebSpec>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub default_workspace: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub note: Option<Option<String>>,
}

/// 区分「字段缺省」与「显式传 null」：缺省保持原值，null 表示清空。
fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    let value = Option::<T>::deserialize(deserializer)?;
    Ok(Some(value))
}

fn default_true() -> bool {
    true
}

/// 磁盘持久化包装。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarnessFile {
    version: u32,
    records: Vec<HarnessRecord>,
}

/// 内置 Harness 附加画像（与 `providers::catalog()` 一一对应）。
#[derive(Clone, Debug)]
struct BuiltinProfile {
    /// 探测命令候选（按优先级依次尝试，如 DSH 先查全局 `dsh` 再回退 `npx @deepseek-ai/dsh`）。
    probe_candidates: Vec<Vec<String>>,
    tui_argv: Vec<String>,
    web_profile: Option<HarnessWebProfile>,
    mcp_client_id: Option<&'static str>,
}

fn builtin_profile(id: &str) -> BuiltinProfile {
    match id {
        "opencode" => BuiltinProfile {
            probe_candidates: vec![vec!["opencode".into(), "--version".into()]],
            tui_argv: vec!["opencode".into()],
            web_profile: Some(HarnessWebProfile {
                // OpenCode v2.x 改由 `opencode serve` 提供 WebUI 与 v2 API（旧 `opencode web` 已移除）。
                launch_argv: vec![
                    "opencode".into(),
                    "serve".into(),
                    "--hostname".into(),
                    "127.0.0.1".into(),
                    "--port".into(),
                    "0".into(),
                ],
                default_ports: vec![4096, 28894, 49374],
                // OpenCode v2 首次打开 WebUI 需要密码（由启动输出 `server password ...` 捕获），
                // 前端会携带 Authorization 请求头且可能写入会话 Cookie；必须启用隔离透传，
                // 否则桥接层会剥离凭据导致 API 全部 401（白屏/停在未连接页）。
                requires_cookie_isolation: true,
                loopback_only_upstream: false,
            }),
            mcp_client_id: Some("opencode"),
        },
        "deepseek-harness" => BuiltinProfile {
            probe_candidates: vec![
                vec!["dsh".into(), "--version".into()],
                vec![
                    "npx".into(),
                    "--no-install".into(),
                    "@deepseek-ai/dsh".into(),
                    "--version".into(),
                ],
            ],
            tui_argv: Vec::new(), // 默认未随包提供 tui profile
            web_profile: Some(HarnessWebProfile {
                // 优先全局 `dsh`，启动时若未找到 `dsh` 由 `resolve_harness_argv` 自动回退 `npx @deepseek-ai/dsh`。
                launch_argv: vec![
                    "dsh".into(),
                    "web".into(),
                    "--no-open".into(),
                    "--port".into(),
                    "0".into(),
                ],
                default_ports: vec![3080],
                requires_cookie_isolation: true,
                loopback_only_upstream: true,
            }),
            mcp_client_id: None,
        },
        "claude-code" => BuiltinProfile {
            probe_candidates: vec![vec!["claude".into(), "--version".into()]],
            tui_argv: vec!["claude".into()],
            web_profile: None,
            mcp_client_id: Some("claude-code"),
        },
        "codex" => BuiltinProfile {
            probe_candidates: vec![vec!["codex".into(), "--version".into()]],
            tui_argv: vec!["codex".into()],
            web_profile: None,
            mcp_client_id: Some("codex"),
        },
        "gemini-cli" => BuiltinProfile {
            probe_candidates: vec![vec!["gemini".into(), "--version".into()]],
            tui_argv: vec!["gemini".into()],
            web_profile: None,
            mcp_client_id: Some("gemini-cli"),
        },
        "pi" => BuiltinProfile {
            probe_candidates: vec![vec!["pi".into(), "--version".into()]],
            tui_argv: vec!["pi".into()],
            web_profile: None,
            mcp_client_id: None,
        },
        "qwen-code" => BuiltinProfile {
            probe_candidates: vec![vec!["qwen".into(), "--version".into()]],
            tui_argv: vec!["qwen".into()],
            web_profile: None,
            mcp_client_id: Some("qwen-code"),
        },
        "cursor-agent" => BuiltinProfile {
            probe_candidates: vec![
                vec!["cursor-agent".into(), "--version".into()],
                vec!["agent".into(), "--version".into()],
            ],
            tui_argv: vec!["cursor-agent".into()],
            web_profile: None,
            mcp_client_id: Some("cursor"),
        },
        "acp" => BuiltinProfile {
            probe_candidates: Vec::new(),
            tui_argv: Vec::new(),
            web_profile: None,
            mcp_client_id: None,
        },
        "shell" => {
            let argv = providers::default_argv("shell").unwrap_or_default();
            let mut probe = Vec::new();
            if let Some(bin) = argv.first() {
                probe.push(vec![bin.clone(), "--version".into()]);
            }
            BuiltinProfile {
                probe_candidates: probe,
                tui_argv: argv,
                web_profile: None,
                mcp_client_id: None,
            }
        }
        _ => BuiltinProfile {
            probe_candidates: Vec::new(),
            tui_argv: Vec::new(),
            web_profile: None,
            mcp_client_id: None,
        },
    }
}

fn default_builtin_record(info: &ProviderInfo) -> HarnessRecord {
    let profile = builtin_profile(info.id);
    HarnessRecord {
        id: info.id.to_string(),
        kind: HarnessKind::Builtin,
        label: info.label.to_string(),
        enabled: true,
        share_scope: ShareScope::LocalOnly,
        tui_argv: profile.tui_argv,
        web_argv: profile
            .web_profile
            .as_ref()
            .map(|p| p.launch_argv.clone())
            .unwrap_or_default(),
        external_web: None,
        default_workspace: None,
        mcp_client_id: profile.mcp_client_id.map(str::to_string),
        note: info.note.map(str::to_string),
        updated_at_ms: 0,
    }
}

/// 本机 Harness 注册中心（线程安全 + 原子持久化）。
pub struct HarnessRegistry {
    path: PathBuf,
    records: Mutex<Vec<HarnessRecord>>,
    scans: Mutex<HashMap<String, HarnessScanResult>>,
}

impl HarnessRegistry {
    /// 打开或初始化 `<data_dir>/harnesses.json`；保留用户自定义修改，补齐新增内置项。
    pub fn open(data_dir: &Path) -> HostResult<Self> {
        let path = data_dir.join(HARNESS_FILE);
        let existing: Vec<HarnessRecord> = if path.is_file() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| HostError::Internal(format!("读取 harnesses.json 失败: {e}")))?;
            match serde_json::from_str::<HarnessFile>(&raw) {
                Ok(file) => file.records,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        path = %path.display(),
                        "harnesses.json 解析失败，回退内置默认目录"
                    );
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        let existing_by_id: HashMap<String, HarnessRecord> = existing
            .into_iter()
            .map(|rec| (rec.id.clone(), rec))
            .collect();

        let catalog = providers::catalog();
        let mut merged = Vec::with_capacity(catalog.len() + existing_by_id.len());
        let mut seen = std::collections::HashSet::new();

        for info in &catalog {
            seen.insert(info.id.to_string());
            if let Some(mut saved) = existing_by_id.get(info.id).cloned() {
                saved.kind = HarnessKind::Builtin;
                let profile = builtin_profile(info.id);
                // 若旧文件未写入 mcp_client_id，按最新内置画像补齐。
                if saved.mcp_client_id.is_none() {
                    saved.mcp_client_id = profile.mcp_client_id.map(str::to_string);
                }
                // 迁移旧版内置 web_argv：OpenCode v2 改为 `serve`，DSH 优先 `dsh`。
                if info.id == "opencode"
                    && saved.web_argv.len() >= 2
                    && saved.web_argv[0] == "opencode"
                    && saved.web_argv[1] == "web"
                {
                    if let Some(wp) = &profile.web_profile {
                        saved.web_argv = wp.launch_argv.clone();
                    }
                }
                if info.id == "deepseek-harness"
                    && saved.web_argv.len() >= 3
                    && saved.web_argv[0] == "npx"
                    && saved.web_argv[1] == "@deepseek-ai/dsh"
                {
                    if let Some(wp) = &profile.web_profile {
                        saved.web_argv = wp.launch_argv.clone();
                    }
                }
                // 迁移旧版 Windows PowerShell 通用 Shell：补 `-NoProfile`，避免加载用户 profile 触发执行策略报错。
                if info.id == "shell" {
                    ensure_windows_shell_no_profile(&mut saved.tui_argv);
                }
                merged.push(saved);
            } else {
                merged.push(default_builtin_record(info));
            }
        }

        // 追加用户登记的自定义 Harness（保持稳定排序）。
        let mut customs: Vec<HarnessRecord> = existing_by_id
            .into_values()
            .filter(|rec| !seen.contains(&rec.id) && rec.kind != HarnessKind::Builtin)
            .collect();
        customs.sort_by(|a, b| a.id.cmp(&b.id));
        merged.extend(customs);

        Ok(Self {
            path,
            records: Mutex::new(merged),
            scans: Mutex::new(HashMap::new()),
        })
    }

    fn save_locked(&self, records: &[HarnessRecord]) -> HostResult<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| HostError::Internal(format!("创建数据目录失败: {e}")))?;
        }
        let payload = HarnessFile {
            version: 1,
            records: records.to_vec(),
        };
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|e| HostError::Internal(format!("序列化 harnesses.json 失败: {e}")))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{rendered}\n"))
            .map_err(|e| HostError::Internal(format!("写入临时 harnesses 文件失败: {e}")))?;
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| HostError::Internal(format!("原子替换 harnesses.json 失败: {e}")))?;
        Ok(())
    }

    /// 列出全部 Harness 视图（含最近一次缓存扫描结果）。
    pub fn list(&self, allowed_providers: &[String]) -> Vec<HarnessView> {
        let records = self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let scans = self.scans.lock().unwrap_or_else(|e| e.into_inner()).clone();
        records
            .into_iter()
            .map(|rec| {
                let scan = scans.get(&rec.id).cloned();
                build_view(rec, allowed_providers, scan)
            })
            .collect()
    }

    /// 只列出已启用且显式共享给组网的 Harness（供 Phase R-2 `harnesses/list` RPC 使用）。
    pub fn list_shared(&self, allowed_providers: &[String]) -> Vec<HarnessView> {
        self.list(allowed_providers)
            .into_iter()
            .filter(|item| {
                item.enabled && item.allowed && item.share_scope == ShareScope::MeshShared
            })
            .collect()
    }

    /// 按 id 查询单条视图。
    pub fn get(&self, id: &str, allowed_providers: &[String]) -> Option<HarnessView> {
        let record = self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|r| r.id == id)
            .cloned()?;
        let scan = self
            .scans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned();
        Some(build_view(record, allowed_providers, scan))
    }

    /// 某 provider 是否为已启用的用户自定义 CLI Harness。
    pub fn is_enabled_custom(&self, id: &str) -> bool {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|r| r.id == id && r.kind == HarnessKind::CustomCli && r.enabled)
    }

    /// 新建自定义 Harness（`CustomCli` 或 `ExternalWeb`）。
    pub fn create_custom(
        &self,
        input: CustomHarnessInput,
        workspace_roots: &[PathBuf],
    ) -> HostResult<HarnessRecord> {
        if input.kind == HarnessKind::Builtin {
            return Err(HostError::Invalid(
                "不能通过自定义接口创建 builtin 类型的 Harness".into(),
            ));
        }
        let label = input.label.trim().to_string();
        if label.is_empty() || label.len() > 64 {
            return Err(HostError::Invalid(
                "名称不能为空且不能超过 64 个字符".into(),
            ));
        }
        let id = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_ascii_lowercase(),
            None => generate_custom_id(&label),
        };
        validate_harness_id(&id)?;
        if providers::provider(&id).is_some() {
            return Err(HostError::Invalid(format!(
                "id `{id}` 与内置 Harness 冲突，请换一个标识"
            )));
        }
        validate_argv("tuiArgv", &input.tui_argv)?;
        validate_argv("webArgv", &input.web_argv)?;
        match input.kind {
            HarnessKind::CustomCli => {
                if input.tui_argv.is_empty() && input.web_argv.is_empty() {
                    return Err(HostError::Invalid(
                        "自定义 CLI Harness 至少需要填写 tuiArgv 或 webArgv 启动命令".into(),
                    ));
                }
            }
            HarnessKind::ExternalWeb => {
                if input.external_web.is_none() {
                    return Err(HostError::Invalid(
                        "外部 WebUI Harness 必须填写 externalWeb（地址与接入方式）".into(),
                    ));
                }
            }
            HarnessKind::Builtin => unreachable!(),
        }
        if let Some(web) = &input.external_web {
            validate_external_web(web)?;
        }
        let default_workspace = normalize_optional(input.default_workspace);
        if let Some(ws) = default_workspace.as_deref() {
            validate_workspace_in_roots(ws, workspace_roots)?;
        }

        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let custom_count = records
            .iter()
            .filter(|r| r.kind != HarnessKind::Builtin)
            .count();
        if custom_count >= MAX_CUSTOM_HARNESSES {
            return Err(HostError::Exhausted(format!(
                "自定义 Harness 数量已达上限（{MAX_CUSTOM_HARNESSES}）"
            )));
        }
        if records.iter().any(|r| r.id == id) {
            return Err(HostError::Conflict(format!("Harness `{id}` 已存在")));
        }

        let record = HarnessRecord {
            id,
            kind: input.kind,
            label,
            enabled: input.enabled,
            share_scope: input.share_scope,
            tui_argv: input.tui_argv,
            web_argv: input.web_argv,
            external_web: input.external_web,
            default_workspace,
            mcp_client_id: None,
            note: normalize_optional(input.note),
            updated_at_ms: now_ms(),
        };
        records.push(record.clone());
        self.save_locked(&records)?;
        Ok(record)
    }

    /// 更新内置或自定义 Harness 的配置（启用、共享范围、启动命令、默认目录、外部 WebUI 等）。
    pub fn update(
        &self,
        id: &str,
        input: HarnessUpdateInput,
        workspace_roots: &[PathBuf],
    ) -> HostResult<HarnessRecord> {
        if let Some(argv) = &input.tui_argv {
            validate_argv("tuiArgv", argv)?;
        }
        if let Some(argv) = &input.web_argv {
            validate_argv("webArgv", argv)?;
        }
        if let Some(Some(web)) = &input.external_web {
            validate_external_web(web)?;
        }
        if let Some(Some(ws)) = &input.default_workspace {
            let trimmed = ws.trim();
            if !trimmed.is_empty() {
                validate_workspace_in_roots(trimmed, workspace_roots)?;
            }
        }

        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = records.iter_mut().find(|r| r.id == id) else {
            return Err(HostError::NotFound(format!("未找到 Harness `{id}`")));
        };

        // 与 create_custom 同一约束：自定义 CLI Harness 不能把两条启动命令都清空
        //（否则记录变成没有任何可启动入口的空壳）。
        let effective_tui = input.tui_argv.as_ref().unwrap_or(&rec.tui_argv);
        let effective_web = input.web_argv.as_ref().unwrap_or(&rec.web_argv);
        if rec.kind == HarnessKind::CustomCli
            && effective_tui.is_empty()
            && effective_web.is_empty()
        {
            return Err(HostError::Invalid(
                "自定义 CLI Harness 至少保留 tuiArgv 或 webArgv 之一".into(),
            ));
        }

        if let Some(label) = input.label {
            let trimmed = label.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err(HostError::Invalid(
                    "名称不能为空且不能超过 64 个字符".into(),
                ));
            }
            rec.label = trimmed.to_string();
        }
        if let Some(enabled) = input.enabled {
            rec.enabled = enabled;
        }
        if let Some(scope) = input.share_scope {
            rec.share_scope = scope;
        }
        if let Some(tui_argv) = input.tui_argv {
            rec.tui_argv = tui_argv;
        }
        if let Some(web_argv) = input.web_argv {
            rec.web_argv = web_argv;
        }
        if let Some(external_web) = input.external_web {
            if rec.kind == HarnessKind::ExternalWeb && external_web.is_none() {
                return Err(HostError::Invalid(
                    "外部 WebUI Harness 必须保留 externalWeb 配置".into(),
                ));
            }
            rec.external_web = external_web;
        }
        if let Some(default_workspace) = input.default_workspace {
            rec.default_workspace = normalize_optional(default_workspace);
        }
        if let Some(note) = input.note {
            rec.note = normalize_optional(note);
        }
        rec.updated_at_ms = now_ms();
        let updated = rec.clone();
        self.save_locked(&records)?;
        Ok(updated)
    }

    /// 删除一条自定义 Harness（拒绝删除内置项）。
    pub fn delete_custom(&self, id: &str) -> HostResult<()> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = records.iter().position(|r| r.id == id) else {
            return Err(HostError::NotFound(format!("未找到 Harness `{id}`")));
        };
        if records[pos].kind == HarnessKind::Builtin {
            return Err(HostError::Invalid(format!(
                "内置 Harness `{id}` 不能删除，可通过 enabled=false 停用"
            )));
        }
        records.remove(pos);
        self.save_locked(&records)?;
        self.scans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        Ok(())
    }

    /// 并发扫描本机所有已登记 Harness 的安装状态、版本号与本地 WebUI 端口。
    pub async fn scan_all(&self, config: &HostConfig) -> Vec<HarnessScanResult> {
        let records = self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut tasks = tokio::task::JoinSet::new();
        for (idx, rec) in records.into_iter().enumerate() {
            let cfg = config.clone();
            tasks.spawn(async move { (idx, scan_one(&rec, &cfg).await) });
        }
        let mut ordered: BTreeMap<usize, HarnessScanResult> = BTreeMap::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok((idx, result)) = joined {
                ordered.insert(idx, result);
            }
        }
        let results: Vec<HarnessScanResult> = ordered.into_values().collect();
        let mut cache = self.scans.lock().unwrap_or_else(|e| e.into_inner());
        for item in &results {
            cache.insert(item.harness_id.clone(), item.clone());
        }
        results
    }
}

/// 判断路径是否为系统服务账户目录（Windows `systemprofile` / `LocalService` / `NetworkService`，或 Unix `/root`）。
fn is_service_profile_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if cfg!(windows) {
        lower.contains("\\systemprofile")
            || lower.contains("\\localservice")
            || lower.contains("\\networkservice")
    } else {
        // 服务账户常见 HOME：root（/root）、systemd DynamicUser/守护进程常给 `/nonexistent` 或 `/`。
        lower == "/root" || lower == "/nonexistent" || lower == "/" || lower.starts_with("/run/")
    }
}

/// 枚举本机候选真实用户目录（优先级：显式 `session_env` > 非服务账户当前 `HOME`/`USERPROFILE` >
/// Windows `C:\Users\*` / Unix `SUDO_USER` & `/home/*` `/Users/*`）。
///
/// 解决 Windows 安装版作为 `NT AUTHORITY\SYSTEM` 服务运行时 `USERPROFILE` 指向
/// `systemprofile`、导致扫描与调用找不到用户态 npm/bun/cursor-agent/scoop 目录的问题。
pub fn candidate_user_homes(config: &HostConfig) -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !homes.contains(&p) {
            homes.push(p);
        }
    };

    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = config.session_env.get(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                push_unique(PathBuf::from(trimmed));
            }
        }
    }

    let mut fallback_service_home: Option<PathBuf> = None;
    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(key) {
            if !value.is_empty() {
                let p = PathBuf::from(value);
                if is_service_profile_dir(&p) {
                    if fallback_service_home.is_none() {
                        fallback_service_home = Some(p);
                    }
                } else {
                    push_unique(p);
                }
            }
        }
    }

    // 当未显式配置 agent_home 且当前进程为系统服务/root，或作为兜底目录，扫描本机真实用户目录。
    if cfg!(windows) {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let users_root = PathBuf::from(format!("{drive}\\Users"));
        if let Ok(entries) = std::fs::read_dir(&users_root) {
            let mut real_users: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    if !p.is_dir() {
                        return false;
                    }
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    !name.is_empty()
                        && !name.starts_with('.')
                        && !matches!(
                            name.as_str(),
                            "public" | "default" | "default user" | "all users" | "defaultapppool"
                        )
                })
                .collect();
            real_users.sort();
            for user_dir in real_users {
                push_unique(user_dir);
            }
        }
    } else {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let u = sudo_user.trim();
            if !u.is_empty() && u != "root" {
                let p = if cfg!(target_os = "macos") {
                    PathBuf::from("/Users").join(u)
                } else {
                    PathBuf::from("/home").join(u)
                };
                if p.is_dir() {
                    push_unique(p);
                }
            }
        }
        let base = if cfg!(target_os = "macos") {
            Path::new("/Users")
        } else {
            Path::new("/home")
        };
        if let Ok(entries) = std::fs::read_dir(base) {
            let mut real_users: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    if !p.is_dir() {
                        return false;
                    }
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    !name.is_empty() && !name.starts_with('.') && name != "shared"
                })
                .collect();
            real_users.sort();
            for user_dir in real_users {
                push_unique(user_dir);
            }
        }
    }

    if let Some(svc) = fallback_service_home {
        push_unique(svc);
    }
    homes
}

/// 解析节点用于探测与配置读取的首选家目录（优先 `HostConfig.session_env`，应对 Windows 服务账户）。
pub fn resolved_home(config: &HostConfig) -> Option<PathBuf> {
    candidate_user_homes(config).into_iter().next()
}

fn build_view(
    record: HarnessRecord,
    allowed_providers: &[String],
    scan: Option<HarnessScanResult>,
) -> HarnessView {
    let builtin_info = providers::provider(&record.id);
    let web_profile = if record.kind == HarnessKind::Builtin {
        builtin_profile(&record.id).web_profile
    } else {
        None
    };
    let capabilities = match &builtin_info {
        Some(info) => info.capabilities,
        None => AgentCapabilities {
            tui: !record.tui_argv.is_empty(),
            native_web_ui: !record.web_argv.is_empty() || record.external_web.is_some(),
            session_create: !record.tui_argv.is_empty() || !record.web_argv.is_empty(),
            session_interrupt: !record.tui_argv.is_empty(),
            session_terminate: !record.tui_argv.is_empty() || !record.web_argv.is_empty(),
            ..AgentCapabilities::default()
        },
    };
    let official = builtin_info.as_ref().is_some_and(|i| i.official);
    let requires_explicit_argv = builtin_info
        .as_ref()
        .is_some_and(|i| i.requires_explicit_argv);
    let allowed = match record.kind {
        HarnessKind::Builtin => allowed_providers.iter().any(|p| p == &record.id),
        HarnessKind::CustomCli | HarnessKind::ExternalWeb => record.enabled,
    };

    HarnessView {
        id: record.id,
        kind: record.kind,
        label: record.label,
        enabled: record.enabled,
        share_scope: record.share_scope,
        tui_argv: record.tui_argv,
        web_argv: record.web_argv,
        external_web: record.external_web,
        default_workspace: record.default_workspace,
        mcp_client_id: record.mcp_client_id,
        note: record.note,
        updated_at_ms: record.updated_at_ms,
        capabilities,
        web_profile,
        official,
        requires_explicit_argv,
        allowed,
        scan,
    }
}

async fn scan_one(record: &HarnessRecord, config: &HostConfig) -> HarnessScanResult {
    let scanned_at_ms = now_ms();

    // 1) 外部 WebUI：探测其配置端口（仅回环端口主动连接，避免向任意外网发包）。
    if record.kind == HarnessKind::ExternalWeb {
        let mut ports = Vec::new();
        if let Some(web) = &record.external_web {
            if let Some((host, port)) = parse_url_host_port(&web.url) {
                if is_loopback_or_wildcard_local(&host) {
                    ports = probe_loopback_ports(&[port]).await;
                }
            }
        }
        let reachable = !ports.is_empty();
        return HarnessScanResult {
            harness_id: record.id.clone(),
            installed: reachable,
            resolved_binary: None,
            version: None,
            probe_command: Vec::new(),
            detected_web_ports: ports,
            error: if reachable {
                None
            } else {
                Some("外部 WebUI 端口当前未检测到本机监听（若已开启网内直连或尚未启动，启动后即可访问）".into())
            },
            scanned_at_ms,
        };
    }

    // 2) 收集待探测的本地 WebUI 端口（内置画像默认端口 + 已登记的 external_web 回环端口）。
    let mut candidate_ports = Vec::new();
    if record.kind == HarnessKind::Builtin {
        if let Some(web_profile) = builtin_profile(&record.id).web_profile {
            candidate_ports.extend(web_profile.default_ports);
        }
    }
    if let Some(web) = &record.external_web {
        if let Some((host, port)) = parse_url_host_port(&web.url) {
            if is_loopback_or_wildcard_local(&host) && !candidate_ports.contains(&port) {
                candidate_ports.push(port);
            }
        }
    }
    let detected_web_ports = probe_loopback_ports(&candidate_ports).await;

    // 3) 组装 CLI 探测候选命令。
    let candidates = probe_candidates_for_record(record);
    if candidates.is_empty() {
        return HarnessScanResult {
            harness_id: record.id.clone(),
            installed: false,
            resolved_binary: None,
            version: None,
            probe_command: Vec::new(),
            detected_web_ports,
            error: Some("该 Harness 需要显式提供启动命令，无法自动探测".into()),
            scanned_at_ms,
        };
    }

    // 依次尝试候选探测命令（例如 DSH 先查全局 `dsh`，找不到再查 `npx`）。
    let mut last_probe = Vec::new();
    let mut last_error = None;
    for candidate in candidates {
        last_probe = candidate.clone();
        let Some(cmd0) = candidate.first() else {
            continue;
        };
        let resolved = resolve_binary(cmd0, config);
        let executable = match &resolved {
            Some(path) => path.clone(),
            None => {
                last_error = Some(format!("在 PATH 与用户安装目录中未找到 `{cmd0}`"));
                continue;
            }
        };

        // 某些原生 shell（如 Windows PowerShell 5.1）不支持 `--version`，文件存在即视为已安装。
        if record.id == "shell" && cfg!(windows) {
            return HarnessScanResult {
                harness_id: record.id.clone(),
                installed: true,
                resolved_binary: Some(executable.display().to_string()),
                version: Some("Windows PowerShell".into()),
                probe_command: candidate,
                detected_web_ports,
                error: None,
                scanned_at_ms,
            };
        }

        match run_version_probe(&executable, &candidate[1..], config).await {
            Ok(version) => {
                return HarnessScanResult {
                    harness_id: record.id.clone(),
                    installed: true,
                    resolved_binary: Some(executable.display().to_string()),
                    version,
                    probe_command: candidate,
                    detected_web_ports,
                    error: None,
                    scanned_at_ms,
                };
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    HarnessScanResult {
        harness_id: record.id.clone(),
        installed: false,
        resolved_binary: None,
        version: None,
        probe_command: last_probe,
        detected_web_ports,
        error: last_error.or_else(|| Some("探测未成功".into())),
        scanned_at_ms,
    }
}

fn probe_candidates_for_record(record: &HarnessRecord) -> Vec<Vec<String>> {
    if record.kind == HarnessKind::Builtin {
        let builtin = builtin_profile(&record.id);
        if !builtin.probe_candidates.is_empty() {
            return builtin.probe_candidates;
        }
    }
    let source = if !record.tui_argv.is_empty() {
        &record.tui_argv
    } else {
        &record.web_argv
    };
    let Some(first) = source.first() else {
        return Vec::new();
    };
    vec![vec![first.clone(), "--version".into()]]
}

async fn run_version_probe(
    executable: &Path,
    args: &[String],
    config: &HostConfig,
) -> Result<Option<String>, String> {
    let mut command = tokio::process::Command::new(executable);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Windows：扫描服务账户下的 `.cmd` 包装器时不弹出黑色控制台窗口。
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                                         // 先清空继承自守护进程的环境（避免把云密钥/凭据传给 npx 拉起的第三方包），
                                         // 再注入 ENV_WHITELIST 白名单与运维显式配置的 session_env / 补齐 PATH、HOME。
    command.env_clear();
    let mut probe_env: BTreeMap<String, String> = BTreeMap::new();
    for name in crate::process::ENV_WHITELIST {
        if let Ok(value) = std::env::var(name) {
            probe_env.insert((*name).to_string(), value);
        }
    }
    for (k, v) in enriched_session_env(config, Some(executable)) {
        probe_env.insert(k, v);
    }
    command.envs(probe_env);
    match tokio::time::timeout(SCAN_CMD_TIMEOUT, command.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let first_line = stdout
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    stderr
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .map(str::to_string)
                });
            Ok(first_line)
        }
        Ok(Ok(output)) => Err(format!("探测命令退出码 {:?}", output.status.code())),
        Ok(Err(err)) => Err(format!("无法启动探测命令: {err}")),
        Err(_) => Err(format!("探测超时（{}s）", SCAN_CMD_TIMEOUT.as_secs())),
    }
}

/// 构造补齐后的子进程环境变量：在保留 `config.session_env` 显式覆盖的前提下，
/// 合并已解析二进制所在目录、用户态包管理目录与系统 `PATH`，并在服务账户下补齐真实用户目录。
pub fn enriched_session_env(
    config: &HostConfig,
    resolved_bin: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut env = config.session_env.clone();

    // 合并 PATH：目标二进制目录 → session_env PATH → 进程 PATH → 各用户态常见 bin 目录（去重）。
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_dir = |d: PathBuf| {
        if !d.as_os_str().is_empty() && !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    if let Some(parent) = resolved_bin.and_then(Path::parent) {
        push_dir(parent.to_path_buf());
    }
    if let Some(session_path) = config.session_env.get("PATH") {
        for p in std::env::split_paths(session_path) {
            push_dir(p);
        }
    }
    if let Some(env_path) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&env_path) {
            push_dir(p);
        }
    }
    for dir in collect_user_search_dirs(config) {
        if dir.is_dir() {
            push_dir(dir);
        }
    }
    if let Ok(joined) = std::env::join_paths(&dirs) {
        env.insert("PATH".into(), joined.to_string_lossy().into_owned());
    }

    // 服务账户（SYSTEM / root）下若未显式配置 HOME/USERPROFILE，则补齐探测到的首选真实用户目录，
    // 让 CLI 能正常读到用户的 ~/.codex、~/.claude、~/.config/opencode、~/.dsh 等配置。
    let proc_home_is_svc = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .is_some_and(|p| is_service_profile_dir(&p));
    if proc_home_is_svc {
        if let Some(home) = resolved_home(config) {
            if !is_service_profile_dir(&home) {
                env.entry("HOME".into())
                    .or_insert_with(|| home.display().to_string());
                if cfg!(windows) {
                    env.entry("USERPROFILE".into())
                        .or_insert_with(|| home.display().to_string());
                    env.entry("APPDATA".into()).or_insert_with(|| {
                        home.join("AppData").join("Roaming").display().to_string()
                    });
                    env.entry("LOCALAPPDATA".into()).or_insert_with(|| {
                        home.join("AppData").join("Local").display().to_string()
                    });
                }
            }
        }
    }

    env
}

fn is_windows_powershell(executable: &str) -> bool {
    let name = executable
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(executable)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    name == "powershell" || name == "pwsh"
}

/// 兼容旧 `harnesses.json` 与调用方显式传入的 PowerShell 命令：缺少 `-NoProfile` 时补齐，
/// 防止会话启动加载用户 profile 触发执行策略错误后无法交互。
fn ensure_windows_shell_no_profile(argv: &mut Vec<String>) {
    let Some(first) = argv.first() else {
        return;
    };
    if !is_windows_powershell(first) {
        return;
    }
    let has_no_profile = argv.iter().skip(1).any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower == "-noprofile" || lower.starts_with("-noprofile:")
    });
    if !has_no_profile {
        argv.insert(1, "-NoProfile".into());
    }
}

/// 智能解析 Harness 启动 `argv`：解析绝对可执行路径，并处理 DSH（`dsh` ↔ `npx @deepseek-ai/dsh`）
/// 与 Cursor（`cursor-agent` ↔ `agent`）的跨设备命令名回退。
pub fn resolve_harness_argv(argv: &[String], harness_id: &str, config: &HostConfig) -> Vec<String> {
    let mut out = argv.to_vec();
    if harness_id == "shell" && cfg!(windows) {
        ensure_windows_shell_no_profile(&mut out);
    }
    let Some(first) = out.first() else {
        return out;
    };

    if harness_id == "deepseek-harness" {
        if first == "dsh" {
            if let Some(bin) = resolve_binary("dsh", config) {
                out[0] = bin.display().to_string();
                return out;
            }
            if let Some(npx) = resolve_binary("npx", config) {
                let mut fallback = vec![
                    npx.display().to_string(),
                    "--no-install".into(),
                    "@deepseek-ai/dsh".into(),
                ];
                fallback.extend(out.into_iter().skip(1));
                return fallback;
            }
        } else if first == "npx"
            && (out.get(1).map(String::as_str) == Some("@deepseek-ai/dsh")
                || (out.get(1).map(String::as_str) == Some("--no-install")
                    && out.get(2).map(String::as_str) == Some("@deepseek-ai/dsh")))
        {
            if let Some(bin) = resolve_binary("dsh", config) {
                let mut direct = vec![bin.display().to_string()];
                let skip = if out.get(1).map(String::as_str) == Some("--no-install") {
                    3
                } else {
                    2
                };
                direct.extend(out.into_iter().skip(skip));
                return direct;
            }
        }
    }

    if harness_id == "cursor-agent" && first == "cursor-agent" {
        if let Some(bin) =
            resolve_binary("cursor-agent", config).or_else(|| resolve_binary("agent", config))
        {
            out[0] = bin.display().to_string();
            return out;
        }
    }

    if let Some(resolved) = resolve_binary(first, config) {
        out[0] = resolved.display().to_string();
    }
    out
}

fn collect_user_search_dirs(config: &HostConfig) -> Vec<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    for home in candidate_user_homes(config) {
        append_user_bin_dirs(&home, config, &mut search_dirs);
    }
    if cfg!(windows) {
        // 用户 / 系统注册表 PATH：覆盖通过官方安装器或自定义目录安装、但当前服务进程
        // PATH 里没有继承到的 CLI（如服务账户运行时的用户级安装）。
        search_dirs.extend(windows_registry_path_dirs());
        if let Ok(nvm_sym) = std::env::var("NVM_SYMLINK") {
            if !nvm_sym.trim().is_empty() {
                search_dirs.push(PathBuf::from(nvm_sym));
            }
        }
        search_dirs.push(PathBuf::from(r"C:\Program Files\nodejs"));
        search_dirs.push(PathBuf::from(r"C:\nvm4w\nodejs"));
        search_dirs.push(PathBuf::from(r"C:\ProgramData\chocolatey\bin"));
    } else {
        search_dirs.push(PathBuf::from("/usr/local/bin"));
        search_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        search_dirs.push(PathBuf::from("/usr/bin"));
    }
    let mut deduped: Vec<PathBuf> = Vec::new();
    for dir in search_dirs {
        if !dir.as_os_str().is_empty() && !deduped.contains(&dir) {
            deduped.push(dir);
        }
    }
    deduped
}

/// 读取 Windows 用户级 / 系统级 PATH 注册表值。
/// 使用 5 秒短 TTL 缓存而非永久 `OnceLock`：点击「重新扫描」或新装 CLI 后数秒内即可被发现，
/// 同时避免并发解析每个 Harness 时反复拉起 `reg.exe` 子进程。
#[cfg(windows)]
fn windows_registry_path_dirs() -> Vec<PathBuf> {
    use std::os::windows::process::CommandExt;
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    type RegistryPathCache = Mutex<Option<(Instant, Vec<PathBuf>)>>;
    const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
    static CACHE: OnceLock<RegistryPathCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Some((at, dirs)) = cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if at.elapsed() < CACHE_TTL {
            return dirs.clone();
        }
    }
    let dirs = {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let absolute_reg = PathBuf::from(&system_root).join("System32").join("reg.exe");
        let reg_program = if absolute_reg.is_file() {
            absolute_reg
        } else {
            PathBuf::from("reg")
        };
        let mut out = Vec::new();
        for (key, value) in [
            (r"HKCU\Environment", "Path"),
            (
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                "Path",
            ),
        ] {
            let Ok(output) = std::process::Command::new(&reg_program)
                .args(["query", key, "/v", value])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&output.stdout);
            // 输出形如：`    Path    REG_EXPAND_SZ    C:\foo;C:\bar`
            for line in text.lines() {
                let Some(pos) = line.find("REG_") else {
                    continue;
                };
                let raw = line[pos..]
                    .split_once(char::is_whitespace)
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or("");
                for entry in raw.split(';') {
                    let entry = entry.trim().trim_matches('"');
                    if entry.is_empty() {
                        continue;
                    }
                    let expanded = expand_windows_env_vars(entry);
                    if !expanded.is_empty() {
                        out.push(PathBuf::from(expanded));
                    }
                }
            }
        }
        out
    };
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), dirs.clone()));
    dirs
}

#[cfg(not(windows))]
fn windows_registry_path_dirs() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(windows)]
fn expand_windows_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        if name.is_empty() {
            out.push_str("%%");
        } else if let Ok(value) = std::env::var(name) {
            out.push_str(&value);
        } else {
            out.push('%');
            out.push_str(name);
            out.push('%');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// 在 PATH 与用户态常见安装目录中查找可执行文件（兼容 Windows `.exe`/`.cmd`/`.bat` 与服务账户）。
pub fn resolve_binary(cmd: &str, config: &HostConfig) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = PathBuf::from(trimmed);
    if direct.is_absolute() || trimmed.contains('/') || trimmed.contains('\\') {
        return find_executable_in_path(&direct);
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !search_dirs.contains(&p) {
            search_dirs.push(p);
        }
    };
    if let Some(session_path) = config.session_env.get("PATH") {
        for p in std::env::split_paths(session_path) {
            push_unique(p);
        }
    }
    if let Some(env_path) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&env_path) {
            push_unique(p);
        }
    }
    for dir in collect_user_search_dirs(config) {
        push_unique(dir);
    }

    for dir in search_dirs {
        if let Some(found) = find_executable_in_path(&dir.join(trimmed)) {
            return Some(found);
        }
    }
    None
}

fn append_user_bin_dirs(home: &Path, config: &HostConfig, out: &mut Vec<PathBuf>) {
    if cfg!(windows) {
        let same_as_explicit = config
            .session_env
            .get("USERPROFILE")
            .or_else(|| config.session_env.get("HOME"))
            .is_some_and(|v| Path::new(v) == home);
        let appdata = if same_as_explicit {
            config
                .session_env
                .get("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData").join("Roaming"))
        } else {
            home.join("AppData").join("Roaming")
        };
        let localappdata = if same_as_explicit {
            config
                .session_env
                .get("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData").join("Local"))
        } else {
            home.join("AppData").join("Local")
        };
        out.push(appdata.join("npm"));
        out.push(appdata.join("pnpm"));
        out.push(localappdata.join("cursor-agent"));
        out.push(localappdata.join("cursor-agent").join("bin"));
        out.push(localappdata.join("pnpm"));
        out.push(localappdata.join("claude").join("bin"));
        out.push(home.join(".local").join("bin"));
        out.push(home.join(".opencode").join("bin"));
        out.push(home.join(".claude").join("local"));
        out.push(home.join(".cursor").join("bin"));
        out.push(home.join(".dsh").join("bin"));
        out.push(home.join(".bun").join("bin"));
        out.push(home.join("scoop").join("shims"));
        out.push(home.join(".cargo").join("bin"));
        out.push(home.join(".volta").join("bin"));
        out.push(home.join(".mise").join("shims"));
        out.push(home.join(".asdf").join("shims"));
        out.push(home.join(".proto").join("shims"));
        out.push(localappdata.join("Volta").join("bin"));
        out.push(home.join("go").join("bin"));
        out.push(localappdata.join("Microsoft").join("WinGet").join("Links"));
        out.push(
            localappdata
                .join("Programs")
                .join("cursor")
                .join("resources")
                .join("app")
                .join("bin"),
        );
        // fnm / nvm-windows 版本目录（降序优先最新 Node）。
        append_versioned_subdirs(
            &appdata.join("fnm").join("node-versions"),
            Some("installation"),
            out,
        );
        append_versioned_subdirs(&appdata.join("nvm"), None, out);
        append_versioned_subdirs(
            &localappdata.join("Programs").join("Python"),
            Some("Scripts"),
            out,
        );
    } else {
        out.push(home.join(".local").join("bin"));
        out.push(home.join(".opencode").join("bin"));
        out.push(home.join(".claude").join("local"));
        out.push(home.join(".cursor").join("bin"));
        out.push(home.join(".dsh").join("bin"));
        out.push(home.join(".bun").join("bin"));
        out.push(home.join(".cargo").join("bin"));
        out.push(home.join(".npm-global").join("bin"));
        out.push(home.join(".pnpm-global").join("bin"));
        out.push(home.join(".local").join("share").join("pnpm"));
        out.push(home.join(".volta").join("bin"));
        out.push(home.join(".mise").join("shims"));
        out.push(home.join(".asdf").join("shims"));
        out.push(home.join(".proto").join("shims"));
        out.push(home.join("go").join("bin"));
        out.push(
            home.join(".local")
                .join("share")
                .join("fnm")
                .join("aliases")
                .join("default")
                .join("bin"),
        );
        // Linux / macOS 下 nvm 与 fnm 安装的全局 CLI（降序优先最新 Node 版本）。
        append_versioned_subdirs(
            &home.join(".nvm").join("versions").join("node"),
            Some("bin"),
            out,
        );
        append_versioned_subdirs(
            &home.join(".fnm").join("node-versions"),
            Some("installation/bin"),
            out,
        );
    }
}

fn append_versioned_subdirs(root: &Path, sub: Option<&str>, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.reverse();
    for dir in dirs {
        let candidate = match sub {
            Some(rel) => dir.join(rel),
            None => dir,
        };
        if candidate.is_dir() {
            out.push(candidate);
        }
    }
}

fn find_executable_in_path(candidate: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        // Windows 关键修复：npm / pnpm / cursor-agent 会在同一目录同时生成无扩展名的 POSIX
        // bash 脚本（如 `codex` / `opencode`）与可执行的 `.cmd`/`.exe`（如 `codex.cmd`）。
        // 必须优先匹配 `.exe`/`.cmd`/`.bat`/`.com`，绝不能误命中无扩展名 POSIX 脚本导致 os error 193！
        if candidate.extension().is_none() {
            let base = candidate.as_os_str();
            for ext in [".exe", ".cmd", ".bat", ".com"] {
                let mut with_ext = base.to_os_string();
                with_ext.push(ext);
                let path = PathBuf::from(with_ext);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
        if candidate.is_file() {
            // 若显式给了无扩展名文件且以 `#!` 开头，属于 POSIX 脚本，Windows 上不可直接 CreateProcess。
            if candidate.extension().is_none() && starts_with_shebang(candidate) {
                return None;
            }
            return Some(candidate.to_path_buf());
        }
        return None;
    }

    if candidate.is_file() {
        // Unix 可执行位校验：同名但无执行权限的文件不是可执行 CLI。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = candidate
                .metadata()
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
            if !executable {
                return None;
            }
        }
        return Some(candidate.to_path_buf());
    }
    None
}

fn starts_with_shebang(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 2];
    file.read_exact(&mut head).is_ok() && head == *b"#!"
}

/// 并发探测本机回环（`127.0.0.1`）上正在监听的端口（只读 TCP connect，150ms 超时）。
pub async fn probe_loopback_ports(ports: &[u16]) -> Vec<u16> {
    if ports.is_empty() {
        return Vec::new();
    }
    let mut set = tokio::task::JoinSet::new();
    for &port in ports {
        if port == 0 {
            continue;
        }
        set.spawn(async move {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let ok = tokio::time::timeout(PORT_PROBE_TIMEOUT, TcpStream::connect(addr))
                .await
                .is_ok_and(|res| res.is_ok());
            ok.then_some(port)
        });
    }
    let mut open = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(port)) = joined {
            open.push(port);
        }
    }
    open.sort_unstable();
    open.dedup();
    open
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn generate_custom_id(label: &str) -> String {
    let mut slug = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 24 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("custom-{}", crate::random_hex(4))
    } else {
        format!("custom-{slug}")
    }
}

fn validate_harness_id(id: &str) -> HostResult<()> {
    if id.len() < 2 || id.len() > 48 {
        return Err(HostError::Invalid(
            "Harness id 长度必须在 2–48 个字符之间".into(),
        ));
    }
    let mut chars = id.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(HostError::Invalid(
            "Harness id 必须以小写字母或数字开头".into(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(HostError::Invalid(
            "Harness id 只允许小写字母、数字、`-` 与 `_`".into(),
        ));
    }
    Ok(())
}

fn validate_argv(field: &str, argv: &[String]) -> HostResult<()> {
    for arg in argv {
        if arg.contains("&&") || arg.contains(';') || arg.contains('|') {
            return Err(HostError::Invalid(format!(
                "{field} 不允许包含 shell 连接符（&& / ; / |），请直接传 argv 数组"
            )));
        }
    }
    if let Some(first) = argv.first() {
        if first.trim().is_empty() {
            return Err(HostError::Invalid(format!(
                "{field} 的可执行程序名不能为空"
            )));
        }
    }
    Ok(())
}

fn parse_url_host_port(raw: &str) -> Option<(String, u16)> {
    let uri: Uri = raw.trim().parse().ok()?;
    let scheme = uri.scheme_str()?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = uri.host()?.trim_matches(['[', ']']).to_ascii_lowercase();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((host, port))
}

fn is_loopback_or_wildcard_local(host: &str) -> bool {
    if host == "localhost" || host == "0.0.0.0" || host == "::" || host == "::1" {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn is_strict_loopback(host: &str) -> bool {
    if host == "localhost" || host == "::1" {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn validate_external_web(spec: &ExternalWebSpec) -> HostResult<()> {
    let raw = spec.url.trim();
    let uri: Uri = raw
        .parse()
        .map_err(|e| HostError::Invalid(format!("externalWeb.url 不是合法 URL: {e}")))?;
    let scheme = uri.scheme_str().unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        return Err(HostError::Invalid(
            "externalWeb.url 只支持 http 或 https".into(),
        ));
    }
    let Some(host) = uri.host() else {
        return Err(HostError::Invalid("externalWeb.url 缺少主机地址".into()));
    };
    let host_clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if spec.access_mode == WebAccessMode::Tunnel && !is_strict_loopback(&host_clean) {
        return Err(HostError::Invalid(
            "隧道模式（tunnel）的目标地址必须是本机回环（127.0.0.1 / localhost / ::1）；\
             若服务监听在 0.0.0.0 或虚拟 IP，请改用 mesh_direct 模式"
                .into(),
        ));
    }
    if let Some(path) = &spec.launch_path {
        let trimmed = path.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('/') {
            return Err(HostError::Invalid(
                "externalWeb.launchPath 必须以 `/` 开头".into(),
            ));
        }
    }
    Ok(())
}

fn validate_workspace_in_roots(raw: &str, workspace_roots: &[PathBuf]) -> HostResult<()> {
    let canonical = Path::new(raw)
        .canonicalize()
        .map_err(|e| HostError::Invalid(format!("defaultWorkspace 无法解析为有效路径: {e}")))?;
    let roots: Vec<PathBuf> = workspace_roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .collect();
    if roots.is_empty() || !roots.iter().any(|r| canonical.starts_with(r)) {
        return Err(HostError::Invalid(format!(
            "defaultWorkspace 不在节点允许的 workspace 根目录内: {}",
            canonical.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn registry_seeds_all_first_round_builtins_as_local_only() {
        let dir = TempDir::new("harness-seed");
        let reg = HarnessRegistry::open(dir.path()).unwrap();
        let allowed: Vec<String> = crate::DEFAULT_ALLOWED_PROVIDERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let list = reg.list(&allowed);
        for id in [
            "opencode",
            "deepseek-harness",
            "claude-code",
            "codex",
            "gemini-cli",
            "pi",
            "qwen-code",
            "cursor-agent",
            "acp",
            "shell",
        ] {
            let item = list
                .iter()
                .find(|h| h.id == id)
                .unwrap_or_else(|| panic!("内置目录应包含 {id}"));
            assert_eq!(item.kind, HarnessKind::Builtin);
            assert_eq!(
                item.share_scope,
                ShareScope::LocalOnly,
                "零信任默认仅本机: {id}"
            );
            assert!(item.allowed, "{id} 应在默认白名单内");
        }
        // 确认零共享默认列表为空。
        assert!(reg.list_shared(&allowed).is_empty());

        // 核对关键 MCP 关联与 Web 画像事实。
        let dsh = list.iter().find(|h| h.id == "deepseek-harness").unwrap();
        assert!(!dsh.capabilities.tui);
        assert!(dsh.capabilities.native_web_ui);
        assert!(dsh.web_profile.as_ref().unwrap().requires_cookie_isolation);
        assert!(dsh.web_profile.as_ref().unwrap().loopback_only_upstream);

        let codex = list.iter().find(|h| h.id == "codex").unwrap();
        assert_eq!(codex.mcp_client_id.as_deref(), Some("codex"));
        let cursor = list.iter().find(|h| h.id == "cursor-agent").unwrap();
        assert_eq!(cursor.mcp_client_id.as_deref(), Some("cursor"));
    }

    #[test]
    fn registry_persists_updates_and_custom_harnesses_across_reopen() {
        let dir = TempDir::new("harness-persist");
        let roots = vec![dir.path().to_path_buf()];
        let reg = HarnessRegistry::open(dir.path()).unwrap();

        // 开启 opencode 共享并设置默认工作目录。
        let updated = reg
            .update(
                "opencode",
                HarnessUpdateInput {
                    share_scope: Some(ShareScope::MeshShared),
                    default_workspace: Some(Some(dir.path().display().to_string())),
                    ..Default::default()
                },
                &roots,
            )
            .unwrap();
        assert_eq!(updated.share_scope, ShareScope::MeshShared);

        // 新增自定义 CLI 与外部 WebUI。
        let custom_cli = reg
            .create_custom(
                CustomHarnessInput {
                    id: Some("custom-aider".into()),
                    kind: HarnessKind::CustomCli,
                    label: "Aider".into(),
                    enabled: true,
                    share_scope: ShareScope::MeshShared,
                    tui_argv: vec!["aider".into()],
                    web_argv: vec!["aider".into(), "--browser".into()],
                    external_web: None,
                    default_workspace: Some(dir.path().display().to_string()),
                    note: Some("自定义测试".into()),
                },
                &roots,
            )
            .unwrap();
        assert_eq!(custom_cli.id, "custom-aider");

        let ext_web = reg
            .create_custom(
                CustomHarnessInput {
                    id: Some("local-dsh".into()),
                    kind: HarnessKind::ExternalWeb,
                    label: "已运行 DSH".into(),
                    enabled: true,
                    share_scope: ShareScope::MeshShared,
                    tui_argv: Vec::new(),
                    web_argv: Vec::new(),
                    external_web: Some(ExternalWebSpec {
                        url: "http://127.0.0.1:3080".into(),
                        access_mode: WebAccessMode::Tunnel,
                        launch_path: Some("/".into()),
                        note: None,
                    }),
                    default_workspace: None,
                    note: None,
                },
                &roots,
            )
            .unwrap();
        assert_eq!(ext_web.kind, HarnessKind::ExternalWeb);

        // 重新打开，状态完整保留。
        let reopened = HarnessRegistry::open(dir.path()).unwrap();
        let allowed: Vec<String> = crate::DEFAULT_ALLOWED_PROVIDERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let shared = reopened.list_shared(&allowed);
        let shared_ids: Vec<&str> = shared.iter().map(|h| h.id.as_str()).collect();
        assert!(shared_ids.contains(&"opencode"));
        assert!(shared_ids.contains(&"custom-aider"));
        assert!(shared_ids.contains(&"local-dsh"));
        assert!(reopened.is_enabled_custom("custom-aider"));

        // 内置项不可删除，自定义项可删除。
        assert!(reopened.delete_custom("opencode").is_err());
        reopened.delete_custom("custom-aider").unwrap();
        assert!(!reopened.is_enabled_custom("custom-aider"));
    }

    #[test]
    fn custom_harness_validation_rejects_shell_connectors_and_non_loopback_tunnel() {
        let dir = TempDir::new("harness-invalid");
        let roots = vec![dir.path().to_path_buf()];
        let reg = HarnessRegistry::open(dir.path()).unwrap();

        // shell 连接符被拒。
        let err = reg
            .create_custom(
                CustomHarnessInput {
                    id: Some("bad-shell".into()),
                    kind: HarnessKind::CustomCli,
                    label: "Bad".into(),
                    enabled: true,
                    share_scope: ShareScope::LocalOnly,
                    tui_argv: vec!["bash".into(), "-c".into(), "a && b".into()],
                    web_argv: Vec::new(),
                    external_web: None,
                    default_workspace: None,
                    note: None,
                },
                &roots,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("连接符"), "{err}");

        // Tunnel 模式禁止非回环目标（防 SSRF）。
        let err = reg
            .create_custom(
                CustomHarnessInput {
                    id: Some("bad-web".into()),
                    kind: HarnessKind::ExternalWeb,
                    label: "BadWeb".into(),
                    enabled: true,
                    share_scope: ShareScope::LocalOnly,
                    tui_argv: Vec::new(),
                    web_argv: Vec::new(),
                    external_web: Some(ExternalWebSpec {
                        url: "http://192.168.1.99:8080".into(),
                        access_mode: WebAccessMode::Tunnel,
                        launch_path: None,
                        note: None,
                    }),
                    default_workspace: None,
                    note: None,
                },
                &roots,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("回环"), "{err}");

        // MeshDirect 模式允许 0.0.0.0:4096。
        reg.create_custom(
            CustomHarnessInput {
                id: Some("lan-web".into()),
                kind: HarnessKind::ExternalWeb,
                label: "LanWeb".into(),
                enabled: true,
                share_scope: ShareScope::MeshShared,
                tui_argv: Vec::new(),
                web_argv: Vec::new(),
                external_web: Some(ExternalWebSpec {
                    url: "http://0.0.0.0:4096".into(),
                    access_mode: WebAccessMode::MeshDirect,
                    launch_path: None,
                    note: None,
                }),
                default_workspace: None,
                note: None,
            },
            &roots,
        )
        .expect("mesh_direct 应接受 0.0.0.0");
    }

    #[test]
    fn resolve_binary_finds_user_home_bin_even_outside_process_path() {
        let dir = TempDir::new("harness-bin");
        let bin_dir = if cfg!(windows) {
            dir.path().join("AppData").join("Roaming").join("npm")
        } else {
            dir.path().join(".local").join("bin")
        };
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_name = if cfg!(windows) {
            "mhop-fake-agent.cmd"
        } else {
            "mhop-fake-agent"
        };
        let fake_path = bin_dir.join(fake_name);
        std::fs::write(&fake_path, "@echo 1.2.3\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let cfg = HostConfig::new("inst-bin", dir.path())
            .with_session_env("HOME", dir.path().display().to_string())
            .with_session_env("USERPROFILE", dir.path().display().to_string());
        let found = resolve_binary("mhop-fake-agent", &cfg);
        assert_eq!(found, Some(fake_path));
    }

    #[tokio::test]
    async fn probe_loopback_ports_detects_listening_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        // 找一个未监听端口（绑定后立即释放）。
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let found = probe_loopback_ports(&[open_port, closed_port]).await;
        assert!(found.contains(&open_port), "应探测到监听端口: {found:?}");
        assert!(
            !found.contains(&closed_port),
            "不应误报已关闭端口: {found:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_resolve_binary_prefers_cmd_over_extensionless_posix_shim() {
        let dir = TempDir::new("harness-win-shim");
        let npm_dir = dir.path().join("AppData").join("Roaming").join("npm");
        std::fs::create_dir_all(&npm_dir).unwrap();
        // npm 在 Windows 会同时生成无扩展名 POSIX bash 脚本与 .cmd 批处理。
        let posix_shim = npm_dir.join("mhop-shim-test");
        let cmd_shim = npm_dir.join("mhop-shim-test.cmd");
        std::fs::write(&posix_shim, "#!/bin/sh\necho posix\n").unwrap();
        std::fs::write(&cmd_shim, "@echo off\r\necho win-cmd\r\n").unwrap();

        let cfg = HostConfig::new("inst-shim", dir.path())
            .with_session_env("HOME", dir.path().display().to_string())
            .with_session_env("USERPROFILE", dir.path().display().to_string());
        let found = resolve_binary("mhop-shim-test", &cfg);
        assert_eq!(found, Some(cmd_shim), "必须优先匹配 .cmd 而非 POSIX 脚本");

        // 仅有无扩展名 shebang 脚本时，Windows 必须返回 None，防止 os error 193。
        let only_posix = npm_dir.join("mhop-only-posix");
        std::fs::write(&only_posix, "#!/usr/bin/env bash\necho nope\n").unwrap();
        assert_eq!(resolve_binary("mhop-only-posix", &cfg), None);
    }

    #[test]
    fn is_service_profile_dir_detects_systemprofile_and_root() {
        if cfg!(windows) {
            assert!(is_service_profile_dir(Path::new(
                r"C:\Windows\System32\config\systemprofile"
            )));
            assert!(is_service_profile_dir(Path::new(
                r"C:\Windows\ServiceProfiles\LocalService"
            )));
            assert!(!is_service_profile_dir(Path::new(r"C:\Users\alice")));
        } else {
            assert!(is_service_profile_dir(Path::new("/root")));
            assert!(is_service_profile_dir(Path::new("/nonexistent")));
            assert!(!is_service_profile_dir(Path::new("/home/alice")));
        }
    }

    #[test]
    fn registry_migrates_legacy_opencode_and_dsh_web_argv() {
        let dir = TempDir::new("harness-migrate");
        let legacy = serde_json::json!({
            "version": 1,
            "records": [
                {
                    "id": "opencode",
                    "kind": "builtin",
                    "label": "OpenCode",
                    "enabled": true,
                    "shareScope": "mesh_shared",
                    "tuiArgv": ["opencode"],
                    "webArgv": ["opencode", "web", "--port", "0"]
                },
                {
                    "id": "deepseek-harness",
                    "kind": "builtin",
                    "label": "DeepSeek Harness",
                    "enabled": true,
                    "shareScope": "mesh_shared",
                    "tuiArgv": [],
                    "webArgv": ["npx", "@deepseek-ai/dsh", "web", "--no-open", "--port", "0"]
                },
                {
                    "id": "shell",
                    "kind": "builtin",
                    "label": "Shell",
                    "enabled": true,
                    "shareScope": "local_only",
                    "tuiArgv": ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoLogo"],
                    "webArgv": []
                }
            ]
        });
        std::fs::write(
            dir.path().join(HARNESS_FILE),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let reg = HarnessRegistry::open(dir.path()).unwrap();
        let allowed: Vec<String> = crate::DEFAULT_ALLOWED_PROVIDERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let oc = reg.get("opencode", &allowed).unwrap();
        assert_eq!(
            oc.web_argv,
            vec![
                "opencode",
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                "0"
            ]
        );
        assert_eq!(oc.share_scope, ShareScope::MeshShared);
        let dsh = reg.get("deepseek-harness", &allowed).unwrap();
        assert_eq!(dsh.web_argv, vec!["dsh", "web", "--no-open", "--port", "0"]);
        assert_eq!(dsh.share_scope, ShareScope::MeshShared);
        let shell = reg.get("shell", &allowed).unwrap();
        assert!(
            shell
                .tui_argv
                .iter()
                .any(|arg| arg.eq_ignore_ascii_case("-NoProfile")),
            "旧版 Windows shell 记录必须迁移补 -NoProfile"
        );
    }

    #[test]
    fn windows_powershell_argv_is_normalized_without_duplicate_no_profile() {
        let mut legacy = vec![
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            "-NoLogo".to_string(),
        ];
        ensure_windows_shell_no_profile(&mut legacy);
        assert_eq!(legacy[1], "-NoProfile");
        ensure_windows_shell_no_profile(&mut legacy);
        assert_eq!(
            legacy
                .iter()
                .filter(|arg| arg.eq_ignore_ascii_case("-NoProfile"))
                .count(),
            1
        );
        let mut already = vec!["pwsh".to_string(), "-NoProfile".to_string()];
        ensure_windows_shell_no_profile(&mut already);
        assert_eq!(already, vec!["pwsh", "-NoProfile"]);
        let mut bash = vec!["/bin/bash".to_string(), "-l".to_string()];
        ensure_windows_shell_no_profile(&mut bash);
        assert_eq!(bash, vec!["/bin/bash", "-l"]);
    }

    #[test]
    fn update_custom_cli_cannot_clear_both_launch_commands() {
        let dir = TempDir::new("harness-clear-argv");
        let reg = HarnessRegistry::open(dir.path()).unwrap();
        let roots = vec![dir.path().to_path_buf()];
        let created = reg
            .create_custom(
                CustomHarnessInput {
                    id: Some("custom-aider".into()),
                    kind: HarnessKind::CustomCli,
                    label: "Aider".into(),
                    enabled: true,
                    share_scope: ShareScope::LocalOnly,
                    tui_argv: vec!["aider".into()],
                    web_argv: Vec::new(),
                    external_web: None,
                    default_workspace: None,
                    note: None,
                },
                &roots,
            )
            .unwrap();
        let err = reg
            .update(
                &created.id,
                HarnessUpdateInput {
                    tui_argv: Some(Vec::new()),
                    web_argv: Some(Vec::new()),
                    ..Default::default()
                },
                &roots,
            )
            .unwrap_err();
        assert!(matches!(err, HostError::Invalid(_)));
        assert_eq!(
            reg.get(&created.id, &[]).unwrap().tui_argv,
            vec!["aider".to_string()],
            "被拒绝的更新不能改动已保存记录"
        );
        // 保留一条启动命令、更新另一条仍然允许。
        let ok = reg
            .update(
                &created.id,
                HarnessUpdateInput {
                    web_argv: Some(vec!["aider".into(), "--web".into()]),
                    ..Default::default()
                },
                &roots,
            )
            .unwrap();
        assert_eq!(ok.web_argv, vec!["aider".to_string(), "--web".to_string()]);
    }

    #[test]
    fn collect_user_search_dirs_includes_version_manager_and_cli_local_bins() {
        let dir = TempDir::new("harness-extra-dirs");
        let cfg = HostConfig::new("inst-dirs", dir.path())
            .with_session_env("HOME", dir.path().display().to_string())
            .with_session_env("USERPROFILE", dir.path().display().to_string());
        let dirs = collect_user_search_dirs(&cfg);
        let expected = [
            dir.path().join(".claude").join("local"),
            dir.path().join(".cursor").join("bin"),
            dir.path().join(".mise").join("shims"),
            dir.path().join(".asdf").join("shims"),
        ];
        for path in expected {
            assert!(
                dirs.contains(&path),
                "缺少新补充的 CLI 搜索目录: {}",
                path.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_binary_rejects_non_executable_files_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("harness-exec-bit");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let file = bin_dir.join("mhop-noexec-tool");
        std::fs::write(&file, "#!/bin/sh\necho 1\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            find_executable_in_path(&file),
            None,
            "无 0o111 位不应判为可执行"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(find_executable_in_path(&file), Some(file));
    }

    #[cfg(windows)]
    #[test]
    fn expand_windows_env_vars_resolves_known_vars_and_preserves_unknown() {
        let system_root = std::env::var("SystemRoot").unwrap();
        assert_eq!(
            expand_windows_env_vars(r"%SystemRoot%\System32"),
            format!(r"{system_root}\System32")
        );
        assert_eq!(
            expand_windows_env_vars(r"%MHOP_UNKNOWN_VAR%\bin"),
            r"%MHOP_UNKNOWN_VAR%\bin"
        );
    }

    #[test]
    fn update_input_distinguishes_absent_and_explicit_null_fields() {
        let clear: HarnessUpdateInput =
            serde_json::from_str(r#"{"defaultWorkspace":null,"note":null}"#).unwrap();
        assert_eq!(clear.default_workspace, Some(None));
        assert_eq!(clear.note, Some(None));
        let absent: HarnessUpdateInput = serde_json::from_str("{}").unwrap();
        assert_eq!(absent.default_workspace, None);
        assert_eq!(absent.note, None);
    }
}
