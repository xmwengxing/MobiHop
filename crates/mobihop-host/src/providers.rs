//! A1：厂商目录 —— 核心内置的**厂商知识**唯一真源。
//!
//! 原先这些知识散落在两处、且互不一致：
//! - 前端 `RemoteAgentView` 硬编码的 `PROVIDER_META`（显示名 + 默认 argv）；
//! - `plugins/remote-agent` 的 `providers.rs` / `model.rs`（12 项能力矩阵、安装探测），
//!   而该插件的 `agent-request` 从未被产品调用，等于死代码。
//!
//! 现在统一到核心：会话由核心 `SessionManager` 创建，厂商的「怎么启动 / 真的支持什么」
//! 也由核心回答，前端只渲染后端给的目录。
//!
//! 纪律（沿用插件 README 的硬规则）：**能力位必须如实反映厂商真实能力**，
//! 不得为了让界面统一而把不存在的能力标 `true`；未接线的能力即使声明为真，
//! 对应接口也必须返回明确的「不可用」，不伪造成功。

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// 统一厂商能力（12 项）。
///
/// 每一项都反映厂商**当前公开接口**的真实能力；实现未接线时能力位仍按事实声明，
/// 但对应接口返回明确的「不可用」。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgentCapabilities {
    /// 原生 TUI（可经 PTY 接入）。
    pub tui: bool,
    /// 厂商自带浏览器 UI（可经 Web 反代暴露）。
    pub native_web_ui: bool,
    /// 原生 RPC（如 Pi `--mode rpc`、DSH SDK JSON-RPC、ACP）。
    pub native_rpc: bool,
    /// 原生 HTTP API（如 OpenCode `/api/*`）。
    pub native_http_api: bool,
    /// 创建会话。
    pub session_create: bool,
    /// 恢复既有会话。
    pub session_resume: bool,
    /// 列出会话。
    pub session_list: bool,
    /// 流式事件。
    pub stream_events: bool,
    /// 审批事件（须交给目标智能体的原生授权机制）。
    pub approval_events: bool,
    /// 文件 / 工作区操作。
    pub file_operations: bool,
    /// 中断任务。
    pub session_interrupt: bool,
    /// 终止会话。
    pub session_terminate: bool,
}

/// 一个可用的厂商适配。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
    /// 与 `SessionSpec.provider` / `allowed_providers` 对应的稳定 id。
    pub id: &'static str,
    /// 界面显示名。
    pub label: &'static str,
    /// 默认 argv（**数组**，永不拼 shell 字符串）。
    pub default_argv: Vec<String>,
    /// 12 项能力（如实声明）。
    pub capabilities: AgentCapabilities,
    /// 是否为官方厂商适配（`shell` 是通用夹具，`acp` 是通用协议）。
    pub official: bool,
    /// 调用方必须显式给 argv（通用适配不猜厂商命令）。
    pub requires_explicit_argv: bool,
    /// 备注（例如「开发预览版，接口可能变」）。
    pub note: Option<&'static str>,
}

const OPENCODE: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: true,
    native_rpc: false, // 公开接口是 HTTP `/api/*`，不是独立 RPC
    native_http_api: true,
    session_create: true,
    session_resume: true,
    session_list: true,
    stream_events: true,
    approval_events: true,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const PI: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false, // 无原生 Web UI，不得谎报
    native_rpc: true,     // `pi --mode rpc`
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: true,
    stream_events: true,
    approval_events: false, // 扩展 UI 对话框不等同审批事件
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const DEEPSEEK_HARNESS: AgentCapabilities = AgentCapabilities {
    tui: false, // 无原生 TUI，任何地方都不得标 true
    native_web_ui: true,
    native_rpc: true, // SDK JSON-RPC / ACP
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: true,
    stream_events: true,
    approval_events: true,
    file_operations: false,
    session_interrupt: true,
    session_terminate: false, // 预览版不承诺稳定终止
};

const CLAUDE_CODE: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false, // 官方 Remote Control 走云端，无本地 Web 服务
    native_rpc: false,
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const CODEX: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false, // 独立官方 Web UI 未开放，仅 CLI/TUI 与 app-server
    native_rpc: false,
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const GEMINI_CLI: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false,
    native_rpc: true, // 支持 ACP
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const QWEN_CODE: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false,
    native_rpc: true, // 支持 ACP
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const CURSOR_AGENT: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false, // 云端 handoff 走远端服务，无本地 WebUI
    native_rpc: false,
    native_http_api: false,
    session_create: true,
    session_resume: true,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: true,
    session_interrupt: true,
    session_terminate: true,
};

const ACP: AgentCapabilities = AgentCapabilities {
    tui: false,
    native_web_ui: false,
    native_rpc: true, // ACP 是 JSON-RPC over stdio
    native_http_api: false,
    session_create: true,
    session_resume: false, // 跨进程恢复未接线
    session_list: false,   // ACP 没有稳定 list-all，不伪造空列表
    stream_events: true,
    approval_events: false, // 核心默认拒绝审批，不向 UI 谎报可审批
    file_operations: false,
    session_interrupt: true,
    session_terminate: true,
};

const SHELL: AgentCapabilities = AgentCapabilities {
    tui: true,
    native_web_ui: false,
    native_rpc: false,
    native_http_api: false,
    session_create: true,
    session_resume: false,
    session_list: false,
    stream_events: true,
    approval_events: false,
    file_operations: false,
    session_interrupt: true,
    session_terminate: true,
};

/// 目录里的全部厂商（顺序即界面默认顺序，对应 Phase R-1 第一轮 8 款主流 + 通用 ACP / Shell）。
pub fn catalog() -> Vec<ProviderInfo> {
    vec![
        ProviderInfo {
            id: "opencode",
            label: "OpenCode",
            default_argv: vec!["opencode".into()],
            capabilities: OPENCODE,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "deepseek-harness",
            label: "DeepSeek Harness",
            // 无原生 TUI：默认用官方 Web profile 启动。
            default_argv: vec![
                "npx".into(),
                "@deepseek-ai/dsh".into(),
                "web".into(),
                "--no-open".into(),
            ],
            capabilities: DEEPSEEK_HARNESS,
            official: true,
            requires_explicit_argv: false,
            note: Some("无原生 TUI；开发预览版，Web 模式拒绝 0.0.0.0，建议经回环隧道接入"),
        },
        ProviderInfo {
            id: "claude-code",
            label: "Claude Code",
            default_argv: vec!["claude".into()],
            capabilities: CLAUDE_CODE,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "codex",
            label: "OpenAI Codex CLI",
            default_argv: vec!["codex".into()],
            capabilities: CODEX,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "gemini-cli",
            label: "Gemini CLI",
            default_argv: vec!["gemini".into()],
            capabilities: GEMINI_CLI,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "pi",
            label: "Pi",
            default_argv: vec!["pi".into()],
            capabilities: PI,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "qwen-code",
            label: "Qwen Code",
            default_argv: vec!["qwen".into()],
            capabilities: QWEN_CODE,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "cursor-agent",
            label: "Cursor Agent CLI",
            default_argv: vec!["cursor-agent".into()],
            capabilities: CURSOR_AGENT,
            official: true,
            requires_explicit_argv: false,
            note: None,
        },
        ProviderInfo {
            id: "acp",
            label: "ACP（通用）",
            // 通用 ACP 不猜厂商命令：调用方必须显式提供 argv。
            default_argv: Vec::new(),
            capabilities: ACP,
            official: false,
            requires_explicit_argv: true,
            note: Some("需要自行填写智能体的启动命令（stdio JSON-RPC）"),
        },
        ProviderInfo {
            id: "shell",
            label: "Shell（通用）",
            default_argv: if cfg!(windows) {
                vec![
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                    "-NoLogo".into(),
                    // 屏蔽用户 PowerShell profile（如受限执行策略下的 Microsoft.PowerShell_profile.ps1），
                    // 否则 Windows 通用 Shell 会话启动即报 PSSecurityException 且无法进入提示符。
                    "-NoProfile".into(),
                ]
            } else {
                vec!["/bin/bash".into(), "-l".into()]
            },
            capabilities: SHELL,
            official: false,
            requires_explicit_argv: false,
            note: None,
        },
    ]
}

/// 按 id 查厂商。
pub fn provider(id: &str) -> Option<ProviderInfo> {
    catalog().into_iter().find(|p| p.id == id)
}

/// 厂商的默认 argv（未知 provider 返回 `None`，不猜测）。
pub fn default_argv(id: &str) -> Option<Vec<String>> {
    provider(id).map(|p| p.default_argv)
}

/// 安装探测结果（**不猜测**：探测不到就是 `installed: false` + 原因）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallationStatus {
    pub provider_id: String,
    /// 是否探测到可执行文件。
    pub installed: bool,
    /// 版本字符串（探测命令输出的第一行；拿不到就是 `None`，不伪造）。
    pub version: Option<String>,
    /// 探测用的命令（便于用户自己复现）。
    pub probe_command: Vec<String>,
    /// 未安装时的原因摘要。
    pub error: Option<String>,
}

/// 探测超时（厂商 CLI 的 `--version` 应当秒回）。
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// 探测某厂商是否已安装（跑一次 `<argv0> --version`，超时即判未安装）。
///
/// 只做**只读**探测：不改 PATH、不写文件、不起服务；厂商二进制名只是约定，
/// 实际安装位置由用户环境决定。
pub async fn probe_installation(id: &str) -> InstallationStatus {
    let Some(info) = provider(id) else {
        return InstallationStatus {
            provider_id: id.to_string(),
            installed: false,
            version: None,
            probe_command: Vec::new(),
            error: Some(format!("未知 provider: {id}")),
        };
    };
    if info.default_argv.is_empty() {
        return InstallationStatus {
            provider_id: id.to_string(),
            installed: false,
            version: None,
            probe_command: Vec::new(),
            error: Some("该 provider 需要调用方显式提供启动命令，无法探测".into()),
        };
    }
    let mut probe_command = info.default_argv.clone();
    probe_command.push("--version".into());
    let mut command = tokio::process::Command::new(&probe_command[0]);
    command
        .args(&probe_command[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(PROBE_TIMEOUT, command.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let version = text.lines().next().map(|line| line.trim().to_string());
            InstallationStatus {
                provider_id: id.to_string(),
                installed: true,
                version: version.filter(|v| !v.is_empty()),
                probe_command,
                error: None,
            }
        }
        Ok(Ok(output)) => InstallationStatus {
            provider_id: id.to_string(),
            installed: false,
            version: None,
            probe_command,
            error: Some(format!("探测命令退出码 {:?}", output.status.code())),
        },
        Ok(Err(error)) => InstallationStatus {
            provider_id: id.to_string(),
            installed: false,
            version: None,
            probe_command,
            error: Some(format!("无法启动探测命令: {error}")),
        },
        Err(_) => InstallationStatus {
            provider_id: id.to_string(),
            installed: false,
            version: None,
            probe_command,
            error: Some(format!("探测超时（{}s）", PROBE_TIMEOUT.as_secs())),
        },
    }
}

/// 探测命令的可执行文件路径（仅用于展示；`None` = 需要调用方给命令）。
pub fn probe_executable(id: &str) -> Option<PathBuf> {
    provider(id)
        .and_then(|p| p.default_argv.first().map(PathBuf::from))
        .filter(|path| path.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_unique_and_round_trip() {
        let all = catalog();
        let mut ids: Vec<&str> = all.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), all.len(), "provider id 必须唯一");
        for info in &all {
            assert_eq!(provider(info.id).as_ref(), Some(info));
        }
        assert!(provider("nope").is_none());
    }

    #[test]
    fn every_default_argv_is_an_array_without_shell_connectors() {
        for info in catalog() {
            if info.requires_explicit_argv {
                assert!(info.default_argv.is_empty(), "{} 不应猜测启动命令", info.id);
                continue;
            }
            assert!(!info.default_argv.is_empty(), "{} 缺少默认 argv", info.id);
            assert!(
                !info
                    .default_argv
                    .iter()
                    .any(|arg| arg.contains("&&") || arg.contains(';') || arg.contains('|')),
                "{} 的 argv 不得含 shell 连接符",
                info.id
            );
        }
    }

    /// 只有 OpenCode 与 DeepSeek Harness 声明厂商 Web UI；Pi / ACP / Shell 不得谎报。
    #[test]
    fn web_ui_declaration_matches_vendor_facts() {
        for info in catalog() {
            let expected = matches!(info.id, "opencode" | "deepseek-harness");
            assert_eq!(
                info.capabilities.native_web_ui, expected,
                "{} 的 native_web_ui 与事实不符",
                info.id
            );
        }
    }

    #[test]
    fn windows_shell_does_not_load_user_profile() {
        if cfg!(windows) {
            let shell = provider("shell").expect("shell provider");
            assert!(
                shell
                    .default_argv
                    .iter()
                    .any(|arg| arg.eq_ignore_ascii_case("-NoProfile")),
                "Windows 通用 Shell 必须带 -NoProfile，避免执行策略拦截 profile.ps1"
            );
        }
    }

    #[test]
    fn deepseek_harness_never_claims_a_native_tui() {
        let info = provider("deepseek-harness").unwrap();
        assert!(!info.capabilities.tui);
        assert!(info.capabilities.native_web_ui);
        assert!(info.note.is_some(), "预览版必须带备注");
    }

    /// 目录必须覆盖 `DEFAULT_ALLOWED_PROVIDERS`（否则白名单里的 provider 查不到默认 argv）。
    #[test]
    fn catalog_covers_the_default_allowlist() {
        for id in crate::DEFAULT_ALLOWED_PROVIDERS {
            assert!(provider(id).is_some(), "白名单里的 {id} 不在厂商目录里");
        }
    }

    #[tokio::test]
    async fn probing_an_unknown_provider_reports_the_reason() {
        let status = probe_installation("nope").await;
        assert!(!status.installed);
        assert!(status.error.unwrap().contains("未知 provider"));
    }

    #[tokio::test]
    async fn probing_a_provider_that_needs_explicit_argv_does_not_guess() {
        let status = probe_installation("acp").await;
        assert!(!status.installed);
        assert!(status.probe_command.is_empty());
        assert!(status.error.unwrap().contains("显式提供"));
    }

    /// 探测真实存在的可执行文件（本机 shell）：installed=true 或至少给出明确原因。
    #[tokio::test]
    async fn probing_the_shell_provider_is_honest() {
        let status = probe_installation("shell").await;
        if status.installed {
            assert!(status.error.is_none());
        } else {
            assert!(status.error.is_some(), "未安装必须给原因，不留空白");
        }
    }
}
