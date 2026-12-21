//! Phase D（N5）：声明式意图（desired state）与 `plan / apply` 契约。
//!
//! 现状是「命令 + 重启」：改 ACL 底线、Agent 白名单、MTU 只能逐字段手改 TOML 或点配方。
//! 意图层把**想要的状态**写成一份文件，先 `plan` 看「将改什么、影响谁」，再 `apply`
//! 原子写入（沿用 [`crate::config::NodeConfigStore`] 的 revision 校验与回滚快照）。
//!
//! 纪律（与安全直接相关）：
//! - 只开放**安全可写子集**：ACL 底线、Agent 白名单 / 授权目录 / 命令只读、隧道 MTU。
//!   **不接受** PSK、身份私钥、`network_name`、`listen`、`seeds` —— 这些字段决定
//!   「连到哪张网、以什么身份连」，写错会直接失去控制面可达性。
//! - 未知字段**一律报错**（`deny_unknown_fields`），不做“猜你想要”的容错。
//! - `plan` 只读：不写盘、不触碰秘密；`apply` 必须显式确认（见 CLI 的 `--yes`）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::presets::PresetChange;

/// 意图文件格式版本。字段语义变化时才 +1；旧版本文件一律拒绝。
pub const INTENT_VERSION: u32 = 1;

/// 默认意图文件名（`mobihop plan` 未给 `--file` 时的查找目标）。
pub const DEFAULT_INTENT_FILE: &str = "mobihop.intent.toml";

/// 声明式意图文档（TOML）。
///
/// ```toml
/// version = 1
/// mtu = 1380
/// acl_require_default_deny = true
/// acl_forbid_any_allow = true
/// acl_max_allow_rules = 32
/// agent_allowed_callers = ["0011223344556677"]
/// agent_allowed_dirs = ["/srv/share"]
/// agent_read_only_commands = true
/// agent_home = "/home/agent"
///
/// [agent_session_env]
/// HOME = "/home/agent"
/// ```
///
/// 字段与 `node.toml` 同名，**未写出的字段保持现状**（不是“清空”）；要把列表清空
/// 就显式写 `[]`。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    /// 格式版本；缺省视为 [`INTENT_VERSION`]。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_require_default_deny: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_forbid_any_allow: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_max_allow_rules: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_allowed_callers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_allowed_dirs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_read_only_commands: Option<bool>,
    /// **智能体会话使用的用户主目录**（D-P1-03）。
    ///
    /// 节点以服务账户运行时，Agent CLI 找不到用户态的 HOME / 凭据目录，
    /// 表现为「进程起来了但永远不出结果」。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_home: Option<String>,
    /// **智能体会话默认环境变量**（D-P1-03）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_env: Option<BTreeMap<String, String>>,
}

impl DesiredState {
    /// 解析 TOML 意图文件。错误信息**不含源行**（意图文件也可能被用户贴进秘密）。
    pub fn parse(text: &str) -> Result<Self, String> {
        let state: Self = toml::from_str(text).map_err(|e| {
            // toml 的错误带行列，但不回显内容本身；只保留原因部分。
            format!("意图文件解析失败：{}", first_line(&e.to_string()))
        })?;
        state.validate()?;
        Ok(state)
    }

    /// 静态校验：版本、区间、节点 ID 形状、路径非空。
    pub fn validate(&self) -> Result<(), String> {
        if let Some(v) = self.version {
            if v != INTENT_VERSION {
                return Err(format!(
                    "不支持的意图版本 {v}（当前只接受 {INTENT_VERSION}）"
                ));
            }
        }
        if self.is_empty() {
            return Err("意图文件没有声明任何字段（只写 version 不算意图）".into());
        }
        if let Some(mtu) = self.mtu {
            // 上限与节点配置校验一致：MAX_FRAME - AEAD 标签 = 1384。
            if !(1280..=1384).contains(&mtu) {
                return Err(format!(
                    "mtu {mtu} 超出允许区间 1280–1384（受隧道帧上限约束）"
                ));
            }
        }
        if let Some(max) = self.acl_max_allow_rules {
            if max == 0 {
                return Err("acl_max_allow_rules 不能为 0（那会拒绝任何 Allow 规则）".into());
            }
            if max > 4096 {
                return Err(format!("acl_max_allow_rules {max} 过大（上限 4096）"));
            }
        }
        if let Some(callers) = &self.agent_allowed_callers {
            if callers.len() > 256 {
                return Err("agent_allowed_callers 条目过多（上限 256）".into());
            }
            for c in callers {
                let ok = c.len() == 16 && c.chars().all(|ch| ch.is_ascii_hexdigit());
                if !ok {
                    return Err(format!("智能体调用方必须是 16 位十六进制 NodeId：{c}"));
                }
            }
        }
        if let Some(dirs) = &self.agent_allowed_dirs {
            if dirs.len() > 64 {
                return Err("agent_allowed_dirs 条目过多（上限 64）".into());
            }
            for d in dirs {
                if d.trim().is_empty() {
                    return Err("agent_allowed_dirs 不能包含空路径".into());
                }
            }
        }
        if let Some(home) = &self.agent_home {
            if home.trim().is_empty() {
                return Err("agent_home 不能为空路径".into());
            }
        }
        if let Some(env) = &self.agent_session_env {
            if env.len() > 64 {
                return Err("agent_session_env 条目过多（上限 64）".into());
            }
            for (key, value) in env {
                // D-P1-03（复审 P2-3）：变量名收窄到 `[A-Za-z_][A-Za-z0-9_]*`，
                // 与节点侧 `Config::validate_static` 保持同口径，
                // 避免「意图文件校验通过、节点启动后所有智能体会话建不起来」。
                if key.is_empty() {
                    return Err("agent_session_env 的变量名不能为空".into());
                }
                let mut chars = key.chars();
                let first = chars.next().unwrap();
                if !(first.is_ascii_alphabetic() || first == '_') {
                    return Err(format!(
                        "agent_session_env 的变量名 {key:?} 非法（必须以字母或下划线开头）"
                    ));
                }
                if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(format!(
                        "agent_session_env 的变量名 {key:?} 非法（只允许字母、数字与下划线）"
                    ));
                }
                if value.len() > 4096 {
                    return Err(format!("agent_session_env[{key}] 的值过长（上限 4096）"));
                }
                if value.contains('\0') {
                    return Err(format!("agent_session_env[{key}] 的值不能包含 NUL 字符"));
                }
            }
        }
        Ok(())
    }

    /// 是否一个字段都没声明。
    pub fn is_empty(&self) -> bool {
        self.mtu.is_none()
            && self.acl_require_default_deny.is_none()
            && self.acl_forbid_any_allow.is_none()
            && self.acl_max_allow_rules.is_none()
            && self.agent_allowed_callers.is_none()
            && self.agent_allowed_dirs.is_none()
            && self.agent_read_only_commands.is_none()
            && self.agent_home.is_none()
            && self.agent_session_env.is_none()
    }
}

/// `plan` 的结果：只读差异预览（不写盘、不含秘密）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentPlan {
    /// 意图文件来源（路径或 `<stdin>`）。
    pub source: String,
    /// 生成计划时读取到的配置 revision；`apply` 时用同一值做乐观并发校验。
    pub revision: String,
    /// 意图文档本身是否合法（语义错误在 `errors` 里，不抛 500）。
    pub valid: bool,
    pub errors: Vec<String>,
    /// 字段级差异；为空且 `valid` ⇒ 目标状态已经满足。
    pub changes: Vec<PresetChange>,
    /// 是否无需任何写入（“无差异”）。
    pub unchanged: bool,
    /// 变更是否需要重启节点才生效（当前所有可写字段都需要）。
    pub requires_restart: bool,
    /// 固定提示：说明 `plan` 不改任何东西。
    pub note: String,
}

/// 给用户看的固定提示语（避免前端/CLI 各自编造口径）。
pub const PLAN_NOTE: &str = "plan 只读取当前配置并计算差异，不改动磁盘上的任何文件；apply 才会写入（并保留上一版回滚快照）。";

/// `apply` 的结果。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentApplyResult {
    pub source: String,
    /// 写入前的 revision。
    pub previous_revision: String,
    /// 写入后的 revision。
    pub revision: String,
    pub changes: Vec<PresetChange>,
    pub requires_restart: bool,
    /// 是否保留了可回滚快照。
    pub rollback_available: bool,
    pub applied_at_ms: u64,
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_document() {
        let text = r#"
version = 1
mtu = 1380
acl_require_default_deny = true
acl_forbid_any_allow = true
acl_max_allow_rules = 32
agent_allowed_callers = ["0011223344556677"]
agent_allowed_dirs = ["/srv/share"]
agent_read_only_commands = true
"#;
        let s = DesiredState::parse(text).unwrap();
        assert_eq!(s.mtu, Some(1380));
        assert_eq!(s.acl_max_allow_rules, Some(32));
        assert_eq!(s.agent_allowed_callers.as_ref().unwrap().len(), 1);
        assert!(!s.is_empty());
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = DesiredState::parse("psk = \"oops\"\nmtu = 1400\n").unwrap_err();
        assert!(err.contains("解析失败"), "{err}");
    }

    #[test]
    fn rejects_unsupported_version() {
        let err = DesiredState::parse("version = 2\nmtu = 1400\n").unwrap_err();
        assert!(err.contains("不支持的意图版本"), "{err}");
    }

    #[test]
    fn rejects_empty_document() {
        let err = DesiredState::parse("version = 1\n").unwrap_err();
        assert!(err.contains("没有声明任何字段"), "{err}");
    }

    #[test]
    fn validates_ranges_and_node_ids() {
        assert!(DesiredState::parse("mtu = 900\n").is_err());
        assert!(DesiredState::parse("mtu = 1600\n").is_err());
        assert!(DesiredState::parse("acl_max_allow_rules = 0\n").is_err());
        assert!(DesiredState::parse("agent_allowed_callers = [\"not-a-node\"]\n").is_err());
        assert!(DesiredState::parse("agent_allowed_dirs = [\"  \"]\n").is_err());
    }

    #[test]
    fn empty_list_is_an_explicit_intent() {
        let s = DesiredState::parse("agent_allowed_callers = []\n").unwrap();
        assert_eq!(s.agent_allowed_callers, Some(Vec::new()));
        assert!(!s.is_empty());
    }

    /// D-P1-03：智能体会话环境与主目录也是可声明的意图字段。
    #[test]
    fn parses_agent_session_env_intent() {
        let s = DesiredState::parse(
            "agent_home = \"/home/agent\"\n\n[agent_session_env]\nHOME = \"/home/agent\"\nOPENCODE_API_KEY = \"k\"\n",
        )
        .unwrap();
        assert_eq!(s.agent_home.as_deref(), Some("/home/agent"));
        assert_eq!(
            s.agent_session_env
                .as_ref()
                .unwrap()
                .get("HOME")
                .map(String::as_str),
            Some("/home/agent")
        );
        assert!(!s.is_empty());
    }

    #[test]
    fn rejects_invalid_agent_session_env() {
        assert!(DesiredState::parse("agent_home = \"  \"\n").is_err());
        assert!(DesiredState::parse("[agent_session_env]\n\"\" = \"x\"\n").is_err());
    }
}
