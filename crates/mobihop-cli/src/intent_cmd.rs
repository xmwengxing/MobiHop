//! Phase D（N5）：`mobihop plan` / `mobihop apply` —— 声明式意图的预览与写入。
//!
//! 为什么放在 CLI 而不是控制台：意图文件属于**部署/审计**动作（可进 Git、可 review），
//! 控制台擅长的是运行时观测与调参。两者共用同一写入实现
//! （[`mobihop_node::config_store::FileConfigStore`] 的 `plan_intent` / `apply_intent`），
//! 因此 revision 校验、原子替换与回滚快照语义完全一致。
//!
//! 纪律：
//! - `plan` **绝不写盘**；
//! - `apply` 必须显式 `--yes`（否则只打印计划并以非零码退出），并默认做 revision 校验；
//! - 输出**不含 PSK / 私钥 / TOML 原文**，只有字段级差异。

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use mhop_rpc::intent::{DesiredState, IntentApplyResult, IntentPlan, DEFAULT_INTENT_FILE};
use mobihop_node::config::Config;
use mobihop_node::config_store::FileConfigStore;

/// 意图文件大小上限（防误把大文件/无限 stdin 灌进内存）。
const MAX_INTENT_BYTES: usize = 4 * 1024 * 1024;

fn read_limited(mut reader: impl Read, what: &str) -> Result<String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((MAX_INTENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("读取 {what} 失败"))?;
    if bytes.len() > MAX_INTENT_BYTES {
        bail!(
            "{what} 过大（超过 {} MiB），拒绝读取",
            MAX_INTENT_BYTES / 1024 / 1024
        );
    }
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{what} 不是合法 UTF-8"))
}

/// 读取并校验意图文件（`-` 表示 stdin）。
fn read_intent(file: &Path) -> Result<(DesiredState, String)> {
    let (text, source) = if file == Path::new("-") {
        let stdin = std::io::stdin();
        (read_limited(stdin.lock(), "stdin")?, "<stdin>".to_string())
    } else {
        let handle = std::fs::File::open(file)
            .with_context(|| format!("读取意图文件失败：{}", file.display()))?;
        let what = format!("意图文件 {}", file.display());
        (read_limited(handle, &what)?, file.display().to_string())
    };
    let desired = DesiredState::parse(&text).map_err(anyhow::Error::msg)?;
    Ok((desired, source))
}

/// 打开配置存储（同时把审计写进 `data_dir/config-audit.jsonl`）。
fn store_for(config: &Path) -> Result<FileConfigStore> {
    if !config.exists() {
        anyhow::bail!("配置文件不存在：{}", config.display());
    }
    let text = std::fs::read_to_string(config)
        .with_context(|| format!("读取配置失败：{}", config.display()))?;
    let parsed: Config = toml::from_str(&text)
        .map_err(|_| anyhow::anyhow!("配置文件解析失败（字段类型或必填项不合法）"))?;
    Ok(FileConfigStore::new(config).with_audit_log(&parsed.data_dir))
}

fn print_plan(plan: &IntentPlan) {
    println!("意图来源：{}", plan.source);
    println!("当前 revision：{}", plan.revision);
    if !plan.valid {
        println!("意图非法：");
        for e in &plan.errors {
            println!("  - {e}");
        }
        return;
    }
    if plan.unchanged {
        println!("无差异：目标状态已经满足，无需写入。");
        return;
    }
    println!("将修改 {} 个字段：", plan.changes.len());
    for c in &plan.changes {
        println!(
            "  - {}（{}）：{} → {}",
            c.field,
            c.label,
            c.from.as_deref().unwrap_or("<未设置>"),
            c.to
        );
    }
    if plan.requires_restart {
        println!("生效方式：写入后需重启节点。");
    }
    println!("{}", plan.note);
}

fn print_applied(out: &IntentApplyResult) {
    println!("已写入：{}", out.source);
    println!("revision：{} → {}", out.previous_revision, out.revision);
    println!("变更字段：{}", out.changes.len());
    for c in &out.changes {
        println!(
            "  - {}（{}）：{} → {}",
            c.field,
            c.label,
            c.from.as_deref().unwrap_or("<未设置>"),
            c.to
        );
    }
    println!(
        "回滚快照：{}",
        if out.rollback_available {
            "已保留（可用 `mobihop` 控制台或配置文件 .prev 恢复）"
        } else {
            "不可用"
        }
    );
    if out.requires_restart {
        println!("生效方式：重启节点后生效。");
    }
}

/// `mobihop plan`。
pub fn run_plan(config: PathBuf, file: Option<PathBuf>, json: bool) -> Result<()> {
    let file = file.unwrap_or_else(|| PathBuf::from(DEFAULT_INTENT_FILE));
    let (desired, source) = read_intent(&file)?;
    let store = store_for(&config)?;
    let plan = store
        .plan_intent(&desired, &source)
        .map_err(anyhow::Error::msg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        print_plan(&plan);
    }
    if !plan.valid {
        anyhow::bail!("意图文件不合法（见上方错误）");
    }
    Ok(())
}

/// `apply` 在读完计划后的决策（拆出来便于单测覆盖所有分支）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyDecision {
    Invalid,
    RevisionMismatch,
    Unchanged,
    NeedConfirm,
    Apply,
}

fn plan_decision(plan: &IntentPlan, yes: bool, expect_revision: Option<&str>) -> ApplyDecision {
    if !plan.valid {
        return ApplyDecision::Invalid;
    }
    if let Some(expected) = expect_revision {
        if expected != plan.revision {
            return ApplyDecision::RevisionMismatch;
        }
    }
    if plan.unchanged {
        return ApplyDecision::Unchanged;
    }
    if !yes {
        return ApplyDecision::NeedConfirm;
    }
    ApplyDecision::Apply
}

/// `mobihop apply`。
pub fn run_apply(
    config: PathBuf,
    file: Option<PathBuf>,
    yes: bool,
    expect_revision: Option<String>,
    json: bool,
) -> Result<()> {
    let file = file.unwrap_or_else(|| PathBuf::from(DEFAULT_INTENT_FILE));
    let (desired, source) = read_intent(&file)?;
    let store = store_for(&config)?;

    // 先算计划：无差异直接说明，避免“写入成功但什么都没变”的假成功。
    let plan = store
        .plan_intent(&desired, &source)
        .map_err(anyhow::Error::msg)?;
    let decision = plan_decision(&plan, yes, expect_revision.as_deref());
    // 非应用分支都要把计划展示出来（--json 也要输出 JSON，便于流水线解析失败原因）。
    if json {
        if decision != ApplyDecision::Apply {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
    } else {
        print_plan(&plan);
    }
    match decision {
        ApplyDecision::Invalid => {
            anyhow::bail!("意图文件不合法（见上方错误）");
        }
        ApplyDecision::RevisionMismatch => {
            anyhow::bail!(
                "当前配置 revision 为 {}，与 --expect-revision {} 不一致（配置已被其他操作修改）",
                plan.revision,
                expect_revision.as_deref().unwrap_or_default()
            );
        }
        ApplyDecision::Unchanged => return Ok(()),
        ApplyDecision::NeedConfirm => {
            anyhow::bail!(
                "写入配置需要显式确认：加 --yes 后重跑（当前只做了预览，未改动任何文件）"
            );
        }
        ApplyDecision::Apply => {}
    }

    // 默认用刚才 plan 的 revision 做乐观并发校验，避免覆盖期间别人做的修改。
    let expected = expect_revision.unwrap_or_else(|| plan.revision.clone());
    let out = store
        .apply_intent(&desired, &source, Some(&expected))
        .map_err(anyhow::Error::msg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print_applied(&out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(valid: bool, unchanged: bool, revision: &str) -> IntentPlan {
        IntentPlan {
            source: "<test>".into(),
            revision: revision.into(),
            valid,
            errors: if valid {
                Vec::new()
            } else {
                vec!["bad".into()]
            },
            changes: Vec::new(),
            unchanged,
            requires_restart: true,
            note: mhop_rpc::intent::PLAN_NOTE.into(),
        }
    }

    #[test]
    fn apply_decision_covers_all_branches() {
        let changed = plan(true, false, "rev-1");
        let unchanged = plan(true, true, "rev-1");
        let invalid = plan(false, false, "rev-1");
        assert_eq!(plan_decision(&invalid, true, None), ApplyDecision::Invalid);
        assert_eq!(
            plan_decision(&changed, true, Some("rev-2")),
            ApplyDecision::RevisionMismatch
        );
        assert_eq!(
            plan_decision(&unchanged, true, Some("rev-2")),
            ApplyDecision::RevisionMismatch,
            "无差异时也必须校验 --expect-revision"
        );
        assert_eq!(
            plan_decision(&unchanged, false, Some("rev-1")),
            ApplyDecision::Unchanged
        );
        assert_eq!(
            plan_decision(&changed, false, None),
            ApplyDecision::NeedConfirm
        );
        assert_eq!(
            plan_decision(&changed, true, Some("rev-1")),
            ApplyDecision::Apply
        );
    }

    #[test]
    fn read_limited_rejects_oversized_input() {
        let ok = read_limited(std::io::Cursor::new(b"hello"), "test").unwrap();
        assert_eq!(ok, "hello");
        let oversized = vec![b'x'; MAX_INTENT_BYTES + 1];
        let error = read_limited(std::io::Cursor::new(oversized), "test").unwrap_err();
        assert!(error.to_string().contains("过大"));
        let invalid_utf8 = read_limited(std::io::Cursor::new([0xff, 0xfe]), "test").unwrap_err();
        assert!(invalid_utf8.to_string().contains("UTF-8"));
    }
}
