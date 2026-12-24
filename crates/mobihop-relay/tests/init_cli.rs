//! `mobihop-relay --init` / `--print-node-id` 的行为契约（部署闭环的前置）。
//!
//! 三条不变量：
//!   1. **NodeId 稳定**：同一 `data_dir` 重跑 `--init`、以及 `--print-node-id`，必须是同一个值；
//!   2. **令牌稳定**：重跑 `--init` 不换令牌（否则已发出的节点配置全部作废）；
//!   3. **只读命令不写盘**：`--print-node-id` 在没初始化的目录里必须失败且不生成身份。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mobihop-relay");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("系统时间早于 UNIX 纪元")
            .as_nanos();
        let mut path = std::env::temp_dir();
        path.push(format!(
            "mh-relay-init-{}-{tag}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("创建临时目录");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn str(&self) -> &str {
        self.0.to_str().expect("临时目录必须是 UTF-8 路径")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("启动 mobihop-relay")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// 取 `KEY=VALUE` 形式的一行（`--init` 输出是 客户端面板的解析契约）。
fn field(out: &str, key: &str) -> Option<String> {
    out.lines().find_map(|line| {
        line.strip_prefix(key)
            .map(|rest| rest.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[test]
fn init_blind_is_stable_and_print_node_id_matches() {
    let dir = TempDir::new("blind");
    let data_dir = dir.str();

    let first = run(&["--init", "--relay-only", "--data-dir", data_dir]);
    assert!(first.status.success(), "stderr={}", stderr(&first));
    let out1 = stdout(&first);
    let id1 = field(&out1, "MOBIHOP_RELAY_NODE_ID=")
        .unwrap_or_else(|| panic!("--init 输出缺少 MOBIHOP_RELAY_NODE_ID：\n{out1}"));
    assert_eq!(id1.len(), 16, "NodeId 必须是 16 hex：{id1}");
    assert!(is_hex(&id1));
    assert!(out1.contains("[[relays]]"), "缺少 node.toml 片段：\n{out1}");
    assert!(
        out1.contains("blind   = true"),
        "盲中继必须给 blind 标记：\n{out1}"
    );
    assert!(
        !out1.contains("MOBIHOP_RELAY_TOKEN="),
        "盲中继不该生成令牌：\n{out1}"
    );
    // 未给 --public-addr 时必须明确提示怎么填，不能静默输出一个假地址。
    assert!(!out1.contains("MOBIHOP_RELAY_ADDR="), "\n{out1}");
    assert!(out1.contains("未给 --public-addr"), "\n{out1}");

    let second = run(&["--init", "--relay-only", "--data-dir", data_dir]);
    assert!(second.status.success(), "stderr={}", stderr(&second));
    let id2 = field(&stdout(&second), "MOBIHOP_RELAY_NODE_ID=").expect("第二次 --init 缺少 NodeId");
    assert_eq!(id1, id2, "重跑 --init 不允许改变 NodeId");

    let printed = run(&["--print-node-id", "--data-dir", data_dir]);
    assert!(printed.status.success(), "stderr={}", stderr(&printed));
    assert_eq!(stdout(&printed).trim(), id1);
}

#[test]
fn print_node_id_without_init_fails_and_creates_nothing() {
    let dir = TempDir::new("empty");
    let out = run(&["--print-node-id", "--data-dir", dir.str()]);
    assert!(!out.status.success(), "没有身份时必须失败");
    assert!(
        stderr(&out).contains("--init"),
        "错误信息要指向 --init：{}",
        stderr(&out)
    );
    assert!(
        !dir.path().join("identity.key").exists(),
        "只读命令不得生成身份"
    );
    assert!(
        !dir.path().join("tunnel.key").exists(),
        "只读命令不得生成密钥"
    );
}

#[test]
fn token_mode_generates_once_and_reuses_it() {
    let dir = TempDir::new("token");
    let data_dir = dir.str();

    let first = run(&["--init", "--data-dir", data_dir]);
    assert!(first.status.success(), "stderr={}", stderr(&first));
    let out1 = stdout(&first);
    let token1 = field(&out1, "MOBIHOP_RELAY_TOKEN=")
        .unwrap_or_else(|| panic!("令牌模式必须输出 MOBIHOP_RELAY_TOKEN：\n{out1}"));
    assert!(token1.len() >= 32, "令牌太短：{}", token1.len());
    assert!(is_hex(&token1), "令牌应为 hex：{token1}");
    assert!(
        out1.contains(&format!("token   = \"{token1}\"")),
        "node.toml 片段必须带上令牌：\n{out1}"
    );

    let token_file = dir.path().join("relay.token");
    assert_eq!(
        fs::read_to_string(&token_file).expect("令牌应落盘").trim(),
        token1
    );

    let second = run(&["--init", "--data-dir", data_dir]);
    assert!(second.status.success(), "stderr={}", stderr(&second));
    let out2 = stdout(&second);
    assert_eq!(
        field(&out2, "MOBIHOP_RELAY_TOKEN=").as_deref(),
        Some(token1.as_str()),
        "重跑 --init 不允许换令牌"
    );
    assert!(out2.contains("沿用已有令牌"), "\n{out2}");
}

/// 真实 `--init` 二进制输出 → 共享契约解析器 端到端往返测试。
/// 防止测试夹具与真实输出格式（如 `blind = true  # 注释`）再次漂移。
#[test]
fn real_init_output_roundtrips_through_shared_parser() {
    let blind_dir = TempDir::new("roundtrip-blind");
    let out = run(&[
        "--init",
        "--relay-only",
        "--listen",
        "0.0.0.0:52018",
        "--public-addr",
        "203.0.113.10:52018",
        "--data-dir",
        blind_dir.str(),
    ]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    let parsed = mhop_relay_contract::parse_relay_output(&text);
    assert!(
        parsed.ok,
        "盲中继真实输出必须解析可回填：{parsed:?}\n{text}"
    );
    assert!(parsed.blind, "真实盲中继输出不得被解析成非盲：\n{text}");
    assert_eq!(parsed.addr.as_deref(), Some("203.0.113.10:52018"));
    assert_eq!(
        parsed.node_id.as_deref(),
        field(&text, "MOBIHOP_RELAY_NODE_ID=").as_deref()
    );
    assert!(parsed.relay_token.is_none());

    let token_dir = TempDir::new("roundtrip-token");
    let t_out = run(&[
        "--init",
        "--listen",
        "0.0.0.0:52019",
        "--public-addr",
        "203.0.113.11:52019",
        "--data-dir",
        token_dir.str(),
    ]);
    assert!(t_out.status.success(), "stderr={}", stderr(&t_out));
    let t_text = stdout(&t_out);
    let tparsed = mhop_relay_contract::parse_relay_output(&t_text);
    assert!(
        tparsed.ok && !tparsed.blind,
        "令牌中继真实输出解析失败：{tparsed:?}\n{t_text}"
    );
    assert_eq!(tparsed.addr.as_deref(), Some("203.0.113.11:52019"));
    assert_eq!(
        tparsed.relay_token.as_deref(),
        field(&t_text, "MOBIHOP_RELAY_TOKEN=").as_deref(),
        "解析出的令牌必须与真实二进制输出的令牌一致"
    );
    assert_eq!(
        tparsed.node_id.as_deref(),
        field(&t_text, "MOBIHOP_RELAY_NODE_ID=").as_deref()
    );
}

#[test]
fn explicit_token_is_persisted_and_short_one_rejected() {
    let dir = TempDir::new("explicit");
    let data_dir = dir.str();

    let short = run(&["--init", "--token", "short", "--data-dir", data_dir]);
    assert!(!short.status.success(), "短令牌必须被拒绝");
    assert!(stderr(&short).contains("至少"), "{}", stderr(&short));

    let ok = run(&[
        "--init",
        "--token",
        "relay-token-2026-ok",
        "--data-dir",
        data_dir,
    ]);
    assert!(ok.status.success(), "stderr={}", stderr(&ok));
    assert_eq!(
        fs::read_to_string(dir.path().join("relay.token"))
            .expect("显式令牌也要落盘")
            .trim(),
        "relay-token-2026-ok"
    );
    // 输出里不能再出现「自动生成」的说法。
    assert!(!stdout(&ok).contains("本次自动生成"));
}

#[test]
fn public_addr_is_echoed_for_client_backfill() {
    let dir = TempDir::new("addr");
    let out = run(&[
        "--init",
        "--relay-only",
        "--public-addr",
        "203.0.113.10:51820",
        "--data-dir",
        dir.str(),
    ]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert_eq!(
        field(&text, "MOBIHOP_RELAY_ADDR=").as_deref(),
        Some("203.0.113.10:51820")
    );
    assert!(text.contains("addr    = \"203.0.113.10:51820\""));
}

#[test]
fn print_node_id_rejects_run_flags() {
    let dir = TempDir::new("flags");
    let out = run(&["--print-node-id", "--relay-only", "--data-dir", dir.str()]);
    assert!(!out.status.success(), "--print-node-id 不接受运行参数");
    assert!(stderr(&out).contains("--print-node-id"), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn secrets_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("perms");
    let data_dir = dir.str();
    let out = run(&["--init", "--data-dir", data_dir]);
    assert!(out.status.success(), "stderr={}", stderr(&out));

    for name in ["identity.key", "tunnel.key", "relay.token"] {
        let mode = fs::metadata(dir.path().join(name))
            .unwrap_or_else(|e| panic!("{name} 不存在: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name} 权限应为 0600，实际 {mode:o}");
    }
    let dir_mode = fs::metadata(dir.path())
        .expect("data_dir 存在")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "data_dir 权限应为 0700，实际 {dir_mode:o}");
}
