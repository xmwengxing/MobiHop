//! P5.2：`Config` 的 `Debug` **脱敏回归**。
//!
//! `psk` 与 `relay_token` 是长期凭据：一旦进了 `{:?}`（日志 / panic 上下文 /
//! 诊断快照）就等于泄露。这条测试锁住「`Debug` 不输出原文」这个不变量，
//! 防止将来有人为了好调试把 `#[derive(Debug)]` 加回去。

use mobihop_node::config::Config;

const PSK: &str = "psk-SUPER-SECRET-0123456789";
const TOKEN: &str = "relay-token-SUPER-SECRET-abcdef";

fn config_text() -> String {
    format!(
        r#"
network_name = "redaction-test"
psk = "{PSK}"
listen = "127.0.0.1:51820"
virtual_ipv4 = "10.77.0.9/24"
relay_token = "{TOKEN}"
"#
    )
}

#[test]
fn debug_never_prints_psk_or_relay_token() {
    let dir = std::env::temp_dir().join(format!("mobihop-redact-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mobihop.toml");
    std::fs::write(&path, config_text()).unwrap();

    let config = Config::load(&path).expect("配置应可加载");
    let debug = format!("{config:?}");

    assert!(!debug.contains(PSK), "Debug 输出泄露了 psk 原文：{debug}");
    assert!(
        !debug.contains(TOKEN),
        "Debug 输出泄露了 relay token 原文：{debug}"
    );
    // 必须仍然可诊断：脱敏占位而非整段消失。
    assert!(
        debug.contains("Redacted"),
        "脱敏后应保留 Redacted 占位便于诊断：{debug}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
