//! 插件面板逻辑层测试（Node 内置 test runner）。
//!
//! 面板（`plugin/ui/app.js`）的「开启本机被控」失败路径由 JS 测试覆盖：
//! `plugins/remote-desktop/tests/ui/host-start.test.mjs` 直接从**线上那份**
//! `app.js` 里抽取纯逻辑块执行，锁死「失败绝不能被渲染成成功」。
//!
//! 这里用 Node 把那套测试跑起来，使 `cargo test --workspace` 一并覆盖面板逻辑。
//! **本机没有 Node 时如实跳过**（不伪造通过）。

use std::path::PathBuf;
use std::process::Command;

/// 面板逻辑测试文件（相对插件 workspace 根）。
fn panel_test_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("tests")
        .join("ui")
        .join("host-start.test.mjs")
}

#[test]
fn panel_ui_failure_paths_are_never_rendered_as_success() {
    let test_file = panel_test_file();
    assert!(
        test_file.is_file(),
        "面板逻辑测试文件缺失：{}",
        test_file.display()
    );

    // 没有 Node（或 Node 不可用）时如实跳过：环境缺依赖不算通过。
    let probe = Command::new("node").arg("--version").output();
    let Ok(probe) = probe else {
        eprintln!("skip: 本机没有 node，跳过面板逻辑层测试（未验证项）");
        return;
    };
    if !probe.status.success() {
        eprintln!("skip: node 不可用，跳过面板逻辑层测试（未验证项）");
        return;
    }

    let output = Command::new("node")
        .arg("--test")
        .arg(&test_file)
        .output()
        .expect("运行 node --test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "面板逻辑层测试失败：\n{stdout}\n{stderr}"
    );
}
