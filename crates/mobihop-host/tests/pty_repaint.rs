//! Windows 全屏程序重绘（ConPTY）集成测试。
//!
//! 目的：证明 **PTY 层自己应答终端查询** 之后，整屏重绘类程序（这里用 PowerShell 的
//! `[Console]::Clear()` + `SetCursorPosition()` 连续画两遍整屏来模拟 TUI）能正常画完、
//! 正常退出，不需要客户端（xterm.js / 板端）参与应答 `ESC[6n`。
//!
//! 只在 Windows 上编译：Linux 用真实 pty，没有 ConPTY 的启动期查询语义。

#![cfg(windows)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use mobihop_host::process::ProcessSpec;
use mobihop_host::pty::{PtyEvent, PtySession, PtySpec};

/// 画两遍整屏：每轮先清屏，再逐行定位并写标记；最后写结束标记。
const SCRIPT: &str = "$ErrorActionPreference='Stop'; \
    $rows=[Math]::Max(4,[Console]::WindowHeight-2); \
    foreach ($round in 1,2) { \
      [Console]::Clear(); \
      for ($r=0; $r -lt $rows; $r++) { \
        [Console]::SetCursorPosition(0,$r); \
        Write-Host ('round{0}-row{1}' -f $round,$r) \
      } \
    }; \
    Write-Host 'repaint-complete'";

/// `-EncodedCommand`（UTF-16LE + base64）：绕过 ConPTY 启动时对长参数的引号拼接。
fn encoded_command(script: &str) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let mut utf16 = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    B64.encode(utf16)
}

/// ConPTY 里用裸 `powershell` 会命中 Win32 PATH 搜索的解析差异（`CreateProcessW`
/// 报 access denied），所以按 `%SystemRoot%` 拼绝对路径。
fn powershell_path() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let full = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    if std::path::Path::new(&full).exists() {
        full
    } else {
        "powershell".to_string()
    }
}

fn spec() -> PtySpec {
    PtySpec {
        command: ProcessSpec {
            argv: vec![
                powershell_path(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-EncodedCommand".into(),
                encoded_command(SCRIPT),
            ],
            cwd: None,
            env: BTreeMap::new(),
            stdin_mode: Default::default(),
        },
        cols: Some(80),
        rows: Some(24),
        scrollback_bytes: None,
    }
}

/// 收集原始字节直到出现 `want` 或超时（测试不做任何终端应答）。
fn collect(pty: &PtySession, want: &str, timeout: Duration) -> Vec<u8> {
    let (history, mut rx) = pty.subscribe();
    let mut out = history;
    let deadline = Instant::now() + timeout;
    while !String::from_utf8_lossy(&out).contains(want) && Instant::now() < deadline {
        match rx.try_recv() {
            Ok(PtyEvent::Data(bytes)) => out.extend_from_slice(&bytes),
            Ok(PtyEvent::Exit(_)) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                std::thread::sleep(Duration::from_millis(30))
            }
            Err(_) => break,
        }
    }
    out
}

#[test]
fn full_screen_repaint_works_without_client_answered_queries() {
    let pty = PtySession::spawn(&spec()).unwrap();
    let raw = collect(&pty, "repaint-complete", Duration::from_secs(60));
    let out = String::from_utf8_lossy(&raw).to_string();

    assert!(
        out.contains("repaint-complete"),
        "整屏重绘未跑完（可能卡在 ESC[6n）；输出尾部: {:?}",
        out.chars().rev().take(400).collect::<String>()
    );
    // 两轮都把第一行重画了：说明是覆盖式重绘而不是只追加。
    let first = out.find("round1-row0").expect("缺少第一轮首行");
    let second = out.find("round2-row0").expect("缺少第二轮首行");
    assert!(second > first, "第二轮重绘没有发生在第一轮之后");
    // 第二轮至少画到第 10 行，确认整屏（而不是一行）被覆盖。
    assert!(
        out.contains("round2-row9"),
        "第二轮没有覆盖到第 10 行；输出: {out:?}"
    );
    // 定位靠绝对光标移动序列（ConPTY 把 SetCursorPosition 翻成 CUP）。
    assert!(
        has_cursor_position(&raw),
        "输出里没有绝对光标定位序列（CUP）"
    );
    // 查询应答由 PTY 层完成：ConPTY 启动时会问一次光标位置。
    assert!(
        pty.answered_queries() >= 1,
        "ConPTY 的 ESC[6n 没有被应答（answered_queries = {}）",
        pty.answered_queries()
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    while pty.exit_state().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(pty.exit_state(), Some(0), "全屏程序未正常退出");
}

/// 是否出现 `ESC [ <digits> ; <digits> H`（CUP）。
fn has_cursor_position(raw: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < raw.len() {
        if raw[i] == 0x1b && raw[i + 1] == b'[' {
            let mut j = i + 2;
            let mut digits = 0;
            let mut semicolon = false;
            while j < raw.len() {
                match raw[j] {
                    b'0'..=b'9' => digits += 1,
                    b';' => semicolon = true,
                    b'H' => break,
                    _ => break,
                }
                j += 1;
            }
            if semicolon && digits > 0 && j < raw.len() && raw[j] == b'H' {
                return true;
            }
        }
        i += 1;
    }
    false
}
