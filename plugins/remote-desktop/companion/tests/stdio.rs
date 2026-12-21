//! 端到端验证：真实二进制在 `MHOP_COMPANION=1` 下只输出一行一个 JSON。

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

#[test]
fn binary_speaks_line_json_rpc_and_exits_cleanly() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mobihop-rd-host"))
        .env("MHOP_COMPANION", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn companion");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": 1, "pluginId": "com.mobihop.remote-desktop" }
        });
        writeln!(stdin, "{request}").unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let mut output = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut output)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "companion exited with {status}");

    let lines: Vec<&str> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected exactly two responses, got: {output:?}"
    );
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    let second: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(first["id"], 1);
    assert_eq!(first["result"]["protocolVersion"], 1);
    assert_eq!(second["id"], 2);
    let tools = second["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 14);
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "desktop_host_start"));
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "desktop_host_invite"));
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "desktop_viewer_open"));
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "desktop_viewer_connect"));
}
