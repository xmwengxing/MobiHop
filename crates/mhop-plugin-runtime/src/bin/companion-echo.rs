//! 测试/示例用 Native Companion：逐行 JSON-RPC，不访问网络或文件系统。
//!
//! 真实 Companion 由插件开发者提供；本二进制只用于证明宿主与独立进程的
//! 生命周期、握手、工具发现、调用和退出路径。

use std::io::{BufRead, Write};

use serde_json::{json, Value};

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            return;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "name": "companion-echo",
                    "version": "1.0.0",
                    "protocolVersion": 1
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "companion_echo",
                        "description": "Echo a value from a native companion",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "value": { "type": "string" } },
                            "required": ["value"],
                            "additionalProperties": false
                        }
                    }, {
                        "name": "companion_slow",
                        "description": "Sleep briefly before responding (timeout tests)",
                        "inputSchema": { "type": "object", "properties": {} }
                    }, {
                        "name": "companion_data_dir",
                        "description": "Return the MHOP_DATA_DIR injected by the host (if any)",
                        "inputSchema": { "type": "object", "properties": {} }
                    }, {
                        "name": "companion_garbage",
                        "description": "Reply with a non-JSON line (companion protocol-error tests)",
                        "inputSchema": { "type": "object", "properties": {} }
                    }]
                }
            }),
            "tools/call" => {
                let name = request
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if name == "companion_echo" {
                    let value = request
                        .get("params")
                        .and_then(|p| p.get("arguments"))
                        .and_then(|a| a.get("value"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "echo": value, "pid": std::process::id() }
                    })
                } else if name == "companion_slow" {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "slow": true }
                    })
                } else if name == "companion_data_dir" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "dataDir": std::env::var("MHOP_DATA_DIR").ok() }
                    })
                } else if name == "companion_garbage" {
                    // 故意破坏协议：写一行非法 JSON 后继续存活，验证宿主在协议
                    // 错误时会终止并回收子进程，而不是留它在后台空转。
                    let _ = writeln!(stdout, "this-is-not-json");
                    let _ = stdout.flush();
                    continue;
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "unknown tool" }
                    })
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "unknown method" }
            }),
        };
        if writeln!(stdout, "{response}").is_err() {
            return;
        }
        let _ = stdout.flush();
    }
}
