//! 真实 Companion 子进程 stdio 集成测试（只跑本地纯解析/查询，绝不外连）：
//! - `initialize` 握手正常；
//! - 畸形 JSON 与非 UTF-8 行返回 `-32700` Parse error 而**不是静默吞掉或进程崩溃**；
//! - 超过 1 MiB 的超长行被安全丢弃并排空，后续 JSON-RPC 帧依然对齐可用；
//! - `job_start`（含幂等键）/ `job_batch_status` 契约可用；
//! - 调用 `shutdown` 工具后进程在宽限期内**自行以退出码 0 干净退出**（宿主停机钩子闭环）。

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

struct Session {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Value>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Session {
    fn send_raw(&mut self, bytes: &[u8]) {
        self.stdin.write_all(bytes).expect("写入子进程 stdin");
        self.stdin.flush().expect("flush 子进程 stdin");
    }

    fn send_json(&mut self, value: &Value) {
        let mut bytes = serde_json::to_vec(value).unwrap();
        bytes.push(b'\n');
        self.send_raw(&bytes);
    }

    fn wait_for<F>(&self, timeout: Duration, backlog: &mut Vec<Value>, mut pred: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        if let Some(pos) = backlog.iter().position(&mut pred) {
            return backlog.remove(pos);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("等待 Companion 响应超时");
            let msg = self
                .rx
                .recv_timeout(remaining)
                .expect("未在超时内收到 Companion 响应");
            if pred(&msg) {
                return msg;
            }
            backlog.push(msg);
        }
    }
}

#[test]
fn companion_stdio_survives_bad_lines_and_exits_cleanly_on_shutdown() {
    let data_dir = std::env::temp_dir().join(format!(
        "mh-rd-stdio-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_mobihop-relay-deploy"))
        .env("MHOP_DATA_DIR", &data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 mobihop-relay-deploy 子进程");

    let stdout = child.stdout.take().expect("take stdout");
    let stdin = child.stdin.take().expect("take stdin");

    let (tx, rx) = channel::<Value>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if tx.send(v).is_err() {
                    break;
                }
            }
        }
    });

    let session = Session { child, stdin, rx };
    let mut session = session;
    let mut backlog: Vec<Value> = Vec::new();

    // 1) initialize 握手。
    session.send_json(
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}),
    );
    let init = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(1)
    });
    assert_eq!(init["result"]["protocolVersion"], json!(1), "{init}");

    // 2) 畸形 JSON -> -32700 Parse error（wait_for 会从 backlog 消费，不重复命中）。
    session.send_raw(b"{this-is-bad-json\n");
    let parse_err = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v.get("error").and_then(|e| e.get("code")) == Some(&json!(-32700))
    });
    assert!(parse_err["id"].is_null(), "{parse_err}");

    // 3) 非法 UTF-8 -> -32700。
    session.send_raw(&[0xff, 0xfe, b'\n']);
    let utf8_err = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v.get("error").and_then(|e| e.get("code")) == Some(&json!(-32700))
    });
    assert_eq!(utf8_err["error"]["code"], json!(-32700));

    // 4) 超过 1 MiB 的超长行 -> 丢弃并报 -32700；之后帧不错位。
    let mut huge = vec![b'x'; 1_200_000];
    huge.push(b'\n');
    session.send_raw(&huge);
    session.send_json(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}));
    let pong = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(2)
    });
    assert_eq!(pong["result"]["ok"], json!(true), "{pong}");
    // 确认超长行也确实产生了 -32700 响应（可能在 backlog 中或已经消费）。
    let saw_oversize = session.wait_for(Duration::from_secs(2), &mut backlog, |v| {
        v.get("error").and_then(|e| e.get("code")) == Some(&json!(-32700))
            && v["error"]["message"]
                .as_str()
                .map(|m| m.contains("1 MiB"))
                .unwrap_or(false)
    });
    assert!(saw_oversize["error"]["message"]
        .as_str()
        .unwrap()
        .contains("1 MiB"));

    // 5) 启动本地纯解析作业（不依赖外网）+ 幂等键去重 + 批量状态查询。
    session.send_json(&json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"job_start","arguments":{"kind":"parse_output","payload":{"output":"MOBIHOP_RELAY_ADDR=203.0.113.10:52018"},"idempotencyKey":"stdio-idem-1"}}
    }));
    let j1 = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(3)
    });
    let id1 = j1["result"]["jobId"].as_str().expect("jobId 1").to_string();

    session.send_json(&json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"job_start","arguments":{"kind":"parse_output","payload":{"output":"MOBIHOP_RELAY_ADDR=203.0.113.10:52018"},"idempotencyKey":"stdio-idem-1"}}
    }));
    let j2 = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(4)
    });
    assert_eq!(
        j2["result"]["jobId"],
        json!(id1),
        "相同幂等键必须返回同一 jobId：{j2}"
    );
    assert_eq!(j2["result"]["deduplicated"], json!(true));

    session.send_json(&json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{"name":"job_batch_status","arguments":{"jobIds":[id1.clone(), "does-not-exist"]}}
    }));
    let batch = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(5)
    });
    assert_eq!(batch["result"]["jobs"][0]["jobId"], json!(id1), "{batch}");
    assert_eq!(
        batch["result"]["missing"][0],
        json!("does-not-exist"),
        "{batch}"
    );

    // 6) shutdown 工具：响应 ok=true 后子进程自行退出（无需宿主强杀）。
    session.send_json(&json!({
        "jsonrpc":"2.0","id":99,"method":"tools/call",
        "params":{"name":"shutdown","arguments":{"timeoutMs":3000}}
    }));
    let sd = session.wait_for(Duration::from_secs(10), &mut backlog, |v| {
        v["id"] == json!(99)
    });
    assert_eq!(sd["result"]["ok"], json!(true), "{sd}");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match session.child.try_wait().expect("try_wait 子进程") {
            Some(status) => {
                assert!(
                    status.success(),
                    "shutdown 后应以退出码 0 退出，实际 {status}"
                );
                break;
            }
            None => {
                if Instant::now() >= deadline {
                    panic!("子进程在 shutdown 响应后 10 秒内未自行退出");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let _ = std::fs::remove_dir_all(&data_dir);
}
