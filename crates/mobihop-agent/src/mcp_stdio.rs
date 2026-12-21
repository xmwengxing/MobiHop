//! MCP 桥接服务（Harmony H1）。
//!
//! 依据：[开发指令](../docs/MobiHop%20远程agent协同模块开发指令.md) §4.2 第 1 条：
//! 提供标准 `stdio` 模式（读 stdin 的 JSON-RPC 请求、写 stdout 响应）与
//! 本地 `Streamable HTTP / SSE` 模式。
//!
//! **stdio 模式的协议细节**（MCP 规范）：
//! - 请求/响应按**行**分隔（每行一个 JSON 对象）；
//! - **stdout 只输出 JSON-RPC 消息** —— 任何日志都必须走 **stderr**
//!   （stdout 被客户端当作协议通道，混入日志会破坏协议）；
//! - 客户端可能发 `notifications/initialized` 这类**无 id**的通知 → 必须
//!   **不回响应**（否则违反 JSON-RPC 2.0）。
//!
//! **纪律**：Agent 流量走数据面（E2E 加密），不经过控制面。

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};

use serde_json::json;

use crate::mcp::{error_codes, McpBridge, RpcId, RpcRequest, RpcResponse};

/// JSON-RPC 2.0 的「通知」方法（无 id，不应回响应）。
const NOTIFICATION_METHODS: &[&str] = &["notifications/initialized", "notifications/cancelled"];

/// D-6：stdio 并发处理上限（超过后读线程阻塞，避免无界线程）。
pub const MAX_STDIO_CONCURRENCY: usize = 8;

/// D-7：`notifications/tools/list_changed` 的标准通知体。
pub fn list_changed_notification() -> String {
    json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" }).to_string()
}

/// 是否为通知（无 `id` 字段）。
pub fn is_notification(value: &serde_json::Value) -> bool {
    value.get("id").is_none()
}

/// 解析一行 JSON-RPC 消息。
///
/// 返回 `Err` 时给出**可解释的原因**（客户端会看到并能据此修正）。
pub fn parse_message(line: &str) -> Result<serde_json::Value, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("空行".into());
    }
    serde_json::from_str(trimmed).map_err(|e| format!("JSON 解析失败: {e}"))
}

/// 由 JSON 值构造请求（通知返回 `None`）。
pub fn to_request(value: &serde_json::Value) -> Result<Option<RpcRequest>, String> {
    if is_notification(value) {
        return Ok(None);
    }
    let req: RpcRequest =
        serde_json::from_value(value.clone()).map_err(|e| format!("请求格式非法: {e}"))?;
    Ok(Some(req))
}

/// 把响应序列化为一行 JSON。
pub fn to_line(response: &RpcResponse) -> String {
    serde_json::to_string(response).unwrap_or_else(|e| {
        // 兜底：序列化失败也要给出合法 JSON-RPC 错误响应。
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "error": { "code": error_codes::INTERNAL_ERROR, "message": e.to_string() }
        })
        .to_string()
    })
}

/// 处理单条消息，返回**可选**的响应（通知返回 `None`）。
///
/// **空行被静默跳过**（不产生响应）—— stdin 的行分隔协议里，空行通常是
/// 客户端的心跳/格式噪声，回一个 parse_error 会污染协议流。
pub fn handle_line(bridge: &McpBridge, line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }
    let value = match parse_message(line) {
        Ok(v) => v,
        Err(e) => {
            // 解析失败：返回 id=null 的错误响应（JSON-RPC 2.0 规定）。
            let resp = RpcResponse::err(RpcId::Num(0), error_codes::PARSE_ERROR, e);
            return Some(to_line(&resp));
        }
    };
    if is_notification(&value) {
        // 通知：不回响应（JSON-RPC 2.0）。若方法未知也不报错（通知本就无回执）。
        let method = value
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or_default();
        let known = NOTIFICATION_METHODS.contains(&method);
        if method == "notifications/cancelled" {
            // D-6：真的去取消进行中的调用（原来只是空操作）。
            if let Some(id) = value
                .get("params")
                .and_then(|p| p.get("requestId"))
                .and_then(|v| v.as_str())
            {
                let _ = run_blocking(async { bridge.cancel_request(id).await });
            }
        }
        let _ = known;
        return None;
    }
    match to_request(&value) {
        Ok(Some(req)) => {
            // G-5：记录客户端活动（只用于观测；stdio 只有一个客户端）。
            bridge.touch_client("stdio", "stdio", &req);
            // 请求处理可能涉及跨网调用（异步）—— 交给调用方提供的执行器。
            let resp = exec(bridge, req);
            Some(to_line(&resp))
        }
        Ok(None) => None,
        Err(e) => {
            let resp = RpcResponse::err(RpcId::Num(0), error_codes::INVALID_REQUEST, e);
            Some(to_line(&resp))
        }
    }
}

/// D-6：把一个 future 同步跑完（复用 `exec` 的两种情形）。
fn run_blocking<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut))
    } else {
        run_current(fut)
    }
}

/// 执行一个请求（同步语义）。
///
/// **两种情形**：
/// 1. **已在 tokio 运行时内**（如 CLI 的 `#[tokio::main]`）⇒ 用
///    [`tokio::task::block_in_place`] 驱动 —— 这正是 tokio 为「同步代码要 await」
///    提供的官方手段（不能 `block_on`，那会 panic）；
/// 2. **不在运行时内**（如独立线程）⇒ 用 [`run_current`] 建一个**当前线程**运行时。
fn exec(bridge: &McpBridge, req: RpcRequest) -> RpcResponse {
    // stdio 只有一个客户端：会话键固定为 "stdio"（供按会话隔离的自报智能体名使用）。
    if tokio::runtime::Handle::try_current().is_ok() {
        // 已在运行时内 —— block_in_place 让出 worker 给该 future 推进。
        tokio::task::block_in_place(|| {
            let handle = tokio::runtime::Handle::current();
            handle.block_on(async { bridge.handle_request_scoped(Some("stdio"), &req).await })
        })
    } else {
        run_current(async { bridge.handle_request_scoped(Some("stdio"), &req).await })
    }
}

/// 在**当前线程**上驱动一个 future 到完成（`block_on` 语义）。
///
/// ⚠️ **不能在已有 tokio 运行时里建新运行时**（会 panic：
/// "Cannot start a runtime from within a runtime"）。
/// 故 stdio 服务整体运行在**专用线程**上（见 [`run_stdio`]），
/// 该线程用 `tokio::runtime::Builder::new_current_thread()` 建**自己的**运行时 ——
/// 与主运行时完全独立。
///
/// **不用全局多线程 runtime**：stdio 客户端（Claude Code / Cursor）要求
/// **进程内独占** stdio，起全局 runtime 只会引入不必要的线程。
fn run_current<F: std::future::Future>(fut: F) -> F::Output {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(fut),
        Err(e) => {
            tracing::error!(error = %e, "创建 tokio 运行时失败");
            panic!("创建 tokio 运行时失败: {e}");
        }
    }
}

/// stdio 服务循环（**串行**：一条请求处理完再读下一条）。
///
/// D-6 之前这是唯一实现；并发版本见 [`serve_stdio_concurrent`]（CLI 默认走并发）。
pub fn serve_stdio<R: BufRead, W: Write>(
    bridge: &McpBridge,
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            // EOF —— 客户端关闭 stdin。
            return Ok(());
        }
        if let Some(resp) = handle_line(bridge, &line) {
            writer.write_all(resp.as_bytes())?;
            writer.write_all(b"\n")?;
            // **必须 flush** —— 客户端在等响应，不 flush 会挂住。
            writer.flush()?;
        }
    }
}

/// D-6：并发 stdio 服务（每条请求一个工作线程，**响应按请求顺序**输出）。
///
/// 为什么要并发：一条 `tools/call` 跨网调用可能等几十秒，串行实现会让后续请求
/// （含 `notifications/cancelled`）全部排队 —— 用户点「取消」也停不下来。
///
/// 顺序保证：响应按读入顺序写出（`seq` 缓冲），因此客户端看到的顺序与串行一致；
/// 通知（含 list_changed）不占序号，插在当前响应之后。
pub fn serve_stdio_concurrent<R: BufRead, W: Write + Send + 'static>(
    bridge: Arc<McpBridge>,
    reader: &mut R,
    writer: W,
) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel::<(u64, Option<String>)>();
    let writer_handle = std::thread::spawn(move || {
        let mut writer = writer;
        let mut pending: BTreeMap<u64, Option<String>> = BTreeMap::new();
        let mut next = 0u64;
        for (seq, resp) in rx {
            pending.insert(seq, resp);
            while let Some(item) = pending.remove(&next) {
                if let Some(text) = item {
                    let _ = writer.write_all(text.as_bytes());
                    let _ = writer.write_all(b"\n");
                    let _ = writer.flush();
                }
                next += 1;
            }
        }
    });

    // D-7：工具列表变更通知（独立线程，插到响应流里）。
    let mut list_changed = bridge.subscribe_list_changed();
    let (notify_tx, notify_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        while list_changed.blocking_recv().is_ok() {
            let _ = notify_tx.send(list_changed_notification());
        }
    });

    let slots = Arc::new((Mutex::new(0usize), Condvar::new()));
    let mut seq = 0u64;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        // 有 list_changed 通知就顺手发出去（不占响应序号）。
        while let Ok(notification) = notify_rx.try_recv() {
            let _ = tx.send((seq, Some(notification)));
            seq += 1;
        }
        // 并发上限：满了就等一个工作线程收尾。
        {
            let (lock, cvar) = &*slots;
            let mut running = lock.lock().unwrap_or_else(|e| e.into_inner());
            while *running >= MAX_STDIO_CONCURRENCY {
                running = cvar.wait(running).unwrap_or_else(|e| e.into_inner());
            }
            *running += 1;
        }
        let bridge = bridge.clone();
        let tx = tx.clone();
        let slots = slots.clone();
        let current = seq;
        let request = line.clone();
        std::thread::spawn(move || {
            let resp = handle_line(&bridge, &request);
            let _ = tx.send((current, resp));
            let (lock, cvar) = &*slots;
            let mut running = lock.lock().unwrap_or_else(|e| e.into_inner());
            *running = running.saturating_sub(1);
            cvar.notify_all();
        });
        seq += 1;
    }
    drop(tx);
    let _ = writer_handle.join();
    Ok(())
}

/// 从 stdin/stdout 运行 stdio 服务（CLI 入口用；D-6 起默认并发）。
pub fn run_stdio(bridge: &McpBridge) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    serve_stdio(bridge, &mut reader, &mut writer)
}

/// D-6：并发版 stdio 入口（CLI 使用）。
pub fn run_stdio_concurrent(bridge: Arc<McpBridge>) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    serve_stdio_concurrent(bridge, &mut reader, std::io::stdout())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::mcp::{AgentTransport, RpcResponse as R};
    use crate::sandbox::{AllowedDir, CommandFilter, DirMode, SandboxPolicy};
    use std::sync::Arc;

    struct NoTransport;
    impl AgentTransport for NoTransport {
        fn call_remote<'a>(
            &'a self,
            _t: &'a str,
            _c: &'a str,
            _tool: &'a str,
            _args: &'a serde_json::Value,
        ) -> crate::mcp::BoxFuture<'a, Result<R, String>> {
            Box::pin(async { Err("测试传输不可用".into()) })
        }
    }

    fn bridge() -> (McpBridge, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            allow_port_tunnel: false,
            ..Default::default()
        };
        let b = McpBridge::new(
            "0011223344556677",
            "local",
            policy,
            Arc::new(AuditLog::new(dir.path().join("audit.jsonl"))),
            Arc::new(NoTransport),
        );
        (b, dir)
    }

    #[test]
    fn handles_tools_list() {
        let (b, _d) = bridge();
        let out = handle_line(&b, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["id"], 1);
        assert!(v["result"]["tools"].is_array());
    }

    #[test]
    fn notification_gets_no_response() {
        let (b, _d) = bridge();
        assert!(handle_line(
            &b,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());
        // 未知的通知方法同样不回响应。
        assert!(handle_line(&b, r#"{"jsonrpc":"2.0","method":"whatever"}"#).is_none());
    }

    #[test]
    fn invalid_json_returns_parse_error() {
        let (b, _d) = bridge();
        let out = handle_line(&b, "{not json").unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["error"]["code"], error_codes::PARSE_ERROR);
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let (b, _d) = bridge();
        let out = handle_line(&b, r#"{"jsonrpc":"2.0","id":9,"method":"nope"}"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["error"]["code"], error_codes::METHOD_NOT_FOUND);
    }

    #[test]
    fn stdio_loop_processes_multiple_lines() {
        let (b, _d) = bridge();
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n"
        );
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut out: Vec<u8> = Vec::new();
        serve_stdio(&b, &mut reader, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        // 通知不产生输出 → 只有 2 行响应。
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("\"id\":1"));
        assert!(text.contains("\"id\":2"));
    }

    #[test]
    fn empty_line_is_skipped_without_response() {
        let (b, _d) = bridge();
        // 空行 → **静默跳过**（不回响应，避免污染协议流）。
        assert!(handle_line(&b, "   ").is_none());
        assert!(handle_line(&b, "").is_none());
    }

    /// D-6：并发 stdio —— 响应按请求顺序输出，且通知不产生响应行。
    #[test]
    fn concurrent_stdio_keeps_response_order() {
        let (b, _d) = bridge();
        let bridge = Arc::new(b);
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
            "\n"
        );
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let sink = out.clone();
        serve_stdio_concurrent(bridge, &mut reader, SharedWriter(sink)).unwrap();
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 3, "通知不产生响应行: {text}");
        // 顺序必须与请求一致（并发处理但按序输出）。
        let ids: Vec<String> = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["id"].to_string())
            .collect();
        assert_eq!(ids, vec!["1", "2", "3"], "{text}");
    }

    /// D-6：并发写入用的共享 writer（测试替身）。
    struct SharedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// D-7：工具注册 / 注销会广播 `notifications/tools/list_changed`。
    #[test]
    fn tool_registration_broadcasts_list_changed() {
        let (b, _d) = bridge();
        let mut rx = b.subscribe_list_changed();
        assert!(b.register_tool("plugin_x", "插件工具", crate::sandbox::ToolPermission::Read));
        assert!(rx.try_recv().is_ok(), "注册工具必须通知客户端重新 list");
        assert!(b.unregister_tool("plugin_x"));
        assert!(rx.try_recv().is_ok(), "注销工具必须通知客户端重新 list");
        // 没变化时不得刷通知。
        assert!(!b.register_tool("bad/name", "x", crate::sandbox::ToolPermission::Read));
        assert!(rx.try_recv().is_err(), "非法工具名不产生变更通知");
    }
}
