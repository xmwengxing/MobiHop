//! E-3：ACP（Agent Client Protocol）通用适配器 —— **核心内置**。
//!
//! ACP 是编辑器（Zed / JetBrains / Neovim）与 Agent 之间的 **stdio JSON-RPC** 协议。
//! 原先只有 `plugins/remote-agent` 的适配器能驱动 ACP Agent；本模块把最小稳定子集
//! 落到核心 `mobihop-host`，因此**不需要装插件**也能用 `provider = "acp"` 的会话：
//!
//! - `initialize` → `session/new` → `session/prompt`（+ `session/cancel`）；
//! - Agent 发起的 `session/request_permission` **默认拒绝**（返回 cancelled），
//!   绝不把「能弹审批」当成「已自动授权」；
//! - 文件系统 / 终端客户端能力一律声明为 `false`（本端不代 Agent 读写）。
//!
//! 传输：直接复用 Host 会话的 stdin（`write_input`）与 stdout（`subscribe`），
//! 不引入第二条通道；stderr 只进日志，不参与协议解析。

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::error::{HostError, HostResult};
use crate::session::{SessionManager, SessionOutput};

/// ACP 协议版本（整数，不是日期字符串）。
pub const ACP_PROTOCOL_VERSION: u64 = 1;

/// 握手 / 普通请求的默认等待上限。
pub const ACP_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// `session/prompt` 的默认等待上限（模型思考可能远超 30 秒，不能一刀切）。
pub const ACP_PROMPT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// 一次 `session/prompt` 的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpPromptOutcome {
    /// Agent 侧会话 id。
    pub acp_session_id: String,
    /// Agent 给出的停止原因（`end_turn` / `cancelled` / `refusal` 等）。
    pub stop_reason: String,
    /// 期间收到的 `session/update` 文本片段（按到达顺序）。
    pub transcript: Vec<String>,
}

/// 一次 ACP 握手的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpHandshake {
    pub acp_session_id: String,
    /// Agent 自报的能力（原始 JSON 文本，便于审计与排障）。
    pub agent_capabilities: String,
}

/// Agent 发起的 `session/request_permission` 审批桥。
///
/// 返回 `true` 表示允许（自动选择第一个 `allow_*` optionId），`false` 返回 cancelled。
/// 宿主可在此接入统一审批运行时，默认不注入 ⇒ **一律拒绝**。
pub type AcpPermissionHandler =
    Arc<dyn Fn(Value) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync + 'static>;

/// 绑定到某个 Host 会话的 ACP 客户端。
pub struct AcpClient {
    sessions: Arc<SessionManager>,
    session_id: String,
    rx: broadcast::Receiver<SessionOutput>,
    /// 未解析完的 stdout 残余。
    buffer: String,
    /// 已解析但尚未消费的帧。
    queue: VecDeque<Value>,
    next_id: AtomicI64,
    permission_handler: Option<AcpPermissionHandler>,
}

impl AcpClient {
    /// 绑定会话并订阅其输出（历史回放不重放，避免把旧帧当新帧）。
    pub fn new(sessions: Arc<SessionManager>, session_id: impl Into<String>) -> HostResult<Self> {
        let session_id = session_id.into();
        let (_history, rx) = sessions.subscribe(&session_id)?;
        Ok(Self {
            sessions,
            session_id,
            rx,
            buffer: String::new(),
            queue: VecDeque::new(),
            next_id: AtomicI64::new(1),
            permission_handler: None,
        })
    }

    /// 注入权限审批处理器（未注入时保持默认拒绝）。
    pub fn with_permission_handler(mut self, handler: AcpPermissionHandler) -> Self {
        self.permission_handler = Some(handler);
        self
    }

    /// 宿主会话 id。
    pub fn host_session_id(&self) -> &str {
        &self.session_id
    }

    fn next_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// 发送一帧（自动补换行）。
    async fn send(&self, value: &Value) -> HostResult<()> {
        let line = serde_json::to_string(value)
            .map_err(|e| HostError::Invalid(format!("ACP 帧序列化失败: {e}")))?;
        self.sessions
            .write_input(&self.session_id, format!("{line}\n").as_bytes())
            .await
    }

    /// 把 stdout 字节吸收进帧队列（只接受完整 JSON 对象行）。
    ///
    /// 帧缓冲上限 1 MiB：对端如果持续输出不含换行的数据（二进制/日志卡住），
    /// 旧实现会让 `buffer` 无限增长；超限且仍凑不出完整帧时丢弃缓冲并告警。
    const MAX_BUFFER_BYTES: usize = 1024 * 1024;

    fn absorb(&mut self, data: &[u8]) {
        self.buffer.push_str(&String::from_utf8_lossy(data));
        while let Some(index) = self.buffer.find('\n') {
            let line = self.buffer[..index].trim().to_string();
            self.buffer.drain(..=index);
            if line.is_empty() {
                continue;
            }
            // Agent 可能把日志写进 stdout：只接受完整 JSON 对象。
            if let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(&line) {
                self.queue.push_back(value);
            }
        }
        if self.buffer.len() > Self::MAX_BUFFER_BYTES {
            tracing::warn!(
                buffered = self.buffer.len(),
                "ACP 帧缓冲超过 1 MiB 仍无完整帧，丢弃未完成内容"
            );
            self.buffer.clear();
        }
    }

    /// 取下一帧（带超时；会话退出时返回错误）。
    async fn next_frame(&mut self, timeout: Duration) -> HostResult<Value> {
        if let Some(frame) = self.queue.pop_front() {
            return Ok(frame);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(HostError::Conflict("等待 ACP 帧超时".into()));
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Ok(SessionOutput::Data(bytes))) => {
                    self.absorb(&bytes);
                    if let Some(frame) = self.queue.pop_front() {
                        return Ok(frame);
                    }
                }
                Ok(Ok(SessionOutput::Stderr(_))) => continue,
                Ok(Ok(SessionOutput::Exit(exit))) => {
                    return Err(HostError::Conflict(format!(
                        "ACP 会话已退出（{:?}）",
                        exit.and_then(|e| e.code)
                    )))
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => {
                    return Err(HostError::Conflict("ACP 会话输出通道已关闭".into()))
                }
                Err(_) => return Err(HostError::Conflict("等待 ACP 帧超时".into())),
            }
        }
    }

    /// 发请求并等它的响应；期间收集 `session/update`、拒绝权限请求。
    async fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        transcript: &mut Vec<String>,
        on_update: &mut (dyn FnMut(&str) + Send),
    ) -> HostResult<Value> {
        let id = self.next_id();
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(HostError::Conflict("等待 ACP 帧超时".into()));
            }
            let frame = self.next_frame(remaining).await?;
            // Agent → 客户端请求：权限请求交给审批桥，默认拒绝。
            if frame.get("method").is_some() && frame.get("id").is_some() {
                if frame["method"] == "session/request_permission" {
                    let request_id = frame["id"].clone();
                    let allowed = match self.permission_handler.clone() {
                        Some(handler) => handler(frame.clone()).await,
                        None => false,
                    };
                    let result = if allowed {
                        let option_id = frame
                            .get("params")
                            .and_then(|p| p.get("options"))
                            .and_then(Value::as_array)
                            .and_then(|options| {
                                options.iter().find_map(|option| {
                                    let kind = option.get("kind").and_then(Value::as_str)?;
                                    (kind.starts_with("allow") || kind == "selected")
                                        .then(|| option.get("optionId").cloned())
                                        .flatten()
                                })
                            });
                        match option_id {
                            Some(option_id) => json!({
                                "outcome": { "outcome": "selected", "optionId": option_id }
                            }),
                            None => json!({ "outcome": { "outcome": "cancelled" } }),
                        }
                    } else {
                        json!({ "outcome": { "outcome": "cancelled" } })
                    };
                    self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": result
                    }))
                    .await?;
                }
                continue;
            }
            // 通知：把 session/update 的文本片段收进 transcript 并实时回调。
            if frame.get("method").is_some() {
                if frame["method"] == "session/update" {
                    if let Some(text) = frame
                        .get("params")
                        .and_then(|p| p.get("update"))
                        .and_then(|u| u.get("content"))
                        .and_then(|c| c.get("text"))
                        .and_then(Value::as_str)
                    {
                        transcript.push(text.to_string());
                        on_update(text);
                    }
                }
                continue;
            }
            if frame.get("id").and_then(Value::as_i64) != Some(id) {
                continue;
            }
            if let Some(error) = frame.get("error") {
                return Err(HostError::Conflict(format!(
                    "ACP {method} 失败: {}",
                    error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("未知错误")
                )));
            }
            return Ok(frame.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// 握手：`initialize` + `session/new`。
    pub async fn handshake(&mut self, cwd: &str) -> HostResult<AcpHandshake> {
        let mut transcript = Vec::new();
        let init = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {
                        "fs": { "readTextFile": false, "writeTextFile": false },
                        "terminal": false
                    }
                }),
                ACP_DEFAULT_TIMEOUT,
                &mut transcript,
                &mut |_| {},
            )
            .await?;
        let session = self
            .request(
                "session/new",
                json!({ "cwd": cwd, "mcpServers": [] }),
                ACP_DEFAULT_TIMEOUT,
                &mut transcript,
                &mut |_| {},
            )
            .await?;
        let acp_session_id = session
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| HostError::Conflict("ACP session/new 未返回 sessionId".into()))?
            .to_string();
        Ok(AcpHandshake {
            acp_session_id,
            agent_capabilities: init.to_string(),
        })
    }

    /// 发一次 prompt 并等 Agent 结束这一轮（默认 30 分钟上限，不误杀思考中的模型）。
    pub async fn prompt(
        &mut self,
        acp_session_id: &str,
        text: &str,
    ) -> HostResult<AcpPromptOutcome> {
        self.prompt_with(acp_session_id, text, None, &mut |_| {})
            .await
    }

    /// 带流式回调与可选超时的 prompt。
    ///
    /// `timeout = None` 使用 [`ACP_PROMPT_TIMEOUT`]；每收到一条 `session/update` 文本
    /// 立即回调 `on_update`，同时仍完整记录在 `transcript` 中。
    pub async fn prompt_with(
        &mut self,
        acp_session_id: &str,
        text: &str,
        timeout: Option<Duration>,
        on_update: &mut (dyn FnMut(&str) + Send),
    ) -> HostResult<AcpPromptOutcome> {
        let mut transcript = Vec::new();
        let result = self
            .request(
                "session/prompt",
                json!({
                    "sessionId": acp_session_id,
                    "prompt": [{ "type": "text", "text": text }]
                }),
                timeout.unwrap_or(ACP_PROMPT_TIMEOUT),
                &mut transcript,
                on_update,
            )
            .await?;
        Ok(AcpPromptOutcome {
            acp_session_id: acp_session_id.to_string(),
            stop_reason: result
                .get("stopReason")
                .and_then(Value::as_str)
                .unwrap_or("end_turn")
                .to_string(),
            transcript,
        })
    }

    /// 取消当前轮次：`session/cancel` 是 JSON-RPC **通知**（无 id），
    /// 不得等待响应，否则会把取消路径本身卡死。
    pub async fn cancel(&mut self, acp_session_id: &str) -> HostResult<()> {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": acp_session_id }
        }))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absorb_only_accepts_complete_json_objects() {
        // 协议纪律：智能体的日志行与半截帧不得进帧队列。
        let mut buffer = String::new();
        let mut queue = VecDeque::new();
        let absorb = |data: &str, buffer: &mut String, queue: &mut VecDeque<Value>| {
            buffer.push_str(data);
            while let Some(index) = buffer.find('\n') {
                let line = buffer[..index].trim().to_string();
                buffer.drain(..=index);
                if line.is_empty() {
                    continue;
                }
                if let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(&line) {
                    queue.push_back(value);
                }
            }
        };
        absorb(
            "log line\n{\"id\":1,\"result\":{}}\n{\"id\":2",
            &mut buffer,
            &mut queue,
        );
        assert_eq!(queue.len(), 1, "只接受完整 JSON 对象行");
        absorb(",\"result\":{}}\n", &mut buffer, &mut queue);
        assert_eq!(queue.len(), 2, "半截帧补齐后应入队");
        assert_eq!(buffer, "");
    }
}
