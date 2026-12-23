//! 跨网 Agent 传输的真实实现（Harmony H1）。
//!
//! 把 [`AgentTransport`](crate::mcp::AgentTransport) trait 落到**真实数据面**：
//! 请求封装成 `0x07 AgentRpcStream` 帧（**E2E 加密**，中继只转发密文），
//! 经 MobiHop 最优多跳路径送达目标节点；响应（含流式分块）原路回传。
//!
//! **依赖方向**：`mobihop-agent` → `mobihop-dataplane` → `mobihop-routing` → …
//! （**正向**依赖，不构成环）。
//!
//! **纪律**：
//! - Agent 流量**走数据面**，**不经过控制面**（综合计划 §2.1 第 12/15 条）；
//! - 目标节点**必须已宣告**智能体能力才可调用（未授权节点不得注入工具）；
//! - 每次调用**有超时**（避免远端不响应导致调用方永久挂起）。
//!
//! **并发口径**：响应帧由 [`FrameRouter`] 按已认证对端和请求 ID 分发；
//! 旧的「多个等待方争抢一个接收端、读到非自身 id 就丢弃」的实现会让双方都超时
//! （互吞）。现在每个帧只会送达真正等待它的那一方。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_dataplane::session::{InboundAgentRpc, SessionManager};
use mobihop_proto::agent::{AgentRpcFrame, AgentRpcResponse, StringOrNumber};
use mobihop_proto::header::NodeId;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::mcp::{AgentTransport, BoxFuture, CallContext, RpcError, RpcId, RpcResponse};

/// 默认调用超时。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// P0-12：`web/open` 独立超时（≥ 45s，覆盖 Node.js WebUI 30~40s 冷启动，避免调用方先超时）。
pub const WEB_OPEN_TIMEOUT: Duration = Duration::from_secs(60);

/// 每个 request_id 最多暂存的帧数（流式分块上限）。
const MAX_PARKED_PER_ID: usize = 4096;
/// 全局暂存帧上限（防无界缓冲，ISS-P2-08 口径）。
const MAX_PARKED_TOTAL: usize = 16384;
/// 流式 API 将结果作为一个 Vec 返回，单次调用的组装缓冲也必须有界。
const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// 单个回包最多拆成的片段数（须 ≤ 每 id 暂存上限，避免接收端丢头）。
pub const MAX_REPLY_FRAGMENTS: usize = MAX_PARKED_PER_ID;
/// 回包片段在 `StreamChunk.data` 里的标记字段。
const FRAG_KEY: &str = "mhFrag";
/// 请求片段在 `StreamChunk.data` 里的标记字段（与回包片段区分）。
pub const REQ_FRAG_KEY: &str = "mhReqFrag";

/// 把一帧回包编码成若干条不超过数据面单帧上限的载荷（A-2）。
///
/// 小帧原样返回一条；超过 [`MAX_PLAINTEXT`](mobihop_dataplane::session::MAX_PLAINTEXT)
/// 时把整帧 JSON 按 base64 切片，装进同 id 的 `StreamChunk { data: {"mhFrag": …} }`，
/// 末片 `done = true`；调用方收齐后还原成原帧。超过 [`MAX_REPLY_FRAGMENTS`] 时
/// 改回一条「响应过大」的错误帧，不让调用方等到超时。
pub fn encode_reply_payloads(frame: &AgentRpcFrame) -> Vec<Vec<u8>> {
    use base64::Engine;
    let max = mobihop_dataplane::session::MAX_PLAINTEXT;
    let Ok(full) = serde_json::to_vec(frame) else {
        return Vec::new();
    };
    if full.len() <= max {
        return vec![full];
    }
    let id = frame.request_id().clone();
    let probe = AgentRpcFrame::chunk(
        id.clone(),
        u64::MAX,
        false,
        serde_json::json!({ FRAG_KEY: "" }),
    );
    let overhead = serde_json::to_vec(&probe).map(|v| v.len()).unwrap_or(max);
    let raw_per_chunk = max.saturating_sub(overhead) / 4 * 3;
    let too_large = || {
        let err = AgentRpcFrame::error(id.clone(), error_codes_internal(), "智能体响应过大");
        serde_json::to_vec(&err)
            .map(|v| vec![v])
            .unwrap_or_default()
    };
    if raw_per_chunk == 0 {
        return too_large();
    }
    let parts: Vec<&[u8]> = full.chunks(raw_per_chunk).collect();
    if parts.len() > MAX_REPLY_FRAGMENTS {
        return too_large();
    }
    let last = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .filter_map(|(seq, part)| {
            let data = serde_json::json!({
                FRAG_KEY: base64::engine::general_purpose::STANDARD.encode(part)
            });
            serde_json::to_vec(&AgentRpcFrame::chunk(
                id.clone(),
                seq as u64,
                seq == last,
                data,
            ))
            .ok()
        })
        .collect()
}

fn error_codes_internal() -> i64 {
    crate::mcp::error_codes::INTERNAL_ERROR
}

/// 把本地 RPC 等待预算的一半（夹在 5s..=55s）作为远端审批等待上限下发，
/// 使远端在本地超时前结束挂起审批并回明确错误帧。
fn insert_wait_approval(params: &mut Value, timeout: Duration) {
    let budget_ms = timeout.as_millis().min(u64::MAX as u128) as u64;
    let wait_ms = (budget_ms / 2).clamp(5_000, 55_000);
    if let Some(obj) = params.as_object_mut() {
        obj.entry("waitApprovalMs".to_string())
            .or_insert_with(|| Value::from(wait_ms));
    }
}

/// 把一帧请求编码成若干条不超过数据面单帧上限的载荷（0x07 大参数支持）。
///
/// 小请求原样一条；大请求拆成 `StreamChunk { data: {"mhReqFrag": base64} }`。
/// 接收端在进入处理队列前按 `(peer, request_id)` 重组，旧版接收端会忽略这些请求片段。
pub fn encode_request_payloads(frame: &AgentRpcFrame) -> Result<Vec<Vec<u8>>, String> {
    use base64::Engine;
    let max = mobihop_dataplane::session::MAX_PLAINTEXT;
    let full = serde_json::to_vec(frame).map_err(|e| format!("编码请求失败: {e}"))?;
    if full.len() <= max {
        return Ok(vec![full]);
    }
    if !matches!(frame, AgentRpcFrame::Request(_)) {
        return Err("只有 Request 帧支持分片发送".into());
    }
    if full.len() > MAX_STREAM_BYTES {
        return Err(format!(
            "智能体请求过大（{} 字节，上限 {MAX_STREAM_BYTES}）",
            full.len()
        ));
    }
    let id = frame.request_id().clone();
    let probe = AgentRpcFrame::chunk(
        id.clone(),
        u64::MAX,
        false,
        serde_json::json!({ REQ_FRAG_KEY: "" }),
    );
    let overhead = serde_json::to_vec(&probe).map(|v| v.len()).unwrap_or(max);
    let raw_per_chunk = max.saturating_sub(overhead) / 4 * 3;
    if raw_per_chunk == 0 {
        return Err("数据面单帧上限不足以承载请求分片".into());
    }
    let parts: Vec<&[u8]> = full.chunks(raw_per_chunk).collect();
    if parts.len() > MAX_REPLY_FRAGMENTS {
        return Err("智能体请求分片数超过上限".into());
    }
    let last = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .map(|(seq, part)| {
            let data = serde_json::json!({
                REQ_FRAG_KEY: base64::engine::general_purpose::STANDARD.encode(part)
            });
            serde_json::to_vec(&AgentRpcFrame::chunk(
                id.clone(),
                seq as u64,
                seq == last,
                data,
            ))
            .map_err(|e| format!("编码请求分片失败: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()
}

/// 判断并提取一条 `StreamChunk` 是否为请求片段，返回 `(request_id, seq, done, base64)`。
pub fn request_fragment_of(payload: &[u8]) -> Option<(String, u64, bool, String)> {
    let value: Value = serde_json::from_slice(payload).ok()?;
    let chunk = value.get("StreamChunk")?.get("data")?.as_object()?;
    let text = chunk.get(REQ_FRAG_KEY)?.as_str()?.to_string();
    let id = value.get("StreamChunk")?.get("id")?;
    let id = id
        .as_str()
        .map(str::to_string)
        .or_else(|| id.as_u64().map(|n| n.to_string()))?;
    let seq = value.get("StreamChunk")?.get("seq")?.as_u64()?;
    let done = value
        .get("StreamChunk")?
        .get("done")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some((id, seq, done, text))
}

/// 若分块全部是回包片段，拼回原帧；否则返回 `None`（普通流式分块）。
fn decode_fragments(chunks: &[Value]) -> Option<Result<AgentRpcFrame, String>> {
    use base64::Engine;
    let texts: Option<Vec<&str>> = chunks
        .iter()
        .map(|c| {
            let obj = c.as_object()?;
            if obj.len() != 1 {
                return None;
            }
            obj.get(FRAG_KEY)?.as_str()
        })
        .collect();
    let texts = texts.filter(|t| !t.is_empty())?;
    let mut bytes = Vec::new();
    for text in texts {
        match base64::engine::general_purpose::STANDARD.decode(text) {
            Ok(part) => bytes.extend_from_slice(&part),
            Err(_) => return Some(Err("智能体响应片段解码失败".into())),
        }
    }
    Some(
        serde_json::from_slice::<AgentRpcFrame>(&bytes)
            .map_err(|_| "智能体响应片段拼装后解析失败".to_string()),
    )
}

/// 收取结果：单帧响应/错误，或收齐的分块（片段已还原为帧）。
enum Collected {
    Frame(AgentRpcFrame),
    Chunks(Vec<Value>),
}

/// 移交接收端而非创建搬运任务；旧宿主可继续传入原来的通道。
pub enum AgentInbox {
    Bounded(mpsc::Receiver<InboundAgentRpc>),
    Legacy(mpsc::UnboundedReceiver<InboundAgentRpc>),
}

impl From<mpsc::Receiver<InboundAgentRpc>> for AgentInbox {
    fn from(rx: mpsc::Receiver<InboundAgentRpc>) -> Self {
        Self::Bounded(rx)
    }
}

impl From<mpsc::UnboundedReceiver<InboundAgentRpc>> for AgentInbox {
    fn from(rx: mpsc::UnboundedReceiver<InboundAgentRpc>) -> Self {
        Self::Legacy(rx)
    }
}

impl AgentInbox {
    pub(crate) async fn recv(&mut self) -> Option<InboundAgentRpc> {
        match self {
            Self::Bounded(rx) => rx.recv().await,
            Self::Legacy(rx) => rx.recv().await,
        }
    }
}

type ResponseKey = (NodeId, StringOrNumber);

/// 入站帧分发器：唯一持有接收端的 drain 任务 + 按 id 暂存队列 + 唤醒通知。
#[derive(Clone)]
pub struct FrameRouter {
    inner: Arc<RouterInner>,
}

struct RouterInner {
    inbox: std::sync::Mutex<Option<AgentInbox>>,
    /// 不同已认证对端可以合法地使用同一个 JSON-RPC ID。
    parked: std::sync::Mutex<HashMap<ResponseKey, VecDeque<(Bytes, Instant)>>>,
    parked_total: AtomicUsize,
    notify: tokio::sync::Notify,
    /// drain 任务只允许启动一次。
    drain_task: OnceLock<tokio::task::AbortHandle>,
}

impl Drop for RouterInner {
    fn drop(&mut self) {
        if let Some(task) = self.drain_task.get() {
            task.abort();
        }
    }
}

impl FrameRouter {
    /// 用节点交付的入站通道创建分发器。
    pub fn new(rx: impl Into<AgentInbox>) -> Self {
        Self {
            inner: Arc::new(RouterInner {
                inbox: std::sync::Mutex::new(Some(rx.into())),
                parked: std::sync::Mutex::new(HashMap::new()),
                parked_total: AtomicUsize::new(0),
                notify: tokio::sync::Notify::new(),
                drain_task: OnceLock::new(),
            }),
        }
    }

    /// 当前暂存帧总数（诊断/测试）。
    pub fn total_parked(&self) -> usize {
        self.inner.parked_total.load(Ordering::Relaxed)
    }

    /// 惰性启动 drain 任务（需要在 async 上下文；`call_remote_*` 均是）。
    fn ensure_drain(&self) {
        self.inner.drain_task.get_or_init(|| {
            const PARKED_TTL: Duration = Duration::from_secs(120);
            let mut rx = self
                .inner
                .inbox
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("OnceLock 初始化器独占入站接收端");
            let weak = Arc::downgrade(&self.inner);
            let mut last_sweep = Instant::now();
            tokio::spawn(async move {
                while let Some(inbound) = rx.recv().await {
                    let Some(inner) = weak.upgrade() else { break };
                    let Some(parsed) = parse_frame(&inbound.payload) else {
                        continue;
                    };
                    if parsed.is_request() {
                        continue;
                    }
                    let id = (inbound.peer, parsed.request_id().clone());
                    let now = Instant::now();
                    {
                        let mut parked = inner.parked.lock().unwrap_or_else(|e| e.into_inner());
                        if now.duration_since(last_sweep) >= Duration::from_secs(1) {
                            let mut removed = 0usize;
                            parked.retain(|_, q| {
                                while q
                                    .front()
                                    .is_some_and(|(_, at)| now.duration_since(*at) >= PARKED_TTL)
                                {
                                    q.pop_front();
                                    removed += 1;
                                }
                                !q.is_empty()
                            });
                            if removed > 0 {
                                inner.parked_total.fetch_sub(removed, Ordering::Relaxed);
                            }
                            last_sweep = now;
                        }
                        let over_per_id = parked
                            .get(&id)
                            .is_some_and(|q| q.len() >= MAX_PARKED_PER_ID);
                        let over_total =
                            inner.parked_total.load(Ordering::Relaxed) >= MAX_PARKED_TOTAL;
                        if over_per_id || over_total {
                            // 满时拒收新到帧：pop_front 丢最老帧会丢掉 seq=0 前缀或先到分块，
                            // 导致整组多片响应/请求永远无法重组。保留已到达的前缀更有价值。
                            continue;
                        }
                        parked
                            .entry(id)
                            .or_default()
                            .push_back((inbound.payload, now));
                        inner.parked_total.fetch_add(1, Ordering::Relaxed);
                    }
                    inner.notify.notify_waiters();
                }
            })
            .abort_handle()
        });
    }

    /// 取走某 id 队列头部第一个满足谓词的帧（没有则 `None`）。
    fn take_matching<P>(&self, key: &ResponseKey, predicate: P) -> Option<Bytes>
    where
        P: Fn(&Bytes) -> bool,
    {
        let mut parked = self.inner.parked.lock().unwrap_or_else(|e| e.into_inner());
        let queue = parked.get_mut(key)?;
        if let Some(idx) = queue.iter().position(|(p, _)| predicate(p)) {
            let (payload, _) = queue.remove(idx)?;
            self.inner.parked_total.fetch_sub(1, Ordering::Relaxed);
            if queue.is_empty() {
                parked.remove(key);
            }
            Some(payload)
        } else {
            None
        }
    }

    /// 清理某请求残留的暂存帧（调用方超时/报错后不再有人消费它们）。
    fn drop_parked(&self, key: &ResponseKey) {
        let mut parked = self.inner.parked.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(queue) = parked.remove(key) {
            let n = queue.len();
            if n > 0 {
                self.inner.parked_total.fetch_sub(n, Ordering::Relaxed);
            }
        }
    }

    /// 等待：先登记兴趣（`enable`），再检查 `check()`，最后睡到下一次唤醒。
    /// `check` 返回 `Some(payload)` 即命中；返回 `None` 表示当前无匹配、继续等。
    async fn wait_for<F>(&self, mut check: F, deadline: Instant) -> Option<Bytes>
    where
        F: FnMut() -> Option<Bytes>,
    {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            // 先 enable 再检查：保证「检查之后、睡眠之前」到达的帧能唤醒自己。
            notified.as_mut().enable();
            if let Some(hit) = check() {
                return Some(hit);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                // 超时前最后再看一眼 parked（唤醒与超时竞态兜底）。
                if let Some(hit) = check() {
                    return Some(hit);
                }
                return None;
            }
        }
    }
}

/// 基于真实数据面的传输实现。
///
/// - `sessions`：节点的数据面会话管理器（提供 `agent_send` 出站接缝）；
/// - `rx`：节点交付的**已解密**智能体 RPC 帧（由节点层投递）。
#[derive(Clone)]
pub struct DataPlaneTransport {
    sessions: SessionManager,
    router: FrameRouter,
    /// 本机节点 ID（作为调用方标识回传）。
    self_id: NodeId,
    /// 调用超时。
    timeout: Duration,
}

impl DataPlaneTransport {
    /// 创建传输实现。
    pub fn new(sessions: SessionManager, rx: impl Into<AgentInbox>, self_id: NodeId) -> Self {
        Self::with_router(sessions, FrameRouter::new(rx), self_id)
    }

    /// 用已有分发器创建传输（A-4：节点内的调度器与 MCP 桥接共用一个响应接收端，
    /// 不出现第二个消费者抢帧）。
    pub fn with_router(sessions: SessionManager, router: FrameRouter, self_id: NodeId) -> Self {
        Self {
            sessions,
            router,
            self_id,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// 设置调用超时。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 本机节点 ID。
    pub fn self_id(&self) -> &NodeId {
        &self.self_id
    }

    /// 分发器引用（测试与宿主接线复用）。
    pub fn router(&self) -> &FrameRouter {
        &self.router
    }

    /// 等待匹配 `request_id` 的响应 / 错误帧（其它 id 的帧留在路由里给真正等待方）。
    async fn await_response(
        &self,
        peer: NodeId,
        request_id: &str,
        timeout: Duration,
    ) -> Result<AgentRpcFrame, String> {
        let key = (peer, StringOrNumber::Str(request_id.to_owned()));
        match self.router.collect(&key, timeout).await {
            Ok(Collected::Frame(frame)) => Ok(frame),
            Ok(Collected::Chunks(_)) => Err("收到非响应帧".into()),
            Err(e) if e.contains("超时") => Err(format!("等待智能体响应超时（{timeout:?}）")),
            Err(e) => Err(e),
        }
    }
}

impl FrameRouter {
    /// 流式等待：普通分块按序交付；回包片段还原后按单帧语义交付。
    async fn await_chunks(
        &self,
        key: &ResponseKey,
        timeout: Duration,
    ) -> Result<Vec<Value>, String> {
        match self.collect(key, timeout).await? {
            Collected::Chunks(chunks) => Ok(chunks),
            Collected::Frame(AgentRpcFrame::Response(r)) => {
                Ok(vec![r.result.unwrap_or(Value::Null)])
            }
            Collected::Frame(AgentRpcFrame::Error(e)) => Err(e.message),
            Collected::Frame(_) => Err("流式响应帧类型不一致".into()),
        }
    }

    /// 先到、后到的帧走同一路径；末块先到时等齐 0..=末块，再交付完整结果。
    /// 分块若全部是回包片段（A-2），拼回原帧后以 [`Collected::Frame`] 返回。
    async fn collect(&self, key: &ResponseKey, timeout: Duration) -> Result<Collected, String> {
        let result = self.collect_inner(key, timeout).await;
        if result.is_err() {
            // 超时或协议错误后不再有人消费该 id 的迟到分片：立即清掉，防占满全局暂存。
            self.drop_parked(key);
        }
        result
    }

    async fn collect_inner(
        &self,
        key: &ResponseKey,
        timeout: Duration,
    ) -> Result<Collected, String> {
        self.ensure_drain();
        let deadline = Instant::now() + timeout;
        let mut chunks = BTreeMap::new();
        let mut last_seq = None;
        let mut bytes = 0usize;
        let timed_out = || format!("等待智能体流式响应超时（{timeout:?}）");
        loop {
            if Instant::now() >= deadline {
                return Err(timed_out());
            }
            let payload = self
                .wait_for(|| self.take_matching(key, |_| true), deadline)
                .await
                .ok_or_else(timed_out)?;
            match parse_frame(&payload) {
                Some(frame @ AgentRpcFrame::Response(_)) if chunks.is_empty() => {
                    return Ok(Collected::Frame(frame));
                }
                Some(frame @ AgentRpcFrame::Error(_)) => return Ok(Collected::Frame(frame)),
                Some(AgentRpcFrame::StreamChunk(c)) => {
                    if c.seq >= MAX_PARKED_TOTAL as u64 {
                        return Err("智能体响应分块数超限".into());
                    }
                    if last_seq.is_some_and(|n| c.seq > n || (c.done && c.seq != n))
                        || (c.done && chunks.last_key_value().is_some_and(|(&n, _)| n > c.seq))
                    {
                        return Err("智能体响应分块终点不一致".into());
                    }
                    if c.done {
                        last_seq = Some(c.seq);
                    }
                    if let std::collections::btree_map::Entry::Vacant(slot) = chunks.entry(c.seq) {
                        bytes = bytes.saturating_add(payload.len());
                        if bytes > MAX_STREAM_BYTES {
                            return Err("智能体流式响应过大".into());
                        }
                        slot.insert(c.data);
                    }
                    if last_seq.is_some_and(|n| chunks.len() as u64 == n + 1) {
                        let values: Vec<Value> = chunks.into_values().collect();
                        return match decode_fragments(&values) {
                            Some(Ok(frame)) => Ok(Collected::Frame(frame)),
                            Some(Err(e)) => Err(e),
                            None => Ok(Collected::Chunks(values)),
                        };
                    }
                }
                _ => return Err("流式响应帧类型不一致".into()),
            }
        }
    }
}

impl AgentTransport for DataPlaneTransport {
    fn call_remote<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a Value,
    ) -> BoxFuture<'a, Result<RpcResponse, String>> {
        Box::pin(self.call_remote_async(target_node_id, caller_node_id, tool_name, args))
    }

    fn call_remote_with_agent<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a Value,
        ctx: CallContext<'a>,
    ) -> BoxFuture<'a, Result<RpcResponse, String>> {
        Box::pin(self.call_remote_with_agent_async(
            target_node_id,
            caller_node_id,
            tool_name,
            args,
            ctx,
        ))
    }

    fn call_remote_stream<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        tool_name: &'a str,
        args: &'a Value,
    ) -> BoxFuture<'a, Result<Vec<Value>, String>> {
        Box::pin(self.call_remote_stream_async(target_node_id, caller_node_id, tool_name, args))
    }

    fn cancel_remote<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        target_request_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(self.cancel_remote_async(target_node_id, caller_node_id, target_request_id))
    }

    /// E-1：跨设备会话发现（`sessions/list`）。
    fn list_remote_sessions<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<crate::remote::RemoteSessionSummary>, String>> {
        Box::pin(self.list_remote_sessions_async(target_node_id, caller_node_id))
    }

    /// E-2：跨设备令牌签发（`tokens/request`；目标节点可要求审批）。
    fn request_remote_token<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        session_id: &'a str,
        permissions: &'a [String],
        agent_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<crate::remote::IssuedRemoteToken, String>> {
        Box::pin(self.request_remote_token_async(
            target_node_id,
            caller_node_id,
            session_id,
            permissions,
            agent_id,
        ))
    }

    /// F-4：取目标节点上同一 callId 的审计步骤（只读、精简字段）。
    fn fetch_remote_call_audit<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
        call_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>, String>> {
        Box::pin(self.fetch_remote_call_audit_async(target_node_id, caller_node_id, call_id))
    }

    /// G-3：取目标节点的工具 schema（`tools/schemas`；按需取回，不进描述符）。
    fn fetch_remote_tool_schemas<'a>(
        &'a self,
        target_node_id: &'a str,
        caller_node_id: &'a str,
    ) -> BoxFuture<'a, Result<std::collections::HashMap<String, serde_json::Value>, String>> {
        Box::pin(self.fetch_remote_tool_schemas_async(target_node_id, caller_node_id))
    }
}

/// 远程开机（WoL）0x07 调用错误（保留错误码，便于区分旧版本 / 未授权 / 限流）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WolCallError {
    pub code: i64,
    pub message: String,
}

impl DataPlaneTransport {
    /// 发送一帧请求；超过数据面单帧上限时自动按 0x07 请求分片编码（支持大参数）。
    async fn send_frame(&self, dst: NodeId, frame: &AgentRpcFrame) -> Result<(), String> {
        let payloads = encode_request_payloads(frame)?;
        for (index, payload) in payloads.into_iter().enumerate() {
            // 队列满时背压等待（最多 5s），不再因队列满静默丢片导致整组请求永不完整。
            self.sessions
                .agent_send_raw_reliable(dst, payload, 5_000)
                .await?;
            if (index + 1) % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
        Ok(())
    }

    /// 远程开机（WoL）0x07 方法调用（`wol/register` / `wol/register-controller` /
    /// `wol/wake` / `wol/status` / `wol/unregister`）。
    ///
    /// 与 `tools/call` 不同：请求走同一加密 0x07 通道，但错误帧保留原始错误码。
    pub async fn wol_call_async(
        &self,
        target_node_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, WolCallError> {
        let dst = parse_node_id(target_node_id).map_err(|e| WolCallError {
            code: crate::mcp::error_codes::INVALID_PARAMS,
            message: e,
        })?;
        let request_id = format!("mh-wol-{}", next_request_id());
        let frame = AgentRpcFrame::request(request_id.clone(), method, Some(params));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| WolCallError {
                code: crate::mcp::error_codes::TARGET_UNREACHABLE,
                message: format!("发送远程开机请求失败: {e}"),
            })?;
        let resp = self
            .await_response(dst, &request_id, self.timeout)
            .await
            .map_err(|e| WolCallError {
                code: crate::mcp::error_codes::TARGET_UNREACHABLE,
                message: e,
            })?;
        match resp {
            AgentRpcFrame::Response(r) => Ok(r.result.unwrap_or(Value::Null)),
            AgentRpcFrame::Error(e) => Err(WolCallError {
                code: e.code,
                message: e.message,
            }),
            _ => Err(WolCallError {
                code: crate::mcp::error_codes::INTERNAL_ERROR,
                message: "远程开机响应帧类型不一致".into(),
            }),
        }
    }

    /// E-1：向目标节点要会话目录（`sessions/list`，只回元数据）。
    pub async fn list_remote_sessions_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
    ) -> Result<Vec<crate::remote::RemoteSessionSummary>, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-sessions-{}", next_request_id());
        let frame = AgentRpcFrame::request(request_id.clone(), "sessions/list", None);
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码会话目录帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => {
                let items = r
                    .result
                    .and_then(|value| value.get("sessions").cloned())
                    .unwrap_or(Value::Null);
                serde_json::from_value(items).map_err(|e| format!("会话目录解析失败: {e}"))
            }
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("会话目录响应帧类型不一致".into()),
        }
    }

    /// Phase R-2：向目标节点查询已共享的本机 Harness 目录与 Mesh Session 网关端口（`harnesses/list`）。
    pub async fn list_remote_harnesses_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
    ) -> Result<crate::remote::RemoteHarnessDirectory, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-harnesses-{}", next_request_id());
        let frame = AgentRpcFrame::request(request_id.clone(), "harnesses/list", None);
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码 Harness 目录请求帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => serde_json::from_value(r.result.unwrap_or(Value::Null))
                .map_err(|e| format!("Harness 目录解析失败: {e}")),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("Harness 目录响应帧类型不一致".into()),
        }
    }

    /// Phase R-2：请求目标节点按已共享 `harnessId` 创建受控会话（`sessions/create`）。
    pub async fn create_remote_session_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        params: &crate::remote::RemoteSessionCreateParams,
        agent_id: Option<&str>,
    ) -> Result<crate::remote::RemoteCreatedSession, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-create-ses-{}", next_request_id());
        let mut body =
            serde_json::to_value(params).map_err(|e| format!("编码会话创建参数失败: {e}"))?;
        if let Some(agent) = agent_id {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("agent".into(), Value::String(agent.to_string()));
            }
        }
        insert_wait_approval(&mut body, self.timeout);
        let frame = AgentRpcFrame::request(request_id.clone(), "sessions/create", Some(body));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码会话创建帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => serde_json::from_value(r.result.unwrap_or(Value::Null))
                .map_err(|e| format!("会话创建响应解析失败: {e}")),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("会话创建响应帧类型不一致".into()),
        }
    }

    /// Phase R-2：请求目标节点对会话执行控制动作（`sessions/action`）。
    pub async fn act_remote_session_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        params: &crate::remote::RemoteSessionActionParams,
        agent_id: Option<&str>,
    ) -> Result<crate::remote::RemoteSessionSummary, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-act-ses-{}", next_request_id());
        let mut body =
            serde_json::to_value(params).map_err(|e| format!("编码会话动作参数失败: {e}"))?;
        if let Some(agent) = agent_id {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("agent".into(), Value::String(agent.to_string()));
            }
        }
        insert_wait_approval(&mut body, self.timeout);
        let frame = AgentRpcFrame::request(request_id.clone(), "sessions/action", Some(body));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码会话动作帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => serde_json::from_value(r.result.unwrap_or(Value::Null))
                .map_err(|e| format!("会话动作响应解析失败: {e}")),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("会话动作响应帧类型不一致".into()),
        }
    }

    /// Phase R-3（ADR-0025）：请求目标节点打开已共享 Harness 的 WebUI（`web/open`）。
    pub async fn open_remote_web_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        params: &crate::remote::RemoteWebOpenParams,
        agent_id: Option<&str>,
    ) -> Result<crate::remote::RemoteWebOpened, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-open-web-{}", next_request_id());
        let mut body =
            serde_json::to_value(params).map_err(|e| format!("编码 WebUI 打开参数失败: {e}"))?;
        if let Some(agent) = agent_id {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("agent".into(), Value::String(agent.to_string()));
            }
        }
        insert_wait_approval(&mut body, self.timeout.max(WEB_OPEN_TIMEOUT));
        let frame = AgentRpcFrame::request(request_id.clone(), "web/open", Some(body));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码 WebUI 打开帧失败: {e}"))?;
        let resp = self
            .await_response(dst, &request_id, self.timeout.max(WEB_OPEN_TIMEOUT))
            .await?;
        match resp {
            AgentRpcFrame::Response(r) => serde_json::from_value(r.result.unwrap_or(Value::Null))
                .map_err(|e| format!("WebUI 打开响应解析失败: {e}")),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("WebUI 打开响应帧类型不一致".into()),
        }
    }

    /// 回收目标节点上远程 WebUI 的回环反代（`web/close`）。
    pub async fn close_remote_web_async(
        &self,
        target_node_id: &str,
        proxy_id: &str,
        session_id: &str,
    ) -> Result<(), String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-close-web-{}", next_request_id());
        let params = serde_json::json!({ "proxyId": proxy_id, "sessionId": session_id });
        let frame = AgentRpcFrame::request(request_id.clone(), "web/close", Some(params));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码 WebUI 关闭帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(_) => Ok(()),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("WebUI 关闭响应帧类型不一致".into()),
        }
    }

    /// E-2：向目标节点申请会话令牌（`tokens/request`；目标节点可要求人工审批）。
    pub async fn request_remote_token_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        session_id: &str,
        permissions: &[String],
        agent_id: Option<&str>,
    ) -> Result<crate::remote::IssuedRemoteToken, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-token-{}", next_request_id());
        let mut params = serde_json::json!({
            "sessionId": session_id,
            "permissions": permissions,
        });
        if let Some(agent) = agent_id {
            params["agent"] = Value::String(agent.to_string());
        }
        insert_wait_approval(&mut params, self.timeout);
        let frame = AgentRpcFrame::request(request_id.clone(), "tokens/request", Some(params));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码令牌请求帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => serde_json::from_value(r.result.unwrap_or(Value::Null))
                .map_err(|e| format!("令牌响应解析失败: {e}")),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("令牌响应帧类型不一致".into()),
        }
    }

    /// F-4：取目标节点上同一 callId 的审计步骤（`audit/call`，只读、精简字段）。
    pub async fn fetch_remote_call_audit_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        call_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-audit-{}", next_request_id());
        let frame = AgentRpcFrame::request(
            request_id.clone(),
            "audit/call",
            Some(serde_json::json!({ "callId": call_id })),
        );
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码审计请求帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => {
                let items = r
                    .result
                    .and_then(|value| value.get("steps").cloned())
                    .unwrap_or(Value::Null);
                serde_json::from_value(items).map_err(|e| format!("审计步骤解析失败: {e}"))
            }
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("审计响应帧类型不一致".into()),
        }
    }

    /// G-3：取目标节点的工具 schema（`tools/schemas`，只读）。
    pub async fn fetch_remote_tool_schemas_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
    ) -> Result<std::collections::HashMap<String, serde_json::Value>, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-schemas-{}", next_request_id());
        let frame = AgentRpcFrame::request(request_id.clone(), "tools/schemas", None);
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码 schema 请求帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => {
                let items = r
                    .result
                    .and_then(|value| value.get("schemas").cloned())
                    .unwrap_or(Value::Null);
                serde_json::from_value(items).map_err(|e| format!("schema 解析失败: {e}"))
            }
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("schema 响应帧类型不一致".into()),
        }
    }

    /// D-3（决策 D5）：向目标节点发 `tools/cancel`（**有回执**，区别于通知）。
    ///
    /// 被调方按 `(调用方, request_id)` 找到进行中的调用并置位取消标志；
    /// 找不到时如实返回 `false`（调用可能已结束）。
    pub async fn cancel_remote_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        target_request_id: &str,
    ) -> Result<bool, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-cancel-{}", next_request_id());
        let params = serde_json::json!({ "requestId": target_request_id });
        let frame = AgentRpcFrame::request(request_id.clone(), "tools/cancel", Some(params));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码取消帧失败: {e}"))?;
        let resp = self.await_response(dst, &request_id, self.timeout).await?;
        match resp {
            AgentRpcFrame::Response(r) => Ok(r
                .result
                .and_then(|value| value.get("cancelled").and_then(Value::as_bool))
                .unwrap_or(false)),
            AgentRpcFrame::Error(e) => Err(e.message),
            _ => Err("取消响应帧类型不一致".into()),
        }
    }

    /// 异步版的单次调用。
    ///
    /// 超时后**不盲重发、不作废会话**：请求可能已在远端执行，盲重发会双执行副作用工具；
    /// 直接返回超时错误并记录通道遥测。
    pub async fn call_remote_async(
        &self,
        target_node_id: &str,
        caller_node_id: &str,
        tool_name: &str,
        args: &Value,
    ) -> Result<RpcResponse, String> {
        self.call_remote_with_agent_async(
            target_node_id,
            caller_node_id,
            tool_name,
            args,
            CallContext::default(),
        )
        .await
    }

    /// B-4 / B-10 / D-3：带**调用上下文**的单次调用。
    ///
    /// - `ctx.agent_id`：进 `tools/call` 的 `params.agent`，被调方据此裁决
    ///   `caller_agent` 维度的授权规则（原来恒为缺省 `remote` ⇒ 规则永不匹配）；
    /// - `ctx.timeout`：覆盖实例默认超时（B-10：调度策略 5s 时传输层不再按 30s 等）；
    /// - `ctx.request_id`：指定远端 request_id（D-3：取消时据此点名）。
    pub async fn call_remote_with_agent_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        tool_name: &str,
        args: &Value,
        ctx: CallContext<'_>,
    ) -> Result<RpcResponse, String> {
        let dst = parse_node_id(target_node_id)?;
        // D-3：调用方可指定 request_id（桥接 / 调度器据此在取消时精确点名）；
        // 缺省仍用进程内自增 id。
        let request_id = ctx
            .request_id
            .map(str::to_string)
            .unwrap_or_else(|| format!("mh-{}", next_request_id()));
        let mut params = serde_json::json!({
            "name": tool_name,
            "arguments": args,
        });
        if let Some(agent) = ctx.agent_id.filter(|a| !a.trim().is_empty()) {
            params["agent"] = Value::String(agent.to_string());
        }
        // E-8：带证书时 `caller_agent` 由被调方验签确认（不可伪造）。
        if let Some(cert) = ctx.agent_cert {
            params["agentCert"] = serde_json::to_value(cert).unwrap_or(Value::Null);
        }
        let timeout = ctx.timeout.unwrap_or(self.timeout);
        insert_wait_approval(&mut params, timeout);
        let frame = AgentRpcFrame::request(request_id.clone(), "tools/call", Some(params.clone()));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码智能体帧失败: {e}"))?;
        let resp = match self.await_response(dst, &request_id, timeout).await {
            Ok(frame) => {
                self.sessions.record_agent_success(dst);
                frame
            }
            Err(e) => {
                if e.contains("超时") {
                    // D-P2-06：超时记录智能体通道退化；不做 mh_retry 盲重发（防双执行）。
                    self.sessions.record_agent_timeout(dst, "rpc_timeout");
                }
                return Err(e);
            }
        };
        match resp {
            AgentRpcFrame::Response(r) => Ok(RpcResponse {
                jsonrpc: "2.0".into(),
                id: RpcId::Str(request_id),
                result: r.result,
                error: None,
            }),
            AgentRpcFrame::Error(e) => Ok(RpcResponse {
                jsonrpc: "2.0".into(),
                id: RpcId::Str(request_id),
                result: None,
                error: Some(RpcError {
                    code: e.code,
                    message: e.message,
                    data: e.data,
                }),
            }),
            _ => Err("收到非响应帧".into()),
        }
    }

    /// 异步版的流式调用。
    pub async fn call_remote_stream_async(
        &self,
        target_node_id: &str,
        _caller_node_id: &str,
        tool_name: &str,
        args: &Value,
    ) -> Result<Vec<Value>, String> {
        let dst = parse_node_id(target_node_id)?;
        let request_id = format!("mh-{}", next_request_id());
        let mut params = serde_json::json!({
            "name": tool_name,
            "arguments": args,
            "stream": true,
        });
        insert_wait_approval(&mut params, self.timeout);
        let frame = AgentRpcFrame::request(request_id.clone(), "tools/call", Some(params.clone()));
        self.send_frame(dst, &frame)
            .await
            .map_err(|e| format!("编码智能体帧失败: {e}"))?;
        match self
            .router
            .await_chunks(
                &(dst, StringOrNumber::Str(request_id.clone())),
                self.timeout,
            )
            .await
        {
            Ok(chunks) => {
                self.sessions.record_agent_success(dst);
                Ok(chunks)
            }
            Err(e) => {
                if e.contains("超时") {
                    self.sessions.record_agent_timeout(dst, "stream_timeout");
                }
                Err(e)
            }
        }
    }
}

/// 解析一帧已解密的智能体 RPC 载荷。
fn parse_frame(payload: &Bytes) -> Option<AgentRpcFrame> {
    serde_json::from_slice(payload).ok()
}

/// 解析十六进制 NodeId。
pub fn parse_node_id(s: &str) -> Result<NodeId, String> {
    let bytes = hex_to_bytes(s).ok_or_else(|| format!("非法 NodeId: {s}"))?;
    if bytes.len() != NODE_ID_LEN {
        return Err(format!(
            "NodeId 长度应为 {NODE_ID_LEN} 字节，实际 {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; NODE_ID_LEN];
    out.copy_from_slice(&bytes);
    Ok(NodeId(out))
}

/// NodeId 字节长度。
pub const NODE_ID_LEN: usize = 8;

/// 十六进制 → 字节。
pub fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_start_matches("0x");
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

/// 请求 ID 计数器（进程内单调递增）。
fn next_request_id() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// `AgentRpcResponse` → `RpcResponse`（协议层与 agent 层互转）。
pub fn from_proto_response(r: AgentRpcResponse) -> RpcResponse {
    RpcResponse {
        jsonrpc: "2.0".into(),
        id: RpcId::Str(r.id.as_str()),
        result: r.result,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::agent::{AgentRpcChunk, StringOrNumber};
    use tokio::sync::mpsc;

    fn key(id: &str) -> ResponseKey {
        (NodeId([1; 8]), StringOrNumber::Str(id.into()))
    }

    fn inbound(payload: Value) -> InboundAgentRpc {
        InboundAgentRpc {
            peer: NodeId([1; 8]),
            self_id: NodeId([9; 8]),
            payload: Bytes::from(serde_json::to_vec(&payload).unwrap()),
        }
    }

    fn response_payload(id: &str, marker: &str) -> Value {
        serde_json::json!({
            "Response": { "id": id, "result": { "marker": marker } }
        })
    }

    /// ISS-P1-03 回归：两个并发等待方各等各的 id，交错到达的响应**互不吞**。
    #[tokio::test]
    async fn concurrent_waiters_receive_their_own_frames() {
        let (tx, rx) = mpsc::unbounded_channel();
        let router = FrameRouter::new(rx);
        // 模拟 call_remote 的等待逻辑（不依赖 SessionManager）。
        let wait_a = {
            let router = router.clone();
            tokio::spawn(async move {
                router.ensure_drain();
                router
                    .wait_for(
                        || {
                            router.take_matching(&key("mh-a"), |p| {
                                matches!(parse_frame(p), Some(AgentRpcFrame::Response(_)))
                            })
                        },
                        Instant::now() + Duration::from_secs(5),
                    )
                    .await
            })
        };
        let wait_b = {
            let router = router.clone();
            tokio::spawn(async move {
                router
                    .wait_for(
                        || {
                            router.take_matching(&key("mh-b"), |p| {
                                matches!(parse_frame(p), Some(AgentRpcFrame::Response(_)))
                            })
                        },
                        Instant::now() + Duration::from_secs(5),
                    )
                    .await
            })
        };
        // 先送 B 的帧（A 先到），再送 A 的帧：旧实现会把第一个读到的帧丢弃给另一侧。
        let _ = tx.send(inbound(response_payload("mh-b", "B")));
        let _ = tx.send(inbound(response_payload("mh-a", "A")));
        let a = wait_a.await.unwrap().expect("A 必须收到自己的帧（不被吞）");
        let b = wait_b.await.unwrap().expect("B 必须收到自己的帧（不被吞）");
        let va: Value = serde_json::from_slice(&a).unwrap();
        let vb: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(va["Response"]["result"]["marker"], "A");
        assert_eq!(vb["Response"]["result"]["marker"], "B");
    }

    /// 帧先于等待方到达（parked 命中路径）也要能取到。
    #[tokio::test]
    async fn frames_arriving_before_waiter_are_parked() {
        let (tx, rx) = mpsc::unbounded_channel();
        let router = FrameRouter::new(rx);
        router.clone().ensure_drain();
        let _ = tx.send(inbound(response_payload("mh-1", "P")));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let hit = router
            .clone()
            .wait_for(
                || router.take_matching(&key("mh-1"), |_| true),
                Instant::now() + Duration::from_secs(2),
            )
            .await;
        assert!(hit.is_some(), "先到的帧必须被暂存并可由后到的等待方取走");
    }

    /// 无主帧不会无界增长（全局上限）。
    #[tokio::test]
    async fn parked_queue_is_bounded() {
        let (tx, rx) = mpsc::unbounded_channel();
        let router = FrameRouter::new(rx);
        let r = router.clone();
        r.ensure_drain();
        for i in 0..(MAX_PARKED_TOTAL + 64) {
            let _ = tx.send(inbound(response_payload(&format!("orphan-{i}"), "x")));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let total = r.total_parked();
        assert!(
            total <= MAX_PARKED_TOTAL,
            "暂存帧必须有限：{total} > {MAX_PARKED_TOTAL}"
        );
    }

    #[tokio::test]
    async fn bounded_inbox_routes_same_id_by_peer_and_preserves_id_type() {
        let (tx, rx) = mpsc::channel(4);
        let router = FrameRouter::new(rx);
        let a = NodeId([1; 8]);
        let b = NodeId([2; 8]);
        let keys = [
            (a, StringOrNumber::Str("7".into())),
            (b, StringOrNumber::Str("7".into())),
            (a, StringOrNumber::Num(7)),
        ];
        for (idx, (peer, id)) in keys.iter().enumerate() {
            let frame = AgentRpcFrame::response(id.clone(), serde_json::json!(idx));
            tx.try_send(InboundAgentRpc {
                peer: *peer,
                ..inbound(serde_json::to_value(frame).unwrap())
            })
            .unwrap();
        }
        // 先送达再开始等待，取帧的顺序也不同于到达顺序。
        for idx in [2, 1, 0] {
            assert_eq!(
                router
                    .await_chunks(&keys[idx], Duration::from_secs(2))
                    .await
                    .unwrap(),
                vec![serde_json::json!(idx)]
            );
        }
        drop(router);
        tokio::time::timeout(Duration::from_secs(2), tx.closed())
            .await
            .expect("释放末个 router 必须关闭尚有发送者的空闲收件箱");
    }

    #[tokio::test]
    async fn streams_wait_for_missing_chunks_and_do_not_deliver_duplicates() {
        let router_key = key("normal-stream");
        let (tx, rx) = mpsc::channel(4);
        let router = FrameRouter::new(rx);
        for seq in [2, 0, 0, 1] {
            let frame =
                AgentRpcFrame::chunk(router_key.1.clone(), seq, seq == 2, serde_json::json!(seq));
            tx.try_send(inbound(serde_json::to_value(frame).unwrap()))
                .unwrap();
        }
        assert_eq!(
            router
                .await_chunks(&router_key, Duration::from_secs(2))
                .await
                .unwrap(),
            vec![
                serde_json::json!(0),
                serde_json::json!(1),
                serde_json::json!(2)
            ]
        );
    }

    #[tokio::test]
    async fn streams_report_a_missing_part_instead_of_succeeding_with_partial_data() {
        let router_key = key("incomplete-stream");
        let (tx, rx) = mpsc::channel(1);
        let router = FrameRouter::new(rx);
        let end = AgentRpcFrame::chunk(router_key.1.clone(), 1, true, Value::Null);
        tx.try_send(inbound(serde_json::to_value(end).unwrap()))
            .unwrap();
        assert!(router
            .await_chunks(&router_key, Duration::from_millis(100))
            .await
            .unwrap_err()
            .contains("超时"));
    }

    #[tokio::test]
    async fn streams_reject_sequences_outside_the_assembly_limit() {
        let router_key = key("limited-stream");
        let (tx, rx) = mpsc::channel(1);
        let router = FrameRouter::new(rx);
        let part = AgentRpcFrame::chunk(
            router_key.1.clone(),
            MAX_PARKED_TOTAL as u64,
            false,
            Value::Null,
        );
        tx.try_send(inbound(serde_json::to_value(part).unwrap()))
            .unwrap();
        assert!(router
            .await_chunks(&router_key, Duration::from_secs(2))
            .await
            .unwrap_err()
            .contains("超限"));
    }

    #[test]
    fn parses_node_id() {
        let id = parse_node_id("0011223344556677").unwrap();
        assert_eq!(id.to_string(), "0011223344556677");
        // 长度不对 → 拒绝。
        assert!(parse_node_id("00112233445566778899").is_err());
    }

    #[test]
    fn rejects_bad_node_id() {
        assert!(parse_node_id("zz").is_err());
        assert!(parse_node_id("0011").is_err());
    }

    #[test]
    fn hex_roundtrip() {
        let b = hex_to_bytes("deadbeef").unwrap();
        assert_eq!(b, vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn request_ids_are_unique() {
        let a = next_request_id();
        let b = next_request_id();
        assert_ne!(a, b);
    }

    #[test]
    fn chunk_frames_roundtrip() {
        let chunk = AgentRpcChunk {
            id: StringOrNumber::Str("mh-9".into()),
            seq: 3,
            done: true,
            data: serde_json::json!({"part": 3}),
        };
        let frame = AgentRpcFrame::StreamChunk(chunk);
        let payload = Bytes::from(serde_json::to_vec(&frame).unwrap());
        match parse_frame(&payload) {
            Some(AgentRpcFrame::StreamChunk(c)) => {
                assert_eq!(c.id.as_str(), "mh-9");
                assert!(c.done);
            }
            other => panic!("应解析回 StreamChunk，实际 {other:?}"),
        }
    }

    fn inbound_bytes(payload: Vec<u8>) -> InboundAgentRpc {
        InboundAgentRpc {
            peer: NodeId([1; 8]),
            self_id: NodeId([9; 8]),
            payload: Bytes::from(payload),
        }
    }

    fn big_response(id: &str, len: usize) -> AgentRpcFrame {
        AgentRpcFrame::response(
            StringOrNumber::Str(id.into()),
            serde_json::json!({ "ok": true, "output": "x".repeat(len) }),
        )
    }

    #[test]
    fn small_reply_is_sent_as_one_frame() {
        let frame = big_response("mh-small", 16);
        let payloads = encode_reply_payloads(&frame);
        assert_eq!(payloads, vec![serde_json::to_vec(&frame).unwrap()]);
    }

    /// A-2：64 KiB 回包拆成多片，每片不超过数据面单帧上限，乱序到达也能完整还原。
    #[tokio::test]
    async fn large_reply_is_fragmented_and_reassembled() {
        let frame = big_response("mh-big", 64 * 1024);
        let mut payloads = encode_reply_payloads(&frame);
        assert!(payloads.len() > 1);
        for p in &payloads {
            assert!(
                p.len() <= mobihop_dataplane::session::MAX_PLAINTEXT,
                "{}",
                p.len()
            );
        }
        payloads.reverse();
        let (tx, rx) = mpsc::channel(payloads.len());
        let router = FrameRouter::new(rx);
        for p in payloads {
            tx.try_send(inbound_bytes(p)).unwrap();
        }
        match router.collect(&key("mh-big"), Duration::from_secs(2)).await {
            Ok(Collected::Frame(got)) => assert_eq!(got, frame),
            Ok(Collected::Chunks(_)) => panic!("片段必须还原为单帧"),
            Err(e) => panic!("还原失败：{e}"),
        }
    }

    #[tokio::test]
    async fn stream_waiter_unwraps_fragmented_response() {
        let frame = big_response("mh-stream-big", 8 * 1024);
        let payloads = encode_reply_payloads(&frame);
        let (tx, rx) = mpsc::channel(payloads.len());
        let router = FrameRouter::new(rx);
        for p in payloads {
            tx.try_send(inbound_bytes(p)).unwrap();
        }
        let out = router
            .await_chunks(&key("mh-stream-big"), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["output"].as_str().unwrap().len(), 8 * 1024);
    }

    #[test]
    fn large_request_is_fragmented_and_reassembled() {
        use base64::Engine;
        let frame = AgentRpcFrame::request(
            "mh-req-big".to_string(),
            "tools/call",
            Some(serde_json::json!({
                "name": "fs_write",
                "arguments": { "content": "x".repeat(200 * 1024) }
            })),
        );
        let payloads = encode_request_payloads(&frame).expect("大请求应可分片编码");
        assert!(payloads.len() > 1);
        let mut raw = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            assert!(payload.len() <= mobihop_dataplane::session::MAX_PLAINTEXT);
            let (id, seq, done, text) = request_fragment_of(payload).expect("应识别为请求片段");
            assert_eq!(id, "mh-req-big");
            assert_eq!(seq, index as u64);
            assert_eq!(done, index + 1 == payloads.len());
            raw.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .unwrap(),
            );
        }
        let decoded: AgentRpcFrame = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn reply_beyond_fragment_limit_becomes_error_frame() {
        let frame = big_response("mh-huge", 5 * 1024 * 1024);
        let payloads = encode_reply_payloads(&frame);
        assert_eq!(payloads.len(), 1);
        match parse_frame(&Bytes::from(payloads[0].clone())) {
            Some(AgentRpcFrame::Error(e)) => assert!(e.message.contains("过大")),
            other => panic!("应返回错误帧，实际 {other:?}"),
        }
    }

    #[tokio::test]
    async fn timed_out_collect_drops_residual_parked_chunks() {
        let (tx, rx) = mpsc::unbounded_channel();
        let router = FrameRouter::new(rx);
        router.clone().ensure_drain();
        // 只发第 0 片且非末片：永远凑不齐，最终等待超时。
        let partial = AgentRpcFrame::chunk(
            "mh-part".to_string(),
            0,
            false,
            serde_json::json!({ FRAG_KEY: "AAAA" }),
        );
        let _ = tx.send(InboundAgentRpc {
            peer: NodeId([1; 8]),
            self_id: NodeId([9; 8]),
            payload: Bytes::from(serde_json::to_vec(&partial).unwrap()),
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(router.total_parked(), 1);

        let res = router
            .collect(&key("mh-part"), Duration::from_millis(80))
            .await;
        assert!(res.is_err());
        assert_eq!(router.total_parked(), 0, "超时后残留暂存分片必须清理");
        assert!(router
            .inner
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());

        // drop_parked 同时清理队列并精确扣减全局计数。
        let orphan_key = key("mh-orphan");
        router
            .inner
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                orphan_key.clone(),
                VecDeque::from([(Bytes::from_static(b"{}"), Instant::now())]),
            );
        router.inner.parked_total.fetch_add(1, Ordering::Relaxed);
        router.drop_parked(&orphan_key);
        assert_eq!(router.total_parked(), 0);
        assert!(router
            .inner
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
    }
}
