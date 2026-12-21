//! D-P1-09 回归：Agent 传输层在超时后会用**同一个 request_id** 重发请求。
//!
//! 如果远端不做幂等，重发会导致有副作用的工具被执行两次。这里锁定
//! 「同一调用方 + 同一 request_id + **重试标记** ⇒ 工具只执行一次，
//! 第二次直接命中缓存」。
//!
//! 注意语义边界（见 `mobihop_agent::remote::RETRY_FLAG`）：
//! - **带重试标记**的同 id 请求 ⇒ 命中缓存，不重复执行；
//! - **不带标记**的同 id 请求 ⇒ 照常执行。
//!   这是必须的：高危工具的审批流程里，调用方会用同一个 request_id 先试一次
//!   （拿到「需要人工审批」）、管理员批准后再用同一个 request_id 重试 ——
//!   这两次是语义不同的两次尝试，不能被幂等缓存吞掉。

use std::sync::Arc;

use bytes::Bytes;
use mobihop_agent::remote::{RemoteAgentEndpoint, RETRY_FLAG};
use mobihop_agent::{AllowedDir, AuditLog, CommandFilter, DirMode, SandboxPolicy, ToolRegistry};
use mobihop_dataplane::InboundAgentRpc;
use mobihop_proto::agent::{AgentRpcFrame, ToolPermission};
use mobihop_proto::NodeId;

fn endpoint(
    dir: &std::path::Path,
    allowed: Vec<NodeId>,
) -> (Arc<RemoteAgentEndpoint>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("临时目录");
    let mut registry = ToolRegistry::new();
    registry.register("fs_read", "读取文件", ToolPermission::Read);
    let policy = SandboxPolicy {
        allowed_dirs: vec![AllowedDir {
            path: dir.to_path_buf(),
            mode: DirMode::ReadWrite,
        }],
        command_filter: CommandFilter::default(),
        allow_clipboard: false,
        allow_port_tunnel: false,
        ..Default::default()
    };
    let audit = Arc::new(AuditLog::new(tmp.path().join("audit.jsonl")));
    (
        Arc::new(RemoteAgentEndpoint::new(policy, registry, audit, allowed)),
        tmp,
    )
}

fn call_with(
    endpoint: &RemoteAgentEndpoint,
    caller: NodeId,
    request_id: &str,
    path: &str,
    retry: bool,
) -> AgentRpcFrame {
    let mut params = serde_json::json!({
        "name": "fs_read",
        "arguments": { "path": path },
    });
    if retry {
        params[RETRY_FLAG] = serde_json::Value::Bool(true);
    }
    let frame = AgentRpcFrame::request(request_id.to_string(), "tools/call", Some(params));
    let payload = Bytes::from(serde_json::to_vec(&frame).expect("序列化请求帧"));
    let mut replies: Vec<AgentRpcFrame> = Vec::new();
    endpoint.handle(
        &InboundAgentRpc {
            peer: caller,
            self_id: NodeId([9u8; 8]),
            payload,
        },
        |f| replies.push(f),
    );
    assert_eq!(replies.len(), 1, "每次调用必须回一帧");
    replies.remove(0)
}

fn call(
    endpoint: &RemoteAgentEndpoint,
    caller: NodeId,
    request_id: &str,
    path: &str,
) -> AgentRpcFrame {
    call_with(endpoint, caller, request_id, path, false)
}

fn output_of(frame: &AgentRpcFrame) -> String {
    match frame {
        AgentRpcFrame::Response(r) => r
            .result
            .as_ref()
            .and_then(|v| v.get("output"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        AgentRpcFrame::Error(e) => panic!("调用失败: {}", e.message),
        _ => panic!("非响应帧"),
    }
}

#[test]
fn retried_request_id_does_not_execute_tool_twice() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let target = tmp.path().join("data.txt");
    std::fs::write(&target, "first\n").expect("写文件");

    let caller = NodeId([7u8; 8]);
    let (endpoint, _audit_dir) = endpoint(tmp.path(), vec![caller]);

    let first = call(&endpoint, caller, "mh-dup-1", target.to_str().unwrap());
    let first_output = output_of(&first);
    assert!(
        first_output.contains("first"),
        "首次调用应读到 first，实际: {first_output}"
    );

    // 改掉文件内容：若工具被真正执行第二次，输出会变成 second。
    std::fs::write(&target, "second\n").expect("改写文件");

    let second = call_with(
        &endpoint,
        caller,
        "mh-dup-1",
        target.to_str().unwrap(),
        true,
    );
    let second_output = output_of(&second);
    assert!(
        second_output.contains("first"),
        "带重试标记的同 request_id 必须命中幂等缓存，实际: {second_output}"
    );
    assert!(
        !second_output.contains("second"),
        "重试不应重新执行工具，实际: {second_output}"
    );
}

#[test]
fn distinct_request_ids_are_executed_independently() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let target = tmp.path().join("data.txt");
    std::fs::write(&target, "first\n").expect("写文件");

    let caller = NodeId([7u8; 8]);
    let (endpoint, _audit_dir) = endpoint(tmp.path(), vec![caller]);

    let first = call(&endpoint, caller, "mh-a", target.to_str().unwrap());
    assert!(output_of(&first).contains("first"));

    std::fs::write(&target, "second\n").expect("改写文件");
    let second = call(&endpoint, caller, "mh-b", target.to_str().unwrap());
    assert!(
        output_of(&second).contains("second"),
        "不同 request_id 属于不同调用，必须真正执行工具"
    );
}

#[test]
fn unmarked_duplicate_request_id_is_executed_again() {
    // 审批流程依赖这个语义：同一个 request_id 的「未标记」重复调用必须真正
    // 再次执行（否则管理员批准后的重试会一直拿到旧的「需要人工审批」）。
    let tmp = tempfile::tempdir().expect("临时目录");
    let target = tmp.path().join("data.txt");
    std::fs::write(&target, "first\n").expect("写文件");

    let caller = NodeId([7u8; 8]);
    let (endpoint, _audit_dir) = endpoint(tmp.path(), vec![caller]);

    let first = call(&endpoint, caller, "mh-approve", target.to_str().unwrap());
    assert!(output_of(&first).contains("first"));

    std::fs::write(&target, "second\n").expect("改写文件");
    let second = call(&endpoint, caller, "mh-approve", target.to_str().unwrap());
    assert!(
        output_of(&second).contains("second"),
        "未标记的重复调用必须真正再执行一次（审批重试语义）"
    );
}
