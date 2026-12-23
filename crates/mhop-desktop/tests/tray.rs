//! M8 桌面端单元测试：托盘状态机、URL 构造与 Token 轮换重连。

use std::time::Duration;

use tokio_tungstenite::tungstenite;

use mhop_desktop_lib::daemon::{DaemonLink, LinkState};
use mhop_desktop_lib::token::TokenSource;
use mhop_desktop_lib::tray::SecurityLevel;

#[test]
fn initial_state_is_disconnected() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    assert_eq!(link.snapshot().state, LinkState::Disconnected);
    assert!(!link.snapshot().stats_received, "初始零值不是真实在线数");
}

#[test]
fn ws_url_contains_token_digest_not_plaintext() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    let digest = mhop_rpc::auth::token_digest("plain-secret-token");
    let url = link.ws_url(&digest);
    assert!(url.starts_with("ws://127.0.0.1:19900/api/v1/ws?token="));
    assert!(url.contains(&digest));
    assert!(!url.contains("plain-secret-token"), "明文 Token 不得进 URL");
}

#[test]
fn stats_event_marks_connected() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(serde_json::from_str(r#"{"type":"stats","peersUp":3,"peersDown":1}"#).unwrap());
    let snap = link.snapshot();
    assert_eq!(snap.state, LinkState::Connected);
    assert_eq!(snap.peers_up, 3);
    assert_eq!(snap.peers_down, 1);
    assert!(snap.stats_received);
}

#[test]
fn agent_call_running_sets_agent_calling_then_returns_to_connected() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Stats {
        peers_up: 1,
        peers_down: 0,
    });
    assert_eq!(link.snapshot().state, LinkState::Connected);

    link.apply(mhop_desktop_lib::daemon::WsEvent::AgentCall {
        state: "running".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::AgentCalling);

    link.apply(mhop_desktop_lib::daemon::WsEvent::AgentCall {
        state: "done".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::Connected);
}

#[test]
fn approval_event_sets_pending_approval() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    let wire = serde_json::to_string(&mhop_rpc::model::WsEvent::Approval {
        request_id: "r-42".into(),
        node_alias: "node".into(),
        command: "test".into(),
        at_ms: 1,
        state: "pending".into(),
        caller_device: None,
        caller_agent: None,
        target: None,
        expires_at_ms: None,
    })
    .unwrap();
    link.apply(serde_json::from_str(&wire).unwrap());
    let snap = link.snapshot();
    assert_eq!(snap.state, LinkState::PendingApproval);
    assert_eq!(snap.pending_approval.as_deref(), Some("r-42"));
}

#[test]
fn mark_disconnected_resets_state() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Stats {
        peers_up: 1,
        peers_down: 0,
    });
    assert_eq!(link.snapshot().state, LinkState::Connected);
    assert_eq!(link.snapshot().peers_up, 1);
    assert!(link.snapshot().stats_received);
    link.mark_disconnected();
    assert_eq!(link.snapshot().state, LinkState::Disconnected);
    assert_eq!(link.snapshot().peers_up, 0);
    assert!(!link.snapshot().stats_received, "断线后不得展示旧在线数");
    assert_eq!(
        link.snapshot().last_agent_call,
        None,
        "断线后不得展示旧智能体调用"
    );
    link.mark_connected();
    assert_eq!(link.snapshot().state, LinkState::Connected);
    assert!(!link.snapshot().stats_received, "重连成功不等于已读统计");
}

#[test]
fn disconnect_keeps_approval_until_queue_readback_confirms_empty() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "pending".into(),
    });
    link.mark_disconnected();
    assert_eq!(
        link.snapshot().pending_approval.as_deref(),
        Some("r-42"),
        "断线不代表服务端审批已处理"
    );
    link.mark_connected();
    assert_eq!(
        link.snapshot().state,
        LinkState::PendingApproval,
        "重连不得覆盖尚未回读确认的审批状态"
    );
    assert_eq!(
        link.snapshot().pending_approval.as_deref(),
        Some("r-42"),
        "重连后仍须等待审批队列真实回读"
    );
    link.clear_pending_approval();
    assert_eq!(link.snapshot().pending_approval, None);
}

#[test]
fn agent_call_does_not_override_pending_approval() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "pending".into(),
    });
    link.apply(mhop_desktop_lib::daemon::WsEvent::AgentCall {
        state: "running".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::PendingApproval);
    assert_eq!(link.snapshot().pending_approval.as_deref(), Some("r-42"));
}

#[test]
fn approval_readback_clears_stale_pending_state() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "pending".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::PendingApproval);
    link.clear_pending_approval();
    assert_eq!(link.snapshot().state, LinkState::Connected);
    assert_eq!(link.snapshot().pending_approval, None);
}

#[test]
fn unreadable_approval_queue_keeps_last_confirmed_pending_state() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "pending".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::PendingApproval);
    assert!(link.snapshot().pending_approval.as_deref().is_some());
}

/// A-7：已决定的审批不得把托盘推回「有待审批」，且只清除当前挂起的那一条。
#[test]
fn decided_approval_clears_only_the_matching_pending() {
    let link = DaemonLink::new("http://127.0.0.1:19900");
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "pending".into(),
    });
    // 别的审批已决定：不得动当前挂起状态。
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-99".into(),
        state: "approved".into(),
    });
    assert_eq!(link.snapshot().state, LinkState::PendingApproval);
    assert_eq!(link.snapshot().pending_approval.as_deref(), Some("r-42"));
    // 当前这条已批准：清除并回到已连接。
    link.apply(mhop_desktop_lib::daemon::WsEvent::Approval {
        request_id: "r-42".into(),
        state: "approved".into(),
    });
    assert_eq!(link.snapshot().pending_approval, None);
    assert_eq!(link.snapshot().state, LinkState::Connected);
}

#[test]
fn security_levels_have_distinct_labels() {
    let labels = [
        SecurityLevel::Full.label(),
        SecurityLevel::ReadOnly.label(),
        SecurityLevel::Paused.label(),
    ];
    assert_eq!(labels[0], "允许读写已授权目录");
    assert_eq!(labels[1], "仅允许读取已授权目录");
    assert_eq!(labels[2], "熔断任务并转为只读");
    // 三档互不相同（托盘快切项）。
    let unique: std::collections::HashSet<_> = labels.iter().collect();
    assert_eq!(unique.len(), 3);
}

#[test]
fn link_state_tooltips_are_distinct() {
    let tips = [
        LinkState::Disconnected.tooltip(),
        LinkState::Connected.tooltip(),
        LinkState::AgentCalling.tooltip(),
        LinkState::PendingApproval.tooltip(),
    ];
    let unique: std::collections::HashSet<_> = tips.iter().collect();
    assert_eq!(unique.len(), 4);
}

/// Token 轮换后，下一次重连必须用新摘要（ISS-P1-13③）。
// tungstenite 的 Callback 签名强制返回 `Result<Response, ErrorResponse>`，
// Err 体积由上游类型决定，无法在测试里 Box 掉。
#[allow(clippy::result_large_err)]
#[tokio::test]
async fn run_link_reconnects_with_rotated_token_digest() {
    let dir = std::env::temp_dir().join(format!(
        "mhop-desktop-rotate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(mhop_desktop_lib::token::TOKEN_FILE), "token-v1").unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let link = DaemonLink::new(api.clone());
    let tokens = TokenSource::new(None, Some(dir.clone()));
    let client = tokio::spawn(mhop_desktop_lib::daemon::run_link_with_backoff(
        link,
        tokens.clone(),
        Duration::from_millis(50),
        |_| {},
    ));

    // 用通道记录每次握手的 path+query：客户端重连时机不受控，通道不会错过。
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut queries: Vec<String> = Vec::new();
    let mut round = 0;
    while queries.len() < 2 && round < 6 {
        round += 1;
        let (stream, _) = listener.accept().await.unwrap();
        let tx2 = tx.clone();
        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            move |request: &tungstenite::handshake::server::Request,
                  response: tungstenite::handshake::server::Response|
                  -> Result<_, tungstenite::handshake::server::ErrorResponse> {
                let uri = request
                    .uri()
                    .path_and_query()
                    .map(|value| value.as_str().to_string())
                    .unwrap_or_default();
                let _ = tx2.send(uri);
                Ok(response)
            },
        )
        .await
        .unwrap();
        if round == 1 {
            // 服务轮换 Token：下一次重连必须重读 `mhop-rpc.token`（旧实现只在
            // 启动时算一次摘要，轮换后永远 401）。
            std::fs::write(dir.join(mhop_desktop_lib::token::TOKEN_FILE), "token-v2").unwrap();
        }
        drop(ws);
        if let Ok(Some(uri)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            queries.push(uri);
        }
    }
    client.abort();
    drop(tx);
    assert!(queries.len() >= 2, "至少发生两次握手：{queries:?}");
    let digest_v1 = mhop_rpc::auth::token_digest("token-v1");
    let digest_v2 = mhop_rpc::auth::token_digest("token-v2");
    assert!(
        queries[0].contains(&digest_v1),
        "首次连接用旧 Token 摘要：{}",
        queries[0]
    );
    assert!(
        queries[1].contains(&digest_v2),
        "轮换后重连必须重读 mhop-rpc.token：{}",
        queries[1]
    );
    for query in &queries {
        assert!(
            !query.contains("token-v1") && !query.contains("token-v2"),
            "明文不得进 URL"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn link_token_digest_tracks_current_file_content() {
    // 摘要跟着文件当前内容走：服务晚启动 / 轮换后都能拿到新值；无 Token 时为空串。
    let dir = std::env::temp_dir().join(format!(
        "mhop-desktop-digest-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let tokens = TokenSource::new(None, Some(dir.clone()));
    assert_eq!(mhop_desktop_lib::daemon::link_token_digest(&tokens), "");
    std::fs::write(dir.join(mhop_desktop_lib::token::TOKEN_FILE), "alpha").unwrap();
    assert_eq!(
        mhop_desktop_lib::daemon::link_token_digest(&tokens),
        mhop_rpc::auth::token_digest("alpha")
    );
    std::fs::write(dir.join(mhop_desktop_lib::token::TOKEN_FILE), "beta").unwrap();
    assert_eq!(
        mhop_desktop_lib::daemon::link_token_digest(&tokens),
        mhop_rpc::auth::token_digest("beta")
    );
    std::fs::remove_dir_all(&dir).ok();
}
