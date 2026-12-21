//! M4 打洞真机验证（无需 TUN / root，纯 UDP）。
//!
//! 在两台设备（最好都在 NAT 后）分别运行，验证 STUN-lite 反射地址、候选交换、
//! 同步探测、PunchAck 与直连地址，全程复用**同一个 UDP socket**：
//!
//! ```bash
//! # 设备 B（有可达公网地址的一方）：
//! cargo run -p mobihop-node --example punch_probe -- \
//!   --role responder --listen 0.0.0.0:51820 --advertise <B 的公网 IP>:51820
//!
//! # 设备 A（NAT 后）：
//! cargo run -p mobihop-node --example punch_probe -- \
//!   --role initiator --listen 0.0.0.0:0 --peer <B 的公网 IP>:51820
//! ```
//!
//! 输出 `DIRECT OK <addr>` 表示真实 UDP 打洞成功；超时则打印 `RELAY FALLBACK`。
//! 本 example 聚焦打洞探测与反射地址；经中继交换候选在网络层由 `Router` 完成，
//! 这里 A/B 直接互发 PunchRequest/Reply 以简化真机演示（不引入第三个进程）。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use mobihop_node::punch::PunchCoordinator;
use mobihop_node::punch_runtime;
use mobihop_proto::{decode_frame, decode_msg, CandidateAddr, NodeId, PunchMessage};
use mobihop_transport::UdpHub;
use tokio::sync::mpsc;
use tokio::time::timeout;

const A_ID: NodeId = NodeId([1; 8]);
const B_ID: NodeId = NodeId([2; 8]);

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

async fn send(
    hub: &UdpHub,
    dst_addr: SocketAddr,
    self_id: NodeId,
    dst_node: NodeId,
    msg: &PunchMessage,
) {
    punch_runtime::send_probe_to(hub, dst_addr, self_id, dst_node, msg).await;
}

fn parse_frame(frame: &Bytes) -> Option<(NodeId, PunchMessage)> {
    let (header, payload) = decode_frame(frame).ok()?;
    let msg: PunchMessage = decode_msg(payload).ok()?;
    Some((header.src, msg))
}

/// 从 observer 通道取下一帧（跳过非 HolePunch）。
async fn next_punch(
    rx: &mut mpsc::UnboundedReceiver<(SocketAddr, Bytes)>,
) -> Option<(SocketAddr, NodeId, PunchMessage)> {
    while let Some((src, frame)) = rx.recv().await {
        if let Some((from, msg)) = parse_frame(&frame) {
            return Some((src, from, msg));
        }
    }
    None
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let role = arg(&args, "--role").unwrap_or_else(|| "initiator".into());
    let listen: SocketAddr = arg(&args, "--listen")
        .unwrap_or_else(|| "0.0.0.0:0".into())
        .parse()?;
    let advertise: SocketAddr = arg(&args, "--advertise")
        .unwrap_or_else(|| listen.to_string())
        .parse()?;
    let peer: Option<SocketAddr> = arg(&args, "--peer").map(|s| s.parse()).transpose()?;

    let (hub, _incoming) = UdpHub::bind(listen).await?;
    let hub = Arc::new(hub);
    let mut obs = hub.observe_incoming();
    let local = hub.local_addr()?;
    println!("[{role}] local={local} advertise={advertise}");

    match role.as_str() {
        "responder" => run_responder(&hub, &mut obs, advertise).await,
        _ => {
            let peer = peer.ok_or_else(|| anyhow::anyhow!("initiator 需要 --peer <B 地址>"))?;
            run_initiator(&hub, &mut obs, peer).await
        }
    }
}

async fn run_responder(
    hub: &Arc<UdpHub>,
    obs: &mut mpsc::UnboundedReceiver<(SocketAddr, Bytes)>,
    advertise: SocketAddr,
) -> anyhow::Result<()> {
    let pc = Arc::new(StdMutex::new(PunchCoordinator::new(
        B_ID,
        vec![CandidateAddr::from(advertise)],
        punch_runtime::unix_now_ms(),
    )));
    println!("[responder] 等待 StunQuery / PunchRequest / PunchProbe ...");

    while let Some((src, from, msg)) = next_punch(obs).await {
        match &msg {
            PunchMessage::StunQuery { nonce } => {
                let reply = PunchCoordinator::stun_response(*nonce, CandidateAddr::from(src));
                println!("[responder] StunQuery ← {src} 回反射地址 {src}");
                send(hub, src, B_ID, from, &reply).await;
            }
            PunchMessage::PunchRequest {
                nonce, punch_at_ms, ..
            } => {
                let reply = {
                    let mut p = pc.lock().unwrap();
                    p.on_punch_request(from, &msg)
                };
                if let Some(reply) = reply {
                    println!(
                        "[responder] PunchRequest ← {from} 回 PunchReply（约定 {punch_at_ms}）"
                    );
                    send(hub, src, B_ID, from, &reply).await;
                }
                let _ = nonce;
                // 收到探测时由下面的分支回 Ack；这里同时向对端候选发同步探测。
                let targets = {
                    let p = pc.lock().unwrap();
                    p.probe_targets(from)
                };
                let probe = {
                    let p = pc.lock().unwrap();
                    p.build_probe(*nonce)
                };
                for t in targets.iter().take(4) {
                    send(hub, *t, B_ID, from, &probe).await;
                }
                if !targets.is_empty() {
                    println!(
                        "[responder] 已向 {} 个候选地址同步发 PunchProbe",
                        targets.len()
                    );
                }
            }
            PunchMessage::PunchProbe { .. } => {
                let ack = {
                    let mut p = pc.lock().unwrap();
                    p.on_probe(from, &msg, src)
                };
                if let Some(ack) = ack {
                    println!("[responder] PunchProbe ← {src} 回 PunchAck");
                    send(hub, src, B_ID, from, &ack).await;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn run_initiator(
    hub: &Arc<UdpHub>,
    obs: &mut mpsc::UnboundedReceiver<(SocketAddr, Bytes)>,
    peer: SocketAddr,
) -> anyhow::Result<()> {
    let mut pc = PunchCoordinator::new(A_ID, vec![], punch_runtime::unix_now_ms());

    // 1) STUN-lite：问对端「我从你看来是什么地址」。
    let query = pc.new_stun_query();
    let stun_nonce = match query {
        PunchMessage::StunQuery { nonce } => nonce,
        _ => unreachable!(),
    };
    send(hub, peer, A_ID, B_ID, &query).await;
    println!("[initiator] 已发 StunQuery → {peer}");

    let mut reflexive: Option<SocketAddr> = None;
    let deadline = Duration::from_secs(5);
    let found = timeout(deadline, async {
        while let Some((_src, _from, msg)) = next_punch(obs).await {
            if let PunchMessage::StunResponse {
                nonce,
                reflexive: r,
            } = &msg
            {
                if *nonce == stun_nonce {
                    // 把反射地址真正收进候选集（供 PunchRequest 携带）。
                    pc.on_stun_response(&msg);
                    return Some(SocketAddr::from(*r));
                }
            }
        }
        None
    })
    .await;
    match found {
        Ok(Some(addr)) => {
            println!("[initiator] STUN-LITE REFLEXIVE = {addr}");
            reflexive = Some(addr);
        }
        _ => println!("[initiator] STUN-lite 无应答（继续尝试打洞）"),
    }
    if let Some(r) = reflexive {
        println!("[initiator] 反射候选已加入：{r}");
    }

    // 2) 经（此处直连可代的）中继交换候选。
    let req = pc.start_punch(B_ID);
    let nonce = match &req {
        PunchMessage::PunchRequest { nonce, .. } => *nonce,
        _ => 0,
    };
    send(hub, peer, A_ID, B_ID, &req).await;
    println!("[initiator] 已发 PunchRequest → {peer}");

    // 3) 同步窗口内向对端候选高频发探测，并等待 PunchAck。
    let cfg = pc.config().clone();
    let targets = {
        // 先等一小段时间收 PunchReply（拿到对端候选）。
        let _ = timeout(Duration::from_millis(400), async {
            while let Some((_src, _from, msg)) = next_punch(obs).await {
                if matches!(msg, PunchMessage::PunchReply { .. }) {
                    pc.on_punch_reply(B_ID, &msg);
                    break;
                }
            }
        })
        .await;
        pc.probe_targets(B_ID)
    };
    let probe_targets = if targets.is_empty() {
        println!("[initiator] 未拿到对端候选，退回已知 peer 地址作为探测目标");
        vec![peer]
    } else {
        println!("[initiator] 对端候选：{targets:?}");
        targets
    };

    let probe = pc.build_probe(nonce);
    let window = Duration::from_millis(cfg.window_ms.max(600));
    let result = timeout(Duration::from_secs(6), async {
        let start = std::time::Instant::now();
        loop {
            for t in &probe_targets {
                send(hub, *t, A_ID, B_ID, &probe).await;
            }
            // 非阻塞查看是否已有 Ack。
            if let Ok(Some((src, from, msg))) = timeout(
                Duration::from_millis(cfg.probe_interval_ms),
                next_punch(obs),
            )
            .await
            {
                match msg {
                    PunchMessage::PunchAck { .. } => {
                        if pc.on_ack(from, &msg, src) {
                            return Some(src);
                        }
                    }
                    PunchMessage::PunchProbe { .. } => {
                        // 对端也在同步打洞：回 PunchAck。
                        if let Some(ack) = pc.on_probe(from, &msg, src) {
                            send(hub, src, A_ID, from, &ack).await;
                        }
                    }
                    _ => {}
                }
            }
            if start.elapsed() > window {
                return None;
            }
        }
    })
    .await;

    match result {
        Ok(Some(direct)) => {
            println!(
                "[initiator] DIRECT OK {direct}（状态 {:?}）",
                pc.state(B_ID)
            );
        }
        _ => {
            pc.on_timeout(B_ID);
            println!(
                "[initiator] RELAY FALLBACK（状态 {:?}，未宣称直连成功）",
                pc.state(B_ID)
            );
        }
    }
    Ok(())
}
