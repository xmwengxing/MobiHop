//! M7 真机联调工具：模拟/真实节点向控制面注册、批准、心跳、验证 ACL。
//!
//! 用法（控制面已就绪，例如经 SSH 隧道暴露在 `127.0.0.1:18181`）：
//! ```bash
//! # 1) 注册（生成新身份密钥并打印 NodeId + 公钥，供管理员批准）
//! cargo run -p mobihop-node --example control_probe -- \
//!   --endpoint http://127.0.0.1:18181 --action register --data-dir /tmp/mh-node-a
//!
//! # 2) 管理员批准（把上一步的 NodeId 填入）
//! curl -X POST http://127.0.0.1:18181/api/v1/approve/<node_id_hex>
//!
//! # 3) 心跳（拉取 ACL 并打印）
//! cargo run -p mobihop-node --example control_probe -- \
//!   --endpoint http://127.0.0.1:18181 --action heartbeat --data-dir /tmp/mh-node-a
//! ```
//!
//! 身份密钥与真实节点同格式（32B 原始字节），便于用真节点的密钥联调。

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_register;
use mobihop_proto::{AclAction, AclRule, HeartbeatRequest, RegisterRequest};
use mobihop_transport::UdpHub;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// 读取或生成节点身份密钥（32B 原始字节，与 node keystore 同格式）。
fn load_or_generate_identity(data_dir: &PathBuf) -> IdentityKey {
    let path = data_dir.join("probe-identity.key");
    if path.exists() {
        let bytes = std::fs::read(&path).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return IdentityKey::from_bytes(&arr);
    }
    std::fs::create_dir_all(data_dir).unwrap();
    let key = IdentityKey::generate();
    std::fs::write(&path, key.to_bytes()).unwrap();
    key
}

fn endpoint_addr(endpoint: &str) -> String {
    // 示例工具只支持明文端点（开发/回环）；https 端点提示改用节点自身的
    // 控制面客户端（TLS 由 rustls + 平台证书库保证，本示例不支持）。
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        panic!("示例仅支持明文 http:// 端点；生产 https 端点请用节点控制面客户端");
    }
    trimmed.trim_start_matches("http://").to_string()
}

/// 最小 HTTP/1.1 JSON 客户端（只读 JSON、Connection: close；不引入额外依赖）。
async fn request(endpoint: &str, method: &str, path: &str, body: Option<&str>) -> Result<String> {
    let addr = endpoint_addr(endpoint);
    let mut stream = tokio::net::TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connect {addr}"))?;
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("?")
        .to_string();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    if status.starts_with('2') {
        Ok(body)
    } else {
        Err(anyhow!("HTTP {status}: {body}"))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let endpoint = arg(&args, "--endpoint").unwrap_or_else(|| "http://127.0.0.1:18181".into());
    let action = arg(&args, "--action").unwrap_or_else(|| "register".into());
    let data_dir = PathBuf::from(arg(&args, "--data-dir").unwrap_or_else(|| ".mh-probe".into()));
    let identity = load_or_generate_identity(&data_dir);
    let node_id = identity.node_id();

    println!("node_id       = {node_id}");
    println!("identity_pub  = {}", hex(&identity.public().to_bytes()));

    match action.as_str() {
        "register" => {
            let mut req = RegisterRequest {
                node_id,
                identity_pubkey: [0u8; 32],
                hostname: arg(&args, "--hostname").unwrap_or_else(|| "probe-host".into()),
                os_arch: arg(&args, "--os-arch").unwrap_or_else(|| "linux-x86_64".into()),
                requested_ipv4: None,
                requested_ipv6: None,
                nonce: 1,
                signature: Vec::new(),
                sig_version: None,
                raw_signed_bytes: None,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            };
            sign_register(&identity, &mut req).map_err(|e| anyhow::anyhow!("{e}"))?;
            let body = serde_json::to_string(&req)?;
            let resp = request(&endpoint, "POST", "/api/v1/register", Some(&body)).await?;
            println!("register resp = {resp}");
        }
        "heartbeat" => {
            let mut req = HeartbeatRequest {
                node_id,
                acl_version: 0,
                nonce: 2,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                command_seq: None,
                supported_actions: None,
                at_ms: None,
                signature: Vec::new(),
            };
            mobihop_crypto::sign_heartbeat(&identity, &mut req)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let body = serde_json::to_string(&req)?;
            let resp = request(&endpoint, "POST", "/api/v1/heartbeat", Some(&body)).await?;
            println!("heartbeat resp = {resp}");
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp) {
                if let Some(acl) = v.get("acl") {
                    println!("acl.version   = {}", acl["version"]);
                    println!("acl.default   = {}", acl["default_action"]);
                    println!("acl.rules     = {}", acl["rules"]);
                }
                if let Some(r) = v.get("revoked") {
                    println!("revoked       = {r}");
                }
            }
        }
        "publish-acl" => {
            // 发布「默认拒绝 + 允许 TCP 443」的 ACL（示例）。
            let rule = AclRule {
                priority: 10,
                action: AclAction::Allow,
                src: mobihop_proto::AclEndpoint::Any,
                dst: mobihop_proto::AclEndpoint::Any,
                protocol: mobihop_proto::AclProtocol::Tcp,
                dst_port: Some(443),
                src_tags: Vec::new(),
            };
            let body = serde_json::json!({
                "rules": [rule],
                "default_action": "Deny",
                "actor": "probe",
            })
            .to_string();
            let resp = request(&endpoint, "POST", "/api/v1/acl", Some(&body)).await?;
            println!("publish resp  = {resp}");
        }
        "devices" => {
            println!(
                "devices       = {}",
                request(&endpoint, "GET", "/api/v1/devices", None).await?
            );
        }
        "audit" => {
            println!(
                "audit         = {}",
                request(&endpoint, "GET", "/api/v1/audit", None).await?
            );
        }
        "health" => {
            println!(
                "health        = {}",
                request(&endpoint, "GET", "/api/v1/health", None).await?
            );
        }
        "revoke" => {
            let target = arg(&args, "--node-id").unwrap_or_else(|| node_id.to_string());
            let body = serde_json::json!({
                "node_id": target,
                "reason": arg(&args, "--reason").unwrap_or_else(|| "probe".into()),
                "actor": "probe",
            })
            .to_string();
            let resp = request(&endpoint, "POST", "/api/v1/revoke", Some(&body)).await?;
            println!("revoke resp   = {resp}");
        }
        "udp-check" => {
            // 验证 UDP 51820 的 MobiHop 帧能否到达服务器（不经控制面）。
            let (hub, _incoming) = UdpHub::bind("0.0.0.0:0".parse().unwrap()).await?;
            let addr = arg(&args, "--peer").unwrap_or_else(|| "8.8.8.8:51820".into());
            let peer: std::net::SocketAddr = addr.parse()?;
            hub.send_probe_to(peer, bytes::Bytes::from_static(b"probe"))
                .await?;
            println!("udp probe sent to {peer}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        other => {
            println!("未知 action: {other}");
            println!(
                "可用: register / heartbeat / publish-acl / devices / audit / health / revoke / udp-check"
            );
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
