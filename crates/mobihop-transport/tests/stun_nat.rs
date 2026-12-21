//! P2.1：RFC 5389 STUN 编解码、假 STUN 服务器探测流程与 NAT 判据测试。
//!
//! - **编解码**：手工构造符合/违反 RFC 5389 §7.3 的报文，验证解析与拒绝路径。
//! - **假 STUN 服务器**（测试内 `tokio::net::UdpSocket`）：正常回包、magic cookie 错、
//!   消息类型错、事务 ID 不匹配、超长/畸形属性、超时，以及 `CHANGE-REQUEST` 过滤探测
//!   （换端口生效 / 被丢弃）两种行为。
//! - **判定纯函数**：构造 Public / NAT1 / NAT2 / NAT3 / NAT4 / Unknown 的观测组合，
//!   无需真实网络即可确定性断言。
//!
//! 真实公网探测：`cargo test -p mobihop-transport --test stun_nat real_public_stun_probe -- --ignored --nocapture`
//! （默认忽略，避免 CI/离线环境触发外网 UDP）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mobihop_proto::CandidateAddr;
use mobihop_transport::stun::{
    parse_binding_response, parse_message, BindingRequest, Confidence, FilteringVerdict,
    MappingVerdict, NatType, ParsedMessage, ProbePhase, StunError, StunFailure, StunObservation,
    StunObservations, StunProbeConfig, StunProber, ATTR_MAPPED_ADDRESS, ATTR_OTHER_ADDRESS,
    ATTR_SOFTWARE, ATTR_XOR_MAPPED_ADDRESS, BINDING_REQUEST_TYPE, BINDING_SUCCESS_RESPONSE_TYPE,
    CHANGE_IP_FLAG, CHANGE_PORT_FLAG, MAGIC_COOKIE,
};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// 报文构造辅助（测试侧独立实现 XOR 编码，避免「用被测代码验证被测代码」）
// ---------------------------------------------------------------------------

const FAMILY_V4: u8 = 0x01;
const FAMILY_V6: u8 = 0x02;

fn v4(ip: [u8; 4], port: u16) -> CandidateAddr {
    CandidateAddr::V4 { ip, port }
}

fn v6(ip: [u8; 16], port: u16) -> CandidateAddr {
    CandidateAddr::V6 { ip, port }
}

fn attr(attr_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len() + 3);
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn address_value(mapped: CandidateAddr, xor: bool, cookie: u32, txid: &[u8; 12]) -> Vec<u8> {
    let cookie_bytes = cookie.to_be_bytes();
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&cookie_bytes);
    key[4..].copy_from_slice(txid);
    match mapped {
        CandidateAddr::V4 { ip, port } => {
            let mut value = vec![0u8, FAMILY_V4];
            let raw_port = if xor {
                port ^ ((cookie >> 16) as u16)
            } else {
                port
            };
            value.extend_from_slice(&raw_port.to_be_bytes());
            for (index, byte) in ip.iter().enumerate() {
                let mixed = if xor {
                    byte ^ cookie_bytes[index]
                } else {
                    *byte
                };
                value.push(mixed);
            }
            value
        }
        CandidateAddr::V6 { ip, port } => {
            let mut value = vec![0u8, FAMILY_V6];
            let raw_port = if xor {
                port ^ ((cookie >> 16) as u16)
            } else {
                port
            };
            value.extend_from_slice(&raw_port.to_be_bytes());
            for (index, byte) in ip.iter().enumerate() {
                let mixed = if xor { byte ^ key[index] } else { *byte };
                value.push(mixed);
            }
            value
        }
    }
}

fn encode_message(msg_type: u16, cookie: u32, txid: [u8; 12], attrs: &[Vec<u8>]) -> Vec<u8> {
    let body_len: usize = attrs.iter().map(|a| a.len()).sum();
    let mut out = Vec::with_capacity(20 + body_len);
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(&cookie.to_be_bytes());
    out.extend_from_slice(&txid);
    for blob in attrs {
        out.extend_from_slice(blob);
    }
    out
}

fn success_response(txid: [u8; 12], mapped: CandidateAddr) -> Vec<u8> {
    let value = address_value(mapped, true, MAGIC_COOKIE, &txid);
    encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[attr(ATTR_XOR_MAPPED_ADDRESS, &value)],
    )
}

fn plain_response(txid: [u8; 12], mapped: CandidateAddr) -> Vec<u8> {
    let value = address_value(mapped, false, MAGIC_COOKIE, &txid);
    encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[attr(ATTR_MAPPED_ADDRESS, &value)],
    )
}

// ---------------------------------------------------------------------------
// 假 STUN 服务器
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum RespondMode {
    /// 正常回 `XOR-MAPPED-ADDRESS`。
    XorMapped(CandidateAddr),
    /// 回旧式 `MAPPED-ADDRESS`（兼容路径）。
    PlainMapped(CandidateAddr),
    /// 把请求的源地址原样回填（模拟「无 NAT 的 Public 环境」）。
    EchoSource,
    /// magic cookie 错误。
    BadCookie(CandidateAddr),
    /// 消息类型错误（回 Binding Request 类型）。
    WrongType(CandidateAddr),
    /// 事务 ID 不匹配。
    WrongTxid(CandidateAddr),
    /// 超长/畸形属性（属性长度越界）。
    MalformedAttribute,
    /// 完全不回包（超时）。
    Silent,
    /// 普通探测回包；带 `CHANGE-REQUEST` 的请求静默丢弃（模拟端口受限过滤）。
    IgnoreChangeRequest(CandidateAddr),
}

impl RespondMode {
    fn response(&self, request: &ParsedMessage, src: SocketAddr) -> Option<Vec<u8>> {
        let txid = request.txid;
        let cookie = MAGIC_COOKIE;
        match *self {
            Self::Silent => None,
            Self::XorMapped(mapped) => Some(success_response(txid, mapped)),
            Self::PlainMapped(mapped) => Some(plain_response(txid, mapped)),
            Self::EchoSource => Some(success_response(txid, CandidateAddr::from(src))),
            Self::BadCookie(mapped) => {
                let value = address_value(mapped, true, 0x1234_5678, &txid);
                Some(encode_message(
                    BINDING_SUCCESS_RESPONSE_TYPE,
                    0x1234_5678,
                    txid,
                    &[attr(ATTR_XOR_MAPPED_ADDRESS, &value)],
                ))
            }
            Self::WrongType(mapped) => Some(encode_message(
                BINDING_REQUEST_TYPE,
                cookie,
                txid,
                &[attr(
                    ATTR_XOR_MAPPED_ADDRESS,
                    &address_value(mapped, true, cookie, &txid),
                )],
            )),
            Self::WrongTxid(mapped) => {
                let mut bad = txid;
                bad[0] ^= 0xff;
                Some(success_response(bad, mapped))
            }
            Self::MalformedAttribute => {
                // 声明长度 100，但实际只剩 4 字节 ⇒ 属性越界（RFC 5389 §7.3.2 违规）。
                let mut blob = Vec::new();
                blob.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
                blob.extend_from_slice(&100u16.to_be_bytes());
                blob.extend_from_slice(&[0u8; 4]);
                Some(encode_message(
                    BINDING_SUCCESS_RESPONSE_TYPE,
                    cookie,
                    txid,
                    &[blob],
                ))
            }
            Self::IgnoreChangeRequest(mapped) => {
                if request.change_request.is_some() {
                    None
                } else {
                    Some(success_response(txid, mapped))
                }
            }
        }
    }
}

async fn spawn_fake_stun(mode: RespondMode) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind fake stun");
    let addr = socket.local_addr().expect("fake stun local addr");
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(request) = parse_message(&buf[..len]) else {
                continue;
            };
            if let Some(response) = mode.response(&request, src) {
                let _ = socket.send_to(&response, src).await;
            }
        }
    });
    (addr, handle)
}

/// 支持 `CHANGE-REQUEST` 的假服务器：普通/换 IP 请求从主 socket 回包，
/// 换端口请求从**第二个 socket**（同 IP 不同端口）回包 —— 即「换端口生效」。
async fn spawn_change_port_server(mapped: CandidateAddr) -> (SocketAddr, JoinHandle<()>) {
    let primary = UdpSocket::bind("127.0.0.1:0").await.expect("bind primary");
    let primary_addr = primary.local_addr().expect("primary addr");
    let secondary = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind secondary"),
    );
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, src)) = primary.recv_from(&mut buf).await else {
                break;
            };
            let Ok(request) = parse_message(&buf[..len]) else {
                continue;
            };
            let response = success_response(request.txid, mapped);
            let flags = request.change_request.unwrap_or(0);
            let from_secondary = flags & CHANGE_PORT_FLAG != 0 && flags & CHANGE_IP_FLAG == 0;
            let sender: &UdpSocket = if from_secondary {
                secondary.as_ref()
            } else {
                &primary
            };
            let _ = sender.send_to(&response, src).await;
        }
    });
    (primary_addr, handle)
}

fn fast_prober(servers: Vec<SocketAddr>) -> StunProber {
    StunProber::with_config(StunProbeConfig {
        servers,
        timeout: Duration::from_millis(120),
        probe_filtering: true,
    })
}

// ---------------------------------------------------------------------------
// 1. 编解码 / 校验
// ---------------------------------------------------------------------------

#[test]
fn parse_xor_mapped_address_and_software() {
    let txid = [0xAB; 12];
    let mapped = v4([198, 51, 100, 42], 45678);
    let value = address_value(mapped, true, MAGIC_COOKIE, &txid);
    let wire = encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[
            attr(ATTR_XOR_MAPPED_ADDRESS, &value),
            attr(ATTR_SOFTWARE, b"mobihop-test"),
        ],
    );
    let parsed = parse_message(&wire).expect("合法回包必须能解析");
    assert_eq!(parsed.msg_type, BINDING_SUCCESS_RESPONSE_TYPE);
    assert_eq!(parsed.txid, txid);
    assert_eq!(parsed.xor_mapped, Some(mapped));
    assert_eq!(parsed.software.as_deref(), Some("mobihop-test"));
}

#[test]
fn parse_mapped_address_fallback() {
    let txid = [0x11; 12];
    let mapped = v4([203, 0, 113, 5], 50000);
    let value = address_value(mapped, false, MAGIC_COOKIE, &txid);
    let wire = encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[attr(ATTR_MAPPED_ADDRESS, &value)],
    );
    let parsed = parse_message(&wire).expect("MAPPED-ADDRESS 必须兼容");
    assert_eq!(parsed.xor_mapped, None);
    assert_eq!(parsed.mapped, Some(mapped));
    assert_eq!(parsed.reflexive(), Some(mapped));
}

#[test]
fn parse_ipv6_xor_mapped_address() {
    let txid = [0x22; 12];
    let mapped = v6(
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        40000,
    );
    let value = address_value(mapped, true, MAGIC_COOKIE, &txid);
    let wire = encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[attr(ATTR_XOR_MAPPED_ADDRESS, &value)],
    );
    assert_eq!(
        parse_message(&wire)
            .expect("IPv6 XOR-MAPPED 必须能解析")
            .xor_mapped,
        Some(mapped)
    );
}

#[test]
fn parse_rejects_bad_magic_cookie() {
    let txid = [0x33; 12];
    let wire = encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        0xDEAD_BEEF,
        txid,
        &[attr(
            ATTR_XOR_MAPPED_ADDRESS,
            &address_value(v4([1, 2, 3, 4], 1234), true, 0xDEAD_BEEF, &txid),
        )],
    );
    assert!(matches!(
        parse_message(&wire),
        Err(StunError::BadMagicCookie(0xDEAD_BEEF))
    ));
}

#[test]
fn parse_rejects_length_mismatch() {
    let txid = [0x44; 12];
    let mut wire = encode_message(BINDING_SUCCESS_RESPONSE_TYPE, MAGIC_COOKIE, txid, &[]);
    // 声明长度 3（非 4 的倍数且与数据报不符）。
    wire[2] = 0;
    wire[3] = 3;
    assert!(matches!(
        parse_message(&wire),
        Err(StunError::LengthMismatch { .. })
    ));
    // 声明长度比实际数据报长。
    let mut truncated = success_response(txid, v4([1, 2, 3, 4], 4321));
    truncated.truncate(truncated.len() - 4);
    assert!(matches!(
        parse_message(&truncated),
        Err(StunError::LengthMismatch { .. })
    ));
}

#[test]
fn parse_rejects_oversized_attribute() {
    let txid = [0x55; 12];
    let wire = RespondMode::MalformedAttribute
        .response(
            &ParsedMessage {
                msg_type: BINDING_REQUEST_TYPE,
                txid,
                xor_mapped: None,
                mapped: None,
                other_address: None,
                change_request: None,
                software: None,
            },
            "127.0.0.1:9".parse().expect("addr"),
        )
        .expect("畸形报文构造");
    assert!(matches!(
        parse_message(&wire),
        Err(StunError::MalformedAttribute { .. })
    ));
}

#[test]
fn parse_binding_response_rejects_wrong_type_and_txid() {
    let txid = [0x66; 12];
    let wire = encode_message(BINDING_REQUEST_TYPE, MAGIC_COOKIE, txid, &[]);
    assert!(matches!(
        parse_binding_response(&wire, txid),
        Err(StunError::UnexpectedMessageType(BINDING_REQUEST_TYPE))
    ));

    let ok = success_response([0x77; 12], v4([1, 2, 3, 4], 1111));
    assert!(matches!(
        parse_binding_response(&ok, txid),
        Err(StunError::TxidMismatch)
    ));
}

#[test]
fn binding_request_encodes_cookie_txid_and_change_request() {
    let txid = [0x88; 12];
    let plain = BindingRequest::with_txid(txid).encode();
    assert_eq!(&plain[..2], &BINDING_REQUEST_TYPE.to_be_bytes());
    assert_eq!(&plain[4..8], &MAGIC_COOKIE.to_be_bytes());
    assert_eq!(&plain[8..20], &txid);
    assert!(parse_message(&plain)
        .expect("请求必须可解析")
        .change_request
        .is_none());

    let change = BindingRequest::with_txid_change(txid, false, true).encode();
    let parsed = parse_message(&change).expect("换端口请求必须可解析");
    assert_eq!(parsed.change_request, Some(CHANGE_PORT_FLAG));
    let change_ip = BindingRequest::with_txid_change(txid, true, true).encode();
    assert_eq!(
        parse_message(&change_ip)
            .expect("换 IP 请求必须可解析")
            .change_request,
        Some(CHANGE_IP_FLAG | CHANGE_PORT_FLAG)
    );
}

#[test]
fn looks_like_stun_accepts_only_stun_headers() {
    let req = BindingRequest::with_txid([0x99; 12]).encode();
    assert!(mobihop_transport::stun::looks_like_stun(&req));
    assert!(!mobihop_transport::stun::looks_like_stun(
        b"\x00MobiHop not stun"
    ));
    assert!(!mobihop_transport::stun::looks_like_stun(&req[..8]));
    let mut bad_cookie = req.to_vec();
    bad_cookie[4] = 0;
    assert!(!mobihop_transport::stun::looks_like_stun(&bad_cookie));
}

// ---------------------------------------------------------------------------
// 2. 假 STUN 服务器 + 真实 socket 探测
// ---------------------------------------------------------------------------

#[tokio::test]
async fn probe_parses_two_servers_and_classifies_cone_fallback() {
    let mapped = v4([198, 51, 100, 77], 45678);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::XorMapped(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::XorMapped(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 2);
    let assessment = observations.classify();
    assert_eq!(assessment.mapping, MappingVerdict::Consistent);
    // 两台服务器都忽略 CHANGE-REQUEST（回包来自原目的地址）⇒ 过滤行为未测得，
    // 按端口受限锥形保守判定，且置信度低（判据如实记录，不追求「好看」）。
    assert_eq!(assessment.nat_type, NatType::Nat3PortRestricted);
    assert_eq!(assessment.confidence, Confidence::Low);
    assert_eq!(assessment.filtering, FilteringVerdict::ServerIgnoredChange);
    assert_eq!(observations.consensus_mapped(), Some(mapped));
    assert_eq!(observations.mapped_candidates(), vec![mapped]);
}

#[tokio::test]
async fn probe_echo_source_classifies_public() {
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::EchoSource).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::EchoSource).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    let assessment = observations.classify();
    assert_eq!(assessment.nat_type, NatType::Public);
    assert_eq!(assessment.confidence, Confidence::High);
    // 无 NAT 时映射就是本机可达地址 ⇒ 仍作为反射候选注入。
    assert!(assessment.reflexive.is_some());
    assert_eq!(assessment.mapping, MappingVerdict::Consistent);
}

#[tokio::test]
async fn probe_plain_mapped_address_fallback_works() {
    let mapped = v4([203, 0, 113, 9], 60000);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::PlainMapped(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::PlainMapped(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 2);
    assert_eq!(observations.consensus_mapped(), Some(mapped));
}

#[tokio::test]
async fn probe_bad_cookie_yields_unknown() {
    let mapped = v4([198, 51, 100, 1], 40000);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::BadCookie(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::BadCookie(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 0);
    let assessment = observations.classify();
    assert_eq!(assessment.nat_type, NatType::Unknown);
    assert_eq!(assessment.mapping, MappingVerdict::InsufficientData);
    // cookie 非法的回包在解析阶段即被拒绝 ⇒ 表现为超时。
    assert!(observations
        .observations
        .iter()
        .all(|o| o.error == Some(StunFailure::Timeout)));
}

#[tokio::test]
async fn probe_wrong_message_type_yields_unknown() {
    let mapped = v4([198, 51, 100, 2], 40001);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::WrongType(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::WrongType(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 0);
    assert_eq!(observations.classify().nat_type, NatType::Unknown);
    assert!(observations
        .observations
        .iter()
        .any(|o| o.error == Some(StunFailure::UnexpectedType)));
}

#[tokio::test]
async fn probe_wrong_txid_yields_unknown() {
    let mapped = v4([198, 51, 100, 3], 40002);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::WrongTxid(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::WrongTxid(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 0);
    assert_eq!(observations.classify().nat_type, NatType::Unknown);
}

#[tokio::test]
async fn probe_malformed_attribute_yields_unknown() {
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::MalformedAttribute).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::MalformedAttribute).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 0);
    assert_eq!(observations.classify().nat_type, NatType::Unknown);
}

#[tokio::test]
async fn probe_timeout_yields_unknown() {
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::Silent).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::Silent).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    assert_eq!(observations.success_count(), 0);
    assert_eq!(observations.classify().nat_type, NatType::Unknown);
    assert!(observations
        .observations
        .iter()
        .all(|o| o.error == Some(StunFailure::Timeout)));
}

#[tokio::test]
async fn probe_change_port_honored_classifies_nat2() {
    let mapped = v4([198, 51, 100, 88], 45000);
    let (addr_a, task_a) = spawn_change_port_server(mapped).await;
    let (addr_b, task_b) = spawn_change_port_server(mapped).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    let assessment = observations.classify();
    // 换端口生效（回包来自同 IP 不同端口）但换 IP 未生效 ⇒ 非端口受限、IP 未证明，
    // 保守判 NAT2（受限锥形）。
    assert_eq!(assessment.nat_type, NatType::Nat2Restricted);
    assert_eq!(assessment.filtering, FilteringVerdict::IpChangeIgnored);
    assert_eq!(assessment.confidence, Confidence::Medium);
}

#[tokio::test]
async fn probe_change_request_dropped_classifies_nat3_medium() {
    let mapped = v4([198, 51, 100, 99], 46000);
    let (addr_a, task_a) = spawn_fake_stun(RespondMode::IgnoreChangeRequest(mapped)).await;
    let (addr_b, task_b) = spawn_fake_stun(RespondMode::IgnoreChangeRequest(mapped)).await;
    let observations = fast_prober(vec![addr_a, addr_b]).probe().await;
    task_a.abort();
    task_b.abort();

    let assessment = observations.classify();
    // 换端口探测无回包（同服务器普通探测有回包）⇒ 端口受限过滤。
    assert_eq!(assessment.nat_type, NatType::Nat3PortRestricted);
    assert_eq!(assessment.filtering, FilteringVerdict::PortChangeBlocked);
    assert_eq!(assessment.confidence, Confidence::Medium);
}

// ---------------------------------------------------------------------------
// 3. 判定纯函数（构造观测组合，确定性断言）
// ---------------------------------------------------------------------------

fn observation(
    phase: ProbePhase,
    dest: &str,
    mapped: Option<CandidateAddr>,
    response_src: Option<&str>,
    error: Option<StunFailure>,
) -> StunObservation {
    StunObservation {
        phase,
        dest: dest.parse().expect("dest addr"),
        mapped,
        response_src: response_src.map(|s| s.parse().expect("src addr")),
        elapsed_ms: 5,
        error,
    }
}

fn observations(
    local_port: u16,
    local_ips: Vec<IpAddr>,
    items: Vec<StunObservation>,
) -> StunObservations {
    StunObservations {
        local_port,
        local_ips,
        observations: items,
        elapsed_ms: 42,
    }
}

fn mapping_ok(mapped: CandidateAddr) -> Vec<StunObservation> {
    vec![
        observation(
            ProbePhase::Mapping,
            "192.0.2.1:3478",
            Some(mapped),
            Some("192.0.2.1:3478"),
            None,
        ),
        observation(
            ProbePhase::Mapping,
            "192.0.2.2:19302",
            Some(mapped),
            Some("192.0.2.2:19302"),
            None,
        ),
    ]
}

#[test]
fn classify_public_when_mapping_equals_local_endpoint() {
    let mapped = v4([192, 168, 31, 19], 51820);
    let obs = observations(
        51820,
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 31, 19))],
        mapping_ok(mapped),
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Public);
    assert_eq!(assessment.confidence, Confidence::High);
    assert_eq!(assessment.reflexive, Some(mapped));
    assert!(assessment.reasons.iter().any(|r| r.contains("Public")));
}

#[test]
fn classify_nat1_when_change_ip_honored() {
    let mapped = v4([203, 0, 113, 7], 45678);
    let mut items = mapping_ok(mapped);
    items.push(observation(
        ProbePhase::ChangePort,
        "192.0.2.1:3478",
        Some(mapped),
        Some("192.0.2.1:3479"),
        None,
    ));
    items.push(observation(
        ProbePhase::ChangeIp,
        "192.0.2.1:3478",
        Some(mapped),
        Some("192.0.2.9:3479"),
        None,
    ));
    let obs = observations(41000, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))], items);
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Nat1FullCone);
    assert_eq!(assessment.filtering, FilteringVerdict::IpChangeHonored);
    assert_eq!(assessment.confidence, Confidence::High);
}

#[test]
fn classify_nat2_when_port_honored_and_ip_blocked() {
    let mapped = v4([203, 0, 113, 7], 45678);
    let mut items = mapping_ok(mapped);
    items.push(observation(
        ProbePhase::ChangePort,
        "192.0.2.1:3478",
        Some(mapped),
        Some("192.0.2.1:3479"),
        None,
    ));
    items.push(observation(
        ProbePhase::ChangeIp,
        "192.0.2.1:3478",
        None,
        None,
        Some(StunFailure::Timeout),
    ));
    let obs = observations(41000, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))], items);
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Nat2Restricted);
    assert_eq!(assessment.filtering, FilteringVerdict::IpChangeBlocked);
    assert_eq!(assessment.confidence, Confidence::High);
}

#[test]
fn classify_nat3_when_filter_unmeasured() {
    let mapped = v4([203, 0, 113, 7], 45678);
    let obs = observations(
        41000,
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        mapping_ok(mapped),
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Nat3PortRestricted);
    assert_eq!(assessment.filtering, FilteringVerdict::NotProbed);
    assert_eq!(assessment.confidence, Confidence::Low);
    assert_eq!(assessment.reflexive, Some(mapped));
}

#[test]
fn classify_nat4_when_mappings_differ_by_port() {
    let obs = observations(
        41000,
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        vec![
            observation(
                ProbePhase::Mapping,
                "192.0.2.1:3478",
                Some(v4([203, 0, 113, 7], 45678)),
                Some("192.0.2.1:3478"),
                None,
            ),
            observation(
                ProbePhase::Mapping,
                "192.0.2.2:19302",
                Some(v4([203, 0, 113, 7], 45679)),
                Some("192.0.2.2:19302"),
                None,
            ),
        ],
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Nat4Symmetric);
    assert_eq!(assessment.mapping, MappingVerdict::AddressPortDependent);
    assert!(
        assessment.reflexive.is_none(),
        "对称 NAT 不注入通用反射候选"
    );
}

#[test]
fn classify_nat4_when_mappings_differ_by_ip() {
    let obs = observations(
        41000,
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        vec![
            observation(
                ProbePhase::Mapping,
                "192.0.2.1:3478",
                Some(v4([203, 0, 113, 7], 45678)),
                Some("192.0.2.1:3478"),
                None,
            ),
            observation(
                ProbePhase::Mapping,
                "192.0.2.2:19302",
                Some(v4([203, 0, 113, 8], 45678)),
                Some("192.0.2.2:19302"),
                None,
            ),
        ],
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Nat4Symmetric);
    assert_eq!(assessment.mapping, MappingVerdict::AddressDependent);
}

#[test]
fn classify_unknown_when_only_one_server_responds() {
    let mapped = v4([203, 0, 113, 7], 45678);
    let obs = observations(
        41000,
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        vec![
            observation(
                ProbePhase::Mapping,
                "192.0.2.1:3478",
                Some(mapped),
                Some("192.0.2.1:3478"),
                None,
            ),
            observation(
                ProbePhase::Mapping,
                "192.0.2.2:19302",
                None,
                None,
                Some(StunFailure::Timeout),
            ),
        ],
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Unknown);
    assert_eq!(assessment.mapping, MappingVerdict::InsufficientData);
    assert_eq!(assessment.confidence, Confidence::Low);
}

#[test]
fn classify_unknown_when_all_timeout() {
    let obs = observations(
        41000,
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        vec![
            observation(
                ProbePhase::Mapping,
                "192.0.2.1:3478",
                None,
                None,
                Some(StunFailure::Timeout),
            ),
            observation(
                ProbePhase::Mapping,
                "192.0.2.2:19302",
                None,
                None,
                Some(StunFailure::Timeout),
            ),
        ],
    );
    let assessment = obs.classify();
    assert_eq!(assessment.nat_type, NatType::Unknown);
    assert!(assessment
        .reasons
        .iter()
        .any(|r| r.contains("有效服务器不足") || r.contains("映射探测")));
}

// ---------------------------------------------------------------------------
// 4. 真实公网探测（默认忽略；本机/远端手动跑，结果写入 P2.1 报告）
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "真实公网 UDP 探测：cargo test -p mobihop-transport --test stun_nat real_public_stun_probe -- --ignored --nocapture"]
async fn real_public_stun_probe() {
    let pool = [
        "stun.cloudflare.com:3478",
        "stun.l.google.com:19302",
        "stun.miwifi.com:3478",
        "stun.qq.com:3478",
    ];
    let mut servers = Vec::new();
    for entry in pool {
        match tokio::net::lookup_host(entry).await {
            Ok(addrs) => {
                let mut chosen = None;
                for addr in addrs {
                    if addr.is_ipv4() {
                        chosen = Some(addr);
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some(addr);
                    }
                }
                if let Some(addr) = chosen {
                    println!("解析 {entry} -> {addr}");
                    servers.push(addr);
                } else {
                    println!("解析 {entry} 无地址");
                }
            }
            Err(e) => println!("解析 {entry} 失败: {e}"),
        }
    }
    let prober = StunProber::with_config(StunProbeConfig {
        servers,
        timeout: Duration::from_millis(1500),
        probe_filtering: true,
    });
    let observations = prober.probe().await;
    println!("本地端口: {}", observations.local_port);
    println!("本地出口 IP 候选: {:?}", observations.local_ips);
    for obs in &observations.observations {
        println!(
            "  [{:?}] dest={} mapped={:?} src={:?} err={:?} elapsed={}ms",
            obs.phase,
            obs.dest,
            obs.mapped.map(SocketAddr::from),
            obs.response_src,
            obs.error.map(StunFailure::label),
            obs.elapsed_ms
        );
    }
    let assessment = observations.classify();
    println!(
        "判定: {} confidence={} mapping={} filtering={} elapsed={}ms",
        assessment.nat_type.label(),
        assessment.confidence.label(),
        assessment.mapping.label(),
        assessment.filtering.label(),
        observations.elapsed_ms
    );
    for reason in &assessment.reasons {
        println!("  理由: {reason}");
    }
    assert!(assessment.nat_type != NatType::Unknown || observations.success_count() < 2);
}
#[test]
fn parse_other_address_attribute() {
    let txid = [0xCD; 12];
    let other = v4([192, 0, 2, 9], 3479);
    let value = address_value(other, true, MAGIC_COOKIE, &txid);
    let wire = encode_message(
        BINDING_SUCCESS_RESPONSE_TYPE,
        MAGIC_COOKIE,
        txid,
        &[attr(ATTR_OTHER_ADDRESS, &value)],
    );
    let parsed = parse_message(&wire).expect("OTHER-ADDRESS 必须能解析");
    assert_eq!(parsed.other_address, Some(other));
}

#[test]
fn symmetric_pattern_detects_easy_inc_easy_dec_and_hard() {
    use mobihop_transport::stun::SymmetricPattern;

    let mk_obs = |ports: &[u16]| -> StunObservations {
        StunObservations {
            local_port: 51820,
            local_ips: vec!["192.168.1.10".parse().unwrap()],
            observations: ports
                .iter()
                .enumerate()
                .map(|(i, &port)| StunObservation {
                    phase: ProbePhase::Mapping,
                    dest: format!("198.51.100.{}:3478", i + 1).parse().unwrap(),
                    mapped: Some(v4([203, 0, 113, 7], port)),
                    response_src: Some(format!("198.51.100.{}:3478", i + 1).parse().unwrap()),
                    elapsed_ms: 10,
                    error: None,
                })
                .collect(),
            elapsed_ms: 20,
        }
    };

    // EIM（同端口）不是对称 NAT。
    assert_eq!(mk_obs(&[51820, 51820, 51820]).symmetric_pattern(), None);
    // 递增步长 1。
    assert_eq!(
        mk_obs(&[60000, 60001, 60002, 60003]).symmetric_pattern(),
        Some(SymmetricPattern::EasyInc {
            step: 1,
            base_port: 60003,
        })
    );
    // 递减步长 2。
    assert_eq!(
        mk_obs(&[60010, 60008, 60006]).symmetric_pattern(),
        Some(SymmetricPattern::EasyDec {
            step: 2,
            base_port: 60006,
        })
    );
    // 随机大跳变 ⇒ Hard。
    assert_eq!(
        mk_obs(&[12000, 54321, 28901]).symmetric_pattern(),
        Some(SymmetricPattern::Hard { base_port: 28901 })
    );
}

#[test]
fn probe_round_finish_preserves_send_order_for_out_of_order_replies() {
    use mobihop_transport::stun::ProbeRound;

    let s1: SocketAddr = "198.51.100.1:3478".parse().unwrap();
    let s2: SocketAddr = "198.51.100.2:3478".parse().unwrap();
    let s3: SocketAddr = "198.51.100.3:3478".parse().unwrap();
    let mut round = ProbeRound::mapping(&[s1, s2, s3]);
    let outbound = round.outbound();
    assert_eq!(outbound.len(), 3);

    // 模拟 s3 最先回包、s1 其次、s2 最后（网络 RTT 差异导致乱序回包）。
    let txid_of = |wire: &[u8]| parse_message(wire).unwrap().txid;
    assert!(round.feed(
        s3,
        &success_response(txid_of(&outbound[2].1), v4([203, 0, 113, 9], 50002))
    ));
    assert!(round.feed(
        s1,
        &success_response(txid_of(&outbound[0].1), v4([203, 0, 113, 9], 50000))
    ));
    assert!(round.feed(
        s2,
        &success_response(txid_of(&outbound[1].1), v4([203, 0, 113, 9], 50001))
    ));

    let obs = round.finish();
    let ports: Vec<u16> = obs
        .iter()
        .map(|o| SocketAddr::from(o.mapped.unwrap()).port())
        .collect();
    assert_eq!(ports, vec![50000, 50001, 50002], "finish 必须恢复发送顺序");
}
