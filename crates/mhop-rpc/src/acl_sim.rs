//! Phase D（N6）：ACL 策略模拟器契约与 `POST /api/v1/acl/simulate` 的输入输出。
//!
//! 用户的真实痛点是「签了策略之后网络断了」：ACL 只在数据面生效，控制台只显示
//! 计数，无法回答「这条规则会不会挡住 22 端口」。模拟器把**已安装策略**拿来做一次
//! 只读裁决，并指出**是哪一条规则**（`priority` 顺序）做出的判断。
//!
//! 口径纪律：
//! - 与数据面共用同一套匹配函数（`mobihop_dataplane::acl::simulate`），不另写一套；
//! - 只读：不改计数、不安装策略、不写配置；
//! - 未安装策略时**如实**返回 `installed = false`（数据面此时直通），不伪造规则。

use std::net::IpAddr;

use async_trait::async_trait;
use mobihop_dataplane::acl::{simulate, AclDecision, AclQuery};
use mobihop_proto::{AclAction, AclProtocol, NodeId, SignedAcl};
use serde::{Deserialize, Serialize};

/// 节点侧注入的 ACL 来源（控制 API 不反向依赖节点）。
#[async_trait]
pub trait AclSimulator: Send + Sync {
    /// 当前已安装策略的只读副本；`None` = 未安装（数据面直通）。
    fn acl(&self) -> Option<SignedAcl>;
}

/// 模拟请求。
///
/// ```json
/// { "sourceNode": "0011223344556677", "sourceIp": "10.127.0.2",
///   "destIp": "10.127.0.1", "protocol": "tcp", "destPort": 22,
///   "sourceTags": ["admin"] }
/// ```
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AclSimRequest {
    /// 对端 NodeId（16 位十六进制）；只影响 `AclEndpoint::Node` 规则。
    #[serde(default)]
    pub source_node: Option<String>,
    pub source_ip: String,
    pub dest_ip: String,
    /// `tcp` / `udp` / `icmp` / `icmpv6` / `any` / `other`
    /// （`icmpv6` 映射到底层同一 ICMP 协议族 `AclProtocol::Icmp`，与数据面口径一致）。
    pub protocol: String,
    #[serde(default)]
    pub dest_port: Option<u16>,
    /// 兼容保留字段（请求方自报标签）。P0-5 起 `src_tags` 裁决只采信签名 ACL
    /// `peer_tags` 中签发者背书的标签（由底层 `simulate` 按 `src_node` 查表），
    /// 不采信此自报值，防止调用方伪造标签越权。
    #[serde(default)]
    pub source_tags: Vec<String>,
}

/// 命中规则的摘要。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AclSimMatch {
    /// 按 priority 升序的第几条（1 起）。
    pub index: usize,
    pub priority: u32,
    /// `allow` / `deny`。
    pub action: String,
}

/// 模拟结果。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AclSimResponse {
    /// 是否已安装策略（`false` 时数据面直通，`action` 恒为 `allow`）。
    pub installed: bool,
    pub acl_version: Option<u64>,
    /// `allow` / `deny`。
    pub action: String,
    /// 面向用户的裁决说明（含命中规则或默认动作）。
    pub reason: String,
    pub matched_rule: Option<AclSimMatch>,
    /// 实际比较过的规则条数（命中即停）。
    pub evaluated_rules: usize,
    pub total_rules: usize,
    /// 默认动作（未命中任何规则时使用）；未安装策略时为 `null`。
    pub default_action: Option<String>,
    /// 固定提示：模拟基于本机已安装策略，不是控制面预览。
    pub note: String,
}

/// 固定提示语。
pub const SIM_NOTE: &str = "模拟使用本机当前已安装的 ACL（控制面下发的那一份），不改计数、不写配置；未安装策略时数据面直通。";

/// 把请求翻译成数据面查询并做一次模拟。
pub fn simulate_request(
    acl: Option<&SignedAcl>,
    req: &AclSimRequest,
    self_id: NodeId,
) -> Result<AclSimResponse, String> {
    let src: IpAddr = req
        .source_ip
        .trim()
        .parse()
        .map_err(|_| format!("sourceIp 不是合法 IP：{}", req.source_ip))?;
    let dst: IpAddr = req
        .dest_ip
        .trim()
        .parse()
        .map_err(|_| format!("destIp 不是合法 IP：{}", req.dest_ip))?;
    let protocol = parse_protocol(&req.protocol)?;
    let src_node = match req.source_node.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(parse_node_id(raw)?),
    };
    if req.source_tags.len() > 16 {
        return Err("sourceTags 过多（上限 16）".into());
    }
    if req.dest_port.is_some() && !matches!(protocol, AclProtocol::Tcp | AclProtocol::Udp) {
        return Err("destPort 只对 tcp / udp 有意义".into());
    }

    let Some(acl) = acl else {
        return Ok(AclSimResponse {
            installed: false,
            acl_version: None,
            action: "allow".into(),
            reason: "未安装 ACL：数据面直通（不做任何过滤）".into(),
            matched_rule: None,
            evaluated_rules: 0,
            total_rules: 0,
            default_action: None,
            note: SIM_NOTE.into(),
        });
    };

    let query = AclQuery {
        src_node,
        src,
        dst,
        protocol,
        dst_port: req.dest_port,
        peer_tags: req.source_tags.clone(),
        self_id,
    };
    let sim = simulate(acl, &query);
    Ok(AclSimResponse {
        installed: true,
        acl_version: Some(sim.version),
        action: match sim.action {
            AclDecision::Allow => "allow".into(),
            AclDecision::Deny => "deny".into(),
        },
        reason: sim.reason(),
        matched_rule: sim.matched.as_ref().map(|m| AclSimMatch {
            index: m.index,
            priority: m.priority,
            action: match m.action {
                AclAction::Allow => "allow".into(),
                AclAction::Deny => "deny".into(),
            },
        }),
        evaluated_rules: sim.evaluated,
        total_rules: sim.total_rules,
        default_action: Some(match sim.default_action {
            AclAction::Allow => "allow".into(),
            AclAction::Deny => "deny".into(),
        }),
        note: SIM_NOTE.into(),
    })
}

fn parse_protocol(raw: &str) -> Result<AclProtocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(AclProtocol::Tcp),
        "udp" => Ok(AclProtocol::Udp),
        "icmp" | "icmpv6" => Ok(AclProtocol::Icmp),
        "any" => Ok(AclProtocol::Any),
        "other" => Ok(AclProtocol::Other),
        other => Err(format!(
            "protocol 只支持 tcp / udp / icmp / icmpv6 / any / other：{other}"
        )),
    }
}

fn parse_node_id(raw: &str) -> Result<NodeId, String> {
    if raw.len() != 16 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("sourceNode 必须是 16 位十六进制 NodeId：{raw}"));
    }
    let mut bytes = [0u8; 8];
    for (i, chunk) in raw.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "sourceNode 非法".to_string())?;
        bytes[i] = u8::from_str_radix(s, 16).map_err(|_| format!("sourceNode 非法：{raw}"))?;
    }
    Ok(NodeId(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_dataplane::acl::AclEngine;

    fn acl(rules: Vec<mobihop_proto::AclRule>) -> SignedAcl {
        SignedAcl {
            version: 4,
            network_id: [0; 32],
            issued_at_ms: 0,
            default_action: AclAction::Deny,
            rules,
            issuer_pubkey: [0; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
            peer_tags: Vec::new(),
        }
    }

    fn rule(priority: u32, action: AclAction, port: Option<u16>) -> mobihop_proto::AclRule {
        mobihop_proto::AclRule {
            priority,
            action,
            src: mobihop_proto::AclEndpoint::Any,
            dst: mobihop_proto::AclEndpoint::Any,
            protocol: AclProtocol::Tcp,
            dst_port: port,
            src_tags: Vec::new(),
        }
    }

    fn req() -> AclSimRequest {
        AclSimRequest {
            source_node: None,
            source_ip: "10.127.0.2".into(),
            dest_ip: "10.127.0.1".into(),
            protocol: "tcp".into(),
            dest_port: Some(22),
            source_tags: Vec::new(),
        }
    }

    #[test]
    fn no_acl_reports_passthrough() {
        let out = simulate_request(None, &req(), NodeId([1; 8])).unwrap();
        assert!(!out.installed);
        assert_eq!(out.action, "allow");
        assert!(out.acl_version.is_none());
        assert!(out.reason.contains("直通"));
    }

    #[test]
    fn installed_acl_denies_by_earlier_rule() {
        let policy = acl(vec![
            rule(0, AclAction::Deny, Some(22)),
            rule(10, AclAction::Allow, None),
        ]);
        let out = simulate_request(Some(&policy), &req(), NodeId([1; 8])).unwrap();
        assert!(out.installed);
        assert_eq!(out.action, "deny");
        assert_eq!(out.acl_version, Some(4));
        let m = out.matched_rule.unwrap();
        assert_eq!(m.index, 1);
        assert_eq!(m.priority, 0);
        assert_eq!(m.action, "deny");
        assert_eq!(out.evaluated_rules, 1);
        assert_eq!(out.total_rules, 2);
        assert_eq!(out.default_action.as_deref(), Some("deny"));
    }

    #[test]
    fn installed_acl_allows_on_match() {
        let policy = acl(vec![rule(5, AclAction::Allow, Some(22))]);
        let out = simulate_request(Some(&policy), &req(), NodeId([1; 8])).unwrap();
        assert_eq!(out.action, "allow");
        assert_eq!(out.matched_rule.unwrap().priority, 5);
    }

    #[test]
    fn rejects_bad_inputs() {
        let mut r = req();
        r.source_ip = "not-an-ip".into();
        assert!(simulate_request(None, &r, NodeId([0; 8]))
            .unwrap_err()
            .contains("sourceIp"));

        let mut r = req();
        r.protocol = "sctp".into();
        assert!(simulate_request(None, &r, NodeId([0; 8]))
            .unwrap_err()
            .contains("protocol"));

        let mut r = req();
        r.dest_port = Some(22);
        r.protocol = "icmp".into();
        assert!(simulate_request(None, &r, NodeId([0; 8]))
            .unwrap_err()
            .contains("destPort"));

        let mut r = req();
        r.source_node = Some("zz".into());
        assert!(simulate_request(None, &r, NodeId([0; 8]))
            .unwrap_err()
            .contains("sourceNode"));
    }

    #[test]
    fn simulation_does_not_touch_counters() {
        // 引擎计数器是真实裁决的产物；模拟走独立路径，不得影响它。
        let mut policy = acl(vec![rule(0, AclAction::Allow, Some(22))]);
        let issuer = mobihop_crypto::identity::IdentityKey::generate();
        mobihop_crypto::sign_acl(&issuer, &mut policy).unwrap();
        let engine = AclEngine::install_authoritative(policy, &issuer.public(), &[0; 32]).unwrap();
        let before = engine.stats();
        let _ = simulate_request(Some(engine.policy()), &req(), NodeId([1; 8])).unwrap();
        assert_eq!(engine.stats(), before);
    }

    #[test]
    fn icmpv6_maps_to_icmp_and_self_reported_tags_do_not_grant_access() {
        assert_eq!(parse_protocol("icmpv6").unwrap(), AclProtocol::Icmp);
        assert_eq!(parse_protocol("ICMPv6").unwrap(), AclProtocol::Icmp);
        let mut r = req();
        r.protocol = "icmpv6".into();
        r.dest_port = Some(22);
        assert!(simulate_request(None, &r, NodeId([0; 8]))
            .unwrap_err()
            .contains("destPort"));

        // P0-5：未在签名 ACL `peer_tags` 背书的自报标签不能命中 src_tags 放行规则。
        let mut tagged_rule = rule(1, AclAction::Allow, None);
        tagged_rule.src_tags = vec!["admin".into()];
        tagged_rule.protocol = AclProtocol::Any;
        tagged_rule.dst_port = None;
        let policy = acl(vec![tagged_rule]);
        let mut r = req();
        r.dest_port = None;
        r.source_node = Some("0011223344556677".into());
        r.source_tags = vec!["admin".into()];
        let out = simulate_request(Some(&policy), &r, NodeId([1; 8])).unwrap();
        assert_eq!(out.action, "deny", "自报 sourceTags 不得冒充背书标签");

        // 签发者背书后命中。
        let mut endorsed_policy = acl(vec![rule(1, AclAction::Allow, None)]);
        endorsed_policy.rules[0].src_tags = vec!["admin".into()];
        endorsed_policy.rules[0].protocol = AclProtocol::Any;
        endorsed_policy.rules[0].dst_port = None;
        endorsed_policy.peer_tags = vec![mobihop_proto::PeerTags {
            node_id: NodeId([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]),
            tags: vec!["admin".into()],
        }];
        let out = simulate_request(Some(&endorsed_policy), &r, NodeId([1; 8])).unwrap();
        assert_eq!(out.action, "allow");
    }
}
