//! Phase 2（P2-ACL）：本机数据面 ACL 管理契约与 `GET/PUT/DELETE /api/v1/acl/local`。
//!
//! 纯 P2P 部署（未连接控制面）时，节点可以用**自己的身份密钥**签发并落盘一份
//! ACL，直接安装到数据面；接入控制面后本机编辑只读，控制面策略是唯一权威，
//! 本机只保留授权上限（Ceiling）与模拟能力。

use async_trait::async_trait;
use mobihop_dataplane::AclCeiling;
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, NodeId, SignedAcl};
use serde::{Deserialize, Serialize};

/// 本机 ACL 管理后端（节点侧实现；控制 API 不反向依赖节点）。
#[async_trait]
pub trait AclControl: Send + Sync {
    /// 当前数据面策略 + 可写状态。
    fn view(&self) -> LocalAclView;
    /// 在纯 P2P 模式下创建/更新本机自签 ACL（版本自动递增）。
    async fn update_local(&self, req: LocalAclUpdateRequest) -> Result<LocalAclView, String>;
    /// 在纯 P2P 模式下移除本机 ACL（数据面恢复直通）。
    async fn clear_local(&self) -> Result<LocalAclView, String>;
}

/// 申请写入的本机 ACL（字段均为便于前端/CLI 使用的字符串形式）。
///
/// `src` / `dst` 支持：`any`、`node:<16位hex>`、`cidr:<ip>/<prefix>`（也接受直接写
/// `10.0.0.0/24`）；`protocol` 支持 `any`/`tcp`/`udp`/`icmp`/`other`。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalAclUpdateRequest {
    /// `allow` / `deny`，默认 `deny`。
    #[serde(default = "default_deny")]
    pub default_action: String,
    #[serde(default)]
    pub rules: Vec<LocalAclRuleInput>,
}

fn default_deny() -> String {
    "deny".into()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalAclRuleInput {
    #[serde(default)]
    pub priority: u32,
    pub action: String,
    #[serde(default)]
    pub src: Option<String>,
    #[serde(default)]
    pub dst: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub src_tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAclRuleView {
    pub priority: u32,
    pub action: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub src_tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAclView {
    pub installed: bool,
    /// `control` / `local` / `none`。
    pub source: String,
    /// 当前是否允许本机编辑（接入控制面时为 false）。
    pub editable: bool,
    pub control_managed: bool,
    pub version: Option<u64>,
    pub default_action: Option<String>,
    pub rules: Vec<LocalAclRuleView>,
    pub forbid_any_allow: bool,
    pub require_default_deny: bool,
    pub max_allow_rules: Option<usize>,
    pub note: String,
}

impl LocalAclView {
    pub fn from_parts(
        acl: Option<&SignedAcl>,
        source: &str,
        control_managed: bool,
        ceiling: AclCeiling,
    ) -> Self {
        let source = if acl.is_none() { "none" } else { source };
        Self {
            installed: acl.is_some(),
            source: source.into(),
            editable: !control_managed,
            control_managed,
            version: acl.map(|a| a.version),
            default_action: acl.map(|a| action_label(a.default_action).to_string()),
            rules: acl
                .map(|a| a.rules.iter().map(rule_view).collect())
                .unwrap_or_default(),
            forbid_any_allow: ceiling.forbid_any_allow,
            require_default_deny: ceiling.require_default_deny,
            max_allow_rules: ceiling.max_allow_rules,
            note: if control_managed {
                "已接入控制面：ACL 由控制面统一下发，本机只读（仍执行本机授权上限与模拟）。".into()
            } else {
                "纯 P2P 模式：ACL 由本机身份密钥签发并落盘，保存后立即在数据面生效。".into()
            },
        }
    }
}

fn action_label(action: AclAction) -> &'static str {
    match action {
        AclAction::Allow => "allow",
        AclAction::Deny => "deny",
    }
}

fn protocol_label(p: AclProtocol) -> &'static str {
    match p {
        AclProtocol::Any => "any",
        AclProtocol::Tcp => "tcp",
        AclProtocol::Udp => "udp",
        AclProtocol::Icmp => "icmp",
        AclProtocol::Other => "other",
    }
}

fn endpoint_label(e: &AclEndpoint) -> String {
    match e {
        AclEndpoint::Any => "any".into(),
        AclEndpoint::Node(id) => format!("node:{}", hex_node_id(id)),
        AclEndpoint::CidrV4 {
            network,
            prefix_len,
        } => format!("{network}/{prefix_len}"),
        AclEndpoint::CidrV6 {
            network,
            prefix_len,
        } => format!("{network}/{prefix_len}"),
    }
}

fn hex_node_id(id: &NodeId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn rule_view(rule: &AclRule) -> LocalAclRuleView {
    LocalAclRuleView {
        priority: rule.priority,
        action: action_label(rule.action).into(),
        src: endpoint_label(&rule.src),
        dst: endpoint_label(&rule.dst),
        protocol: protocol_label(rule.protocol).into(),
        dst_port: rule.dst_port,
        src_tags: rule.src_tags.clone(),
    }
}

/// 把管理请求解析成规则列表（纯函数，便于单测与节点复用）。
pub fn parse_rules(req: &LocalAclUpdateRequest) -> Result<(AclAction, Vec<AclRule>), String> {
    if req.rules.len() > 512 {
        return Err("规则数量过多（上限 512）".into());
    }
    let default_action = parse_action(&req.default_action, "defaultAction")?;
    let mut rules = Vec::with_capacity(req.rules.len());
    for (idx, input) in req.rules.iter().enumerate() {
        let action = parse_action(&input.action, &format!("rules[{idx}].action"))?;
        let protocol = parse_protocol(&input.protocol).map_err(|e| format!("rules[{idx}].{e}"))?;
        if input.dst_port.is_some() && !matches!(protocol, AclProtocol::Tcp | AclProtocol::Udp) {
            return Err(format!("rules[{idx}].dstPort 只对 tcp / udp 有意义"));
        }
        if input.src_tags.len() > 16 {
            return Err(format!("rules[{idx}].srcTags 过多（上限 16）"));
        }
        if input
            .src_tags
            .iter()
            .any(|t| t.trim().is_empty() || t.len() > 64)
        {
            return Err(format!("rules[{idx}].srcTags 含空标签或超长标签"));
        }
        rules.push(AclRule {
            priority: input.priority,
            action,
            src: parse_endpoint(input.src.as_deref().unwrap_or("any"))
                .map_err(|e| format!("rules[{idx}].src: {e}"))?,
            dst: parse_endpoint(input.dst.as_deref().unwrap_or("any"))
                .map_err(|e| format!("rules[{idx}].dst: {e}"))?,
            protocol,
            dst_port: input.dst_port,
            src_tags: input
                .src_tags
                .iter()
                .map(|t| t.trim().to_string())
                .collect(),
        });
    }
    rules.sort_by_key(|r| r.priority);
    Ok((default_action, rules))
}

fn parse_action(raw: &str, field: &str) -> Result<AclAction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(AclAction::Allow),
        "deny" => Ok(AclAction::Deny),
        other => Err(format!("{field} 只支持 allow / deny：{other}")),
    }
}

fn parse_protocol(raw: &str) -> Result<AclProtocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(AclProtocol::Tcp),
        "udp" => Ok(AclProtocol::Udp),
        "icmp" | "icmpv6" => Ok(AclProtocol::Icmp),
        "any" => Ok(AclProtocol::Any),
        "other" => Ok(AclProtocol::Other),
        other => Err(format!(
            "protocol 只支持 tcp / udp / icmp / any / other：{other}"
        )),
    }
}

fn parse_endpoint(raw: &str) -> Result<AclEndpoint, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("any") {
        return Ok(AclEndpoint::Any);
    }
    if let Some(hex) = raw.strip_prefix("node:") {
        return Ok(AclEndpoint::Node(parse_node_id(hex)?));
    }
    let cidr = raw.strip_prefix("cidr:").unwrap_or(raw);
    let (ip_part, prefix_part) = match cidr.split_once('/') {
        Some((ip, prefix)) => (
            ip,
            prefix
                .parse::<u8>()
                .map_err(|_| format!("CIDR 前缀不是数字：{raw}"))?,
        ),
        None => (cidr, 32),
    };
    let ip: std::net::IpAddr = ip_part
        .parse()
        .map_err(|_| format!("端点必须是 any / node:<hex> / IP 或 CIDR：{raw}"))?;
    match ip {
        std::net::IpAddr::V4(v4) => {
            if prefix_part > 32 {
                return Err(format!("IPv4 前缀超过 32：{raw}"));
            }
            Ok(AclEndpoint::CidrV4 {
                network: v4,
                prefix_len: prefix_part,
            })
        }
        std::net::IpAddr::V6(v6) => {
            if !cidr.contains('/') {
                return Err(format!("IPv6 端点必须带前缀长度（如 /128）：{raw}"));
            }
            if prefix_part > 128 {
                return Err(format!("IPv6 前缀超过 128：{raw}"));
            }
            Ok(AclEndpoint::CidrV6 {
                network: v6,
                prefix_len: prefix_part,
            })
        }
    }
}

fn parse_node_id(raw: &str) -> Result<NodeId, String> {
    let raw = raw.trim();
    if raw.len() != 16 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("node: 后必须是 16 位十六进制 NodeId：{raw}"));
    }
    let mut bytes = [0u8; 8];
    for (i, chunk) in raw.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "NodeId 非法".to_string())?;
        bytes[i] = u8::from_str_radix(s, 16).map_err(|_| format!("NodeId 非法：{raw}"))?;
    }
    Ok(NodeId(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rules_builds_sorted_rules_and_rejects_bad_input() {
        let req = LocalAclUpdateRequest {
            default_action: "deny".into(),
            rules: vec![
                LocalAclRuleInput {
                    priority: 20,
                    action: "allow".into(),
                    src: Some("any".into()),
                    dst: Some("10.0.0.0/24".into()),
                    protocol: "tcp".into(),
                    dst_port: Some(443),
                    src_tags: vec![],
                },
                LocalAclRuleInput {
                    priority: 10,
                    action: "deny".into(),
                    src: Some("node:0011223344556677".into()),
                    dst: None,
                    protocol: "any".into(),
                    dst_port: None,
                    src_tags: vec!["guest".into()],
                },
            ],
        };
        let (action, rules) = parse_rules(&req).unwrap();
        assert_eq!(action, AclAction::Deny);
        assert_eq!(rules[0].priority, 10);
        assert_eq!(
            rules[0].src,
            AclEndpoint::Node(NodeId([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]))
        );
        assert_eq!(
            rules[1].dst,
            AclEndpoint::CidrV4 {
                network: "10.0.0.0".parse().unwrap(),
                prefix_len: 24
            }
        );

        let mut bad = req.clone();
        bad.rules[0].dst_port = Some(80);
        bad.rules[0].protocol = "icmp".into();
        assert!(parse_rules(&bad).is_err());
    }
}
