//! 自建中继部署输出的统一解析器（Companion 与测试共用唯一实现）。
//!
//! 支持三种输入形态：
//! 1. 自包含安装脚本末尾的单行 `MOBIHOP_RELAY_RESULT_JSON={...}` 机器可读结果；
//! 2. `MOBIHOP_RELAY_NODE_ID=` / `MOBIHOP_RELAY_ADDR=` / `MOBIHOP_RELAY_TOKEN=` 契约行；
//! 3. 真实 `mobihop-relay --init` 打印的 `[[relays]]` TOML 片段（含行内注释、大小写缩进）或整段混合文本。
//!
//! 不再用字符串切分伪造 TOML 解析：先抽取合法的 TOML 表头与键值行（TOML 解析器原生处理注释与引号），
//! 再交给 `toml` crate 反序列化。

use serde::Deserialize;

use crate::validate::{is_valid_node_id, normalize_relay_addr};
use crate::RelayDeployParseResult;

const DEFAULT_RELAY_PORT: u16 = 52018;

#[derive(Debug, Default)]
struct PartialRelay {
    node_id: Option<String>,
    addr: Option<String>,
    blind: Option<bool>,
    tcp: Option<bool>,
    token: Option<String>,
    saw_token_field: bool,
}

#[derive(Debug, Deserialize)]
struct MachineResult {
    #[serde(default)]
    addr: Option<String>,
    #[serde(default, rename = "nodeId", alias = "node_id")]
    node_id: Option<String>,
    #[serde(default)]
    blind: Option<bool>,
    #[serde(default)]
    tcp: Option<bool>,
    #[serde(default, alias = "token")]
    token: Option<String>,
}

fn clean_env_value(raw: &str) -> String {
    let v = raw.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        v[1..v.len() - 1].trim().to_string()
    } else {
        v.to_string()
    }
}

fn real_secret_value(raw: Option<String>) -> Option<String> {
    let value = raw?.trim().to_string();
    if value.len() < 4 || value.contains('<') || value.contains('>') {
        return None;
    }
    Some(value)
}

fn is_toml_kv_line(line: &str) -> bool {
    let Some((key, rest)) = line.split_once('=') else {
        return false;
    };
    let key = key.trim();
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && !rest.trim().is_empty()
}

fn looks_like_known_relay_key(line: &str) -> bool {
    let key = line.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
    matches!(
        key,
        "addr" | "node_id" | "token" | "blind" | "tcp" | "priority"
    )
}

/// 解析 `mobihop-relay --init` / 安装脚本 / 配置片段输出。
pub fn parse_relay_output(output: &str) -> RelayDeployParseResult {
    let mut machine: Option<MachineResult> = None;
    let mut env = PartialRelay::default();
    let mut toml_blocks: Vec<String> = Vec::new();
    let mut loose_lines: Vec<String> = Vec::new();
    let mut current_block: Option<Vec<String>> = None;

    for raw in output.lines() {
        let line = raw.trim();

        if let Some(json_raw) = line.strip_prefix("MOBIHOP_RELAY_RESULT_JSON=") {
            if let Ok(parsed) = serde_json::from_str::<MachineResult>(json_raw.trim()) {
                machine = Some(parsed);
                continue;
            }
        }

        if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_NODE_ID=") {
            let v = clean_env_value(v);
            if is_valid_node_id(&v) {
                env.node_id = Some(v.to_ascii_lowercase());
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_ADDR=") {
            if let Ok(addr) = normalize_relay_addr(&clean_env_value(v), DEFAULT_RELAY_PORT) {
                env.addr = Some(addr);
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("MOBIHOP_RELAY_TOKEN=") {
            env.saw_token_field = true;
            if let Some(tok) = real_secret_value(Some(clean_env_value(v))) {
                env.token = Some(tok);
            }
            continue;
        }

        if line == "[[relays]]" {
            if let Some(prev) = current_block.take() {
                toml_blocks.push(prev.join("\n"));
            }
            current_block = Some(vec!["[[relays]]".to_string()]);
            continue;
        }
        if let Some(block) = current_block.as_mut() {
            if line.starts_with('[') && line.ends_with(']') {
                // 遇到下一段非 [[relays]] 的 TOML 表头，当前 relays 片段结束。
                toml_blocks.push(current_block.take().unwrap().join("\n"));
            } else if is_toml_kv_line(line) && looks_like_known_relay_key(line) {
                // 整行交给 toml 解析（含行内 `# 注释` 由解析器正确处理）。
                block.push(line.to_string());
            }
            continue;
        }
        if is_toml_kv_line(line) && looks_like_known_relay_key(line) {
            loose_lines.push(line.to_string());
        }
    }
    if let Some(prev) = current_block {
        toml_blocks.push(prev.join("\n"));
    }
    if toml_blocks.is_empty() && !loose_lines.is_empty() {
        toml_blocks.push(format!("[[relays]]\n{}", loose_lines.join("\n")));
    }

    // 优先使用第一个含可用 addr 的 TOML 块，否则第一个非空块。
    let mut toml_best = PartialRelay::default();
    for doc in &toml_blocks {
        let Ok(value) = toml::from_str::<toml::Value>(doc) else {
            continue;
        };
        let Some(arr) = value.get("relays").and_then(|v| v.as_array()) else {
            continue;
        };
        for item in arr {
            let mut candidate = PartialRelay::default();
            if let Some(tbl) = item.as_table() {
                candidate.node_id = tbl
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| is_valid_node_id(s))
                    .map(|s| s.to_ascii_lowercase());
                candidate.addr = tbl
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .and_then(|s| normalize_relay_addr(s, DEFAULT_RELAY_PORT).ok());
                candidate.blind = tbl.get("blind").and_then(|v| v.as_bool());
                candidate.tcp = tbl.get("tcp").and_then(|v| v.as_bool());
                if let Some(tok_val) = tbl.get("token") {
                    candidate.saw_token_field = true;
                    candidate.token = real_secret_value(tok_val.as_str().map(str::to_string));
                }
            }
            if candidate.addr.is_some() {
                toml_best = candidate;
                break;
            }
            if toml_best.addr.is_none() && toml_best.node_id.is_none() {
                toml_best = candidate;
            }
        }
        if toml_best.addr.is_some() {
            break;
        }
    }

    if let Some(m) = machine {
        let saw_token = m.token.is_some();
        if let Some(a) = m
            .addr
            .and_then(|a| normalize_relay_addr(&a, DEFAULT_RELAY_PORT).ok())
        {
            env.addr = Some(a);
        }
        if let Some(n) = m.node_id.filter(|n| is_valid_node_id(n)) {
            env.node_id = Some(n.to_ascii_lowercase());
        }
        if m.blind.is_some() {
            env.blind = m.blind;
        }
        if m.tcp.is_some() {
            env.tcp = m.tcp;
        }
        if saw_token {
            env.saw_token_field = true;
        }
        if let Some(t) = real_secret_value(m.token) {
            env.token = Some(t);
        }
    }

    let node_id = env.node_id.or(toml_best.node_id);
    let addr = env.addr.or(toml_best.addr);
    let token = env.token.or(toml_best.token);
    let saw_token_field = env.saw_token_field || toml_best.saw_token_field || token.is_some();

    let blind = match env.blind.or(toml_best.blind) {
        Some(b) => b,
        None => !saw_token_field,
    };
    let tcp = env.tcp.or(toml_best.tcp);

    let addr_ok = addr.is_some();
    let node_ok_for_kind = blind || node_id.is_some();
    // 非盲中继必须有真实准入令牌才能自动应用（占位 token 不会冒充成功）。
    let token_ok_for_kind = blind || token.is_some();
    let ok = addr_ok && node_ok_for_kind && token_ok_for_kind;

    let config_snippet = if let Some(addr) = &addr {
        let mut s = String::from("[[relays]]\n");
        s.push_str(&format!("addr = \"{addr}\"\n"));
        if let Some(n) = &node_id {
            s.push_str(&format!("node_id = \"{n}\"\n"));
        }
        s.push_str(if blind {
            "blind = true\n"
        } else {
            "blind = false\n"
        });
        if tcp == Some(true) {
            s.push_str("tcp = true\n");
        }
        if !blind && token.is_some() {
            s.push_str("# 准入令牌属于秘密，不写入可复制片段：已通过只写字段单独回填\n");
        }
        s
    } else {
        String::new()
    };

    let message = if !addr_ok {
        if node_id.is_some() {
            "只识别到 NodeId，未识别到有效公网地址（`addr`）；请补全 `IP:端口` 后再回填".to_string()
        } else {
            "未识别到有效的中继 NodeId 或地址（需要含 `addr` 的配置行或 MOBIHOP_RELAY_ADDR）"
                .to_string()
        }
    } else if !blind && (node_id.is_none() || token.is_none()) {
        "识别到非盲中继，但缺少 16 位 NodeId 或有效准入令牌；请从服务器 `/etc/default/mobihop-relay` 获取真实令牌后重试".to_string()
    } else {
        let mode = if blind {
            "盲中继（免准入令牌）"
        } else if token.is_some() {
            "令牌中继（准入令牌已单独解析，将通过只写配置字段回填且不在片段中明文展示）"
        } else {
            "非盲令牌中继（未在输出中找到有效准入令牌；若服务器已存在令牌需补填）"
        };
        format!(
            "已解析中继地址 {}{}：{mode}",
            addr.as_deref().unwrap_or(""),
            node_id
                .as_deref()
                .map(|n| format!("，NodeId {n}"))
                .unwrap_or_default()
        )
    };

    RelayDeployParseResult {
        ok,
        node_id,
        addr,
        blind,
        relay_token: token,
        tcp,
        config_snippet,
        message,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_init_output_with_inline_comment_parses_blind_true() {
        // 与 crates/mobihop-relay/src/bin/mobihop-relay.rs `run_init` 的真实格式逐字一致（含行内注释）。
        let sample = r#"MobiHop 中继初始化完成（--init）

MOBIHOP_RELAY_NODE_ID=12dbe03aa9b73434
MOBIHOP_RELAY_ADDR=203.0.113.10:52018

节点侧配置（node.toml，每个要经它兜底的节点各一份）：

[[relays]]
node_id = "12dbe03aa9b73434"
addr    = "203.0.113.10:52018"
blind   = true            # 盲中继：不写 token

起服务（Linux + systemd；deploy/install-relay.sh 会把这些步骤一次做完）：
  sudo install -m 0755 mobihop-relay /usr/local/bin/mobihop-relay
"#;
        let r = parse_relay_output(sample);
        assert!(r.ok, "{r:?}");
        assert!(r.blind, "带行内注释的 blind = true 必须解析为 true：{r:?}");
        assert_eq!(r.node_id.as_deref(), Some("12dbe03aa9b73434"));
        assert_eq!(r.addr.as_deref(), Some("203.0.113.10:52018"));
        assert!(r.relay_token.is_none());
        assert!(r.config_snippet.contains("blind = true"));
        assert!(!r.config_snippet.contains("token ="));
    }

    #[test]
    fn non_blind_token_is_extracted_and_placeholder_ignored() {
        let sample = r#"MOBIHOP_RELAY_NODE_ID=aabbccddeeff0011
MOBIHOP_RELAY_ADDR=203.0.113.10:52018
MOBIHOP_RELAY_TOKEN=real-relay-token-123456
"#;
        let r = parse_relay_output(sample);
        assert!(r.ok);
        assert!(!r.blind);
        assert_eq!(r.relay_token.as_deref(), Some("real-relay-token-123456"));
        assert_eq!(r.relay_token.as_deref(), Some("real-relay-token-123456"));
        assert!(
            !r.config_snippet.contains("token ="),
            "秘密不得写入片段：{}",
            r.config_snippet
        );

        // 重跑脚本里的占位 token 不得当作真实 token，也不能假装解析成功。
        let placeholder = r#"NodeId : aabbccddeeff0011
[[relays]]
node_id = "aabbccddeeff0011"
addr    = "203.0.113.10:52018"
token   = "<上面的准入令牌>"
"#;
        let p = parse_relay_output(placeholder);
        assert!(
            !p.ok && !p.blind,
            "占位 token 不得被当成有效准入令牌或可应用结果：{p:?}"
        );
        assert!(p.relay_token.is_none(), "占位符不能作为 token 返回");
        assert!(!p.config_snippet.contains("<上面的准入令牌>"));

        let toml_token = "[[relays]]\nnode_id = \"aabbccddeeff0011\"\naddr = \"203.0.113.10:52018\"\ntoken = \"quoted-token-999\"\n";
        let t = parse_relay_output(toml_token);
        assert!(t.ok && !t.blind, "TOML token 字段必须被解析：{t:?}");
        assert_eq!(t.relay_token.as_deref(), Some("quoted-token-999"));
    }

    #[test]
    fn missing_addr_or_non_blind_missing_node_id_not_ok() {
        let only_node = parse_relay_output("MOBIHOP_RELAY_NODE_ID=12dbe03aa9b73434");
        assert!(!only_node.ok);
        assert!(only_node.addr.is_none());

        let addr_only = parse_relay_output("MOBIHOP_RELAY_ADDR=203.0.113.10:52018");
        assert!(
            addr_only.ok,
            "盲中继仅凭地址可回填（自动发现 NodeId）：{addr_only:?}"
        );
        assert!(addr_only.blind);
        assert!(addr_only.config_snippet.contains("blind = true"));

        let non_blind_no_node = "[[relays]]\naddr = \"203.0.113.10:52018\"\nblind = false\n";
        let r = parse_relay_output(non_blind_no_node);
        assert!(!r.ok, "非盲中继缺 NodeId 必须 ok=false");
    }

    #[test]
    fn machine_json_line_and_ipv6_supported() {
        let out = "noise\nMOBIHOP_RELAY_RESULT_JSON={\"addr\":\"2001:db8::7\",\"nodeId\":\"0123456789abcdef\",\"blind\":false,\"tcp\":true,\"token\":\"tok-abcdefgh\"}\n";
        let r = parse_relay_output(out);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.addr.as_deref(), Some("[2001:db8::7]:52018"));
        assert_eq!(r.relay_token.as_deref(), Some("tok-abcdefgh"));
        assert_eq!(r.tcp, Some(true));
        assert!(r.config_snippet.contains("tcp = true"));
    }
}
