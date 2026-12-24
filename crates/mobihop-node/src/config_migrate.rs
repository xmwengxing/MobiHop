//! 安装期配置迁移（`mobihop config-ensure`）。
//!
//! **为什么需要**：安装程序对 `node.toml` 采用「存在则不覆盖」策略（保护用户配置）。
//! 但早期发行版写出的配置**没有** `local_api_listen`，于是升级安装后服务虽能启动，
//! 本地控制 API 却从未监听 → 桌面托盘/浏览器全报 `127.0.0.1 refused`
//! （真机实测；表现与「服务坏了」完全一样，极难定位）。
//!
//! 本模块只做**最小、幂等、保注释**的行级迁移：
//! - 缺失 `local_api_listen` → 追加到回环地址（不暴露到局域网）；
//! - `data_dir` 为空字符串/空引号 → 替换为平台数据目录（空值会让密钥落进 CWD）；
//! - `network_name` / `psk` 仍是模板占位符 `CHANGE-ME` → 重置为空（未入网态）；
//! - 已下线的托管官方边缘字段（仅安装期升级路径处理，Core `Config::load` 仍硬切拒绝）：
//!   - `[edge]` 内 `connect_ip_mode = "official_auto"`（或 `officialAuto`）→ 有 `connect_ip`
//!     时改为 `custom`（保住用户固定 IP），无固定 IP 时改为 `auto_dns`；
//!   - `[edge]` 内 `mode = "official"`：有自建 `url` 时归为 `custom`；无 `url`（官方域名原为
//!     编译期内置、文件中无地址）时移除整个 `[edge]` 段（等效关闭边缘 `off`）。
//!
//! 占位符为什么必须清掉：`CHANGE-ME` 会让所有安装后的机器落在同一个“网络 +
//! 同一把 PSK”上（未配置时的隐式共享密钥），并且邀请链接会导出 `CHANGE-ME`。
//! 早期版本在安装期把它换成随机网络名 + 随机 PSK，结果首启就出现一个用户没创建过、
//! 也不在配置档案里的网络（真机反馈）。现在统一重置为**未入网**：节点照常提供本地
//! 控制 API，由面板引导用户「创建网络 / 加入网络」，首次安装保持干净。
//!
//! 绝不重排、绝不删除用户已有键值；已有非空 `local_api_listen` 一律不改；
//! 已改过的 `network_name` / `psk` 绝不再改。

use std::path::Path;

use anyhow::{Context, Result};
use rand::RngCore;

/// 回环本地控制 API 地址（桌面托盘与 WebUI 依赖）。
pub const LOCAL_API_LOOPBACK: &str = "127.0.0.1:19900";

/// 安装模板里的占位符（必须被替换，否则所有设备共享同一把 PSK）。
pub const PLACEHOLDER: &str = "CHANGE-ME";

/// 迁移结果（便于安装程序/CLI 打印与测试断言）。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MigrateReport {
    /// 是否新增了 `local_api_listen`
    pub added_local_api: bool,
    /// 旧的空 `data_dir` 是否被替换（Some(新值)）
    pub fixed_data_dir: Option<String>,
    /// 是否把模板占位符（`CHANGE-ME`）重置为未入网态
    pub reset_placeholder: bool,
    /// 是否迁移了 `[edge]` 中已下线的 `mode = "official"`（归档为 custom 或移除 [edge]）
    pub migrated_official_edge: bool,
    /// 是否迁移了 `[edge]` 中已下线的 `connect_ip_mode = "official_auto"`
    pub migrated_official_ip_mode: bool,
    /// 文件是否有实际改动（false = 已是目标状态，幂等）
    pub changed: bool,
}

/// 随机 hex（`bytes` 字节 → 2*bytes 个小写十六进制字符）。
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// 新网络名：`mobihop-<6 hex>`（可读、可区分，不含秘密）。
pub fn fresh_network_name() -> String {
    format!("mobihop-{}", random_hex(3))
}

/// 新 PSK：32 字节 CSPRNG → 64 个 hex 字符。
pub fn fresh_psk() -> String {
    random_hex(32)
}

/// 判断某行是否是**生效的**（未注释）`key = ...`。
fn active_key_value(line: &str, key: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed.strip_prefix(key)?;
    let rest = rest.trim_start().strip_prefix('=')?;
    let value = rest.trim();
    // 去掉行尾注释（TOML 里 `#` 前须有空白；这里保守只处理空白+# 的情况）。
    let value = match value.find(" #") {
        Some(idx) => value[..idx].trim(),
        None => value,
    };
    Some(value.to_string())
}

fn unquote_value(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('"')
        .trim_end_matches('"')
        .trim_start_matches('\'')
        .trim_end_matches('\'')
        .trim()
        .to_ascii_lowercase()
}

/// 对 `node.toml` 做幂等迁移；返回改动报告。文件不存在时返回 None。
pub fn ensure_config(
    path: &Path,
    data_dir: &str,
    local_api: &str,
) -> Result<Option<MigrateReport>> {
    if !path.is_file() {
        return Ok(None);
    }
    let original =
        std::fs::read_to_string(path).with_context(|| format!("读取 {}", path.display()))?;
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    let mut report = MigrateReport::default();

    // 1) data_dir 空值 → 平台数据目录（空值会让密钥落进当前工作目录）。
    let target_dir_literal = format!("'{data_dir}'");
    for line in lines.iter_mut() {
        if let Some(value) = active_key_value(line, "data_dir") {
            let empty = value == "\"\"" || value == "''" || value.is_empty();
            if empty {
                *line = format!("data_dir = {target_dir_literal}");
                report.fixed_data_dir = Some(data_dir.to_string());
            }
        }
    }

    // 1b) 模板占位符 → 未入网态（空字符串）。
    //
    // 注意必须**成对清空**：只清一半会得到「有网络名、没凭据」的半配置，节点会拒绝
    // 启动。占位符本身不是可用凭据，清空后由面板引导创建/加入网络。
    let placeholder = lines.iter().any(|line| {
        ["network_name", "psk"].iter().any(|key| {
            active_key_value(line, key).is_some_and(|value| value.trim_matches('"') == PLACEHOLDER)
        })
    });
    if placeholder {
        // 成对清空：任一字段是占位符，就把 network_name / psk 都清成空字符串。
        // 只清占位符那一侧会留下「有网络名、没凭据」或反过来的半配置。
        for line in lines.iter_mut() {
            if active_key_value(line, "network_name").is_some() {
                *line = "network_name = \"\"".to_string();
            }
            if active_key_value(line, "psk").is_some() {
                *line = "psk = \"\"".to_string();
            }
        }
        report.reset_placeholder = true;
    }

    // 2) 缺 local_api_listen → 插到根表区（第一个 [table] 之前）。
    //    若直接追加到文件末尾且末尾恰好是 `[edge]` 表，local_api_listen 会被 TOML
    //    解析进 `[edge]` 内部并触发 deny_unknown_fields。
    let has_local_api = lines
        .iter()
        .any(|l| active_key_value(l, "local_api_listen").is_some());
    if !has_local_api {
        let comment =
            "# 本地控制 API（桌面托盘 / Web UI 需要；仅回环，不暴露到局域网）".to_string();
        let kv = format!("local_api_listen = \"{local_api}\"");
        if let Some(first_table) = lines.iter().position(|l| l.trim_start().starts_with('[')) {
            let mut insert_lines = Vec::new();
            if first_table > 0 && !lines[first_table - 1].trim().is_empty() {
                insert_lines.push(String::new());
            }
            insert_lines.push(comment);
            insert_lines.push(kv);
            insert_lines.push(String::new());
            for (offset, item) in insert_lines.into_iter().enumerate() {
                lines.insert(first_table + offset, item);
            }
        } else {
            if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push(comment);
            lines.push(kv);
        }
        report.added_local_api = true;
    }

    // 3) 安装期退役官方边缘字段迁移（Core `Config::load` 本身保持硬切拒绝）。
    //    升级安装保留旧 `node.toml`，若不先迁移，`service install` 里的 `Config::load`
    //    会因 `official` / `official_auto` 硬切报错并导致注册服务失败。
    if let Some(edge_start) = lines.iter().position(|l| {
        l.trim()
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|name| name.trim() == "edge")
    }) {
        let edge_end = lines[edge_start + 1..]
            .iter()
            .position(|l| l.trim_start().starts_with('['))
            .map(|rel| edge_start + 1 + rel)
            .unwrap_or(lines.len());
        let block = &lines[edge_start + 1..edge_end];
        let mode_line = block
            .iter()
            .enumerate()
            .find(|(_, l)| active_key_value(l, "mode").is_some())
            .map(|(i, l)| {
                (
                    edge_start + 1 + i,
                    active_key_value(l, "mode").unwrap_or_default(),
                )
            });
        let ip_mode_line = block
            .iter()
            .enumerate()
            .find(|(_, l)| active_key_value(l, "connect_ip_mode").is_some())
            .map(|(i, l)| {
                (
                    edge_start + 1 + i,
                    active_key_value(l, "connect_ip_mode").unwrap_or_default(),
                )
            });
        let has_url = block.iter().any(|l| {
            active_key_value(l, "url")
                .map(|v| !unquote_value(&v).is_empty())
                .unwrap_or(false)
        });
        let has_ip = block.iter().any(|l| {
            active_key_value(l, "connect_ip")
                .map(|v| !unquote_value(&v).is_empty())
                .unwrap_or(false)
        });
        let mode_official = mode_line
            .as_ref()
            .map(|(_, v)| unquote_value(v) == "official")
            .unwrap_or(false);
        let ip_official = ip_mode_line
            .as_ref()
            .map(|(_, v)| {
                let norm = unquote_value(v).replace(['_', '-'], "");
                norm == "officialauto"
            })
            .unwrap_or(false);

        if mode_official && !has_url {
            // 无自建地址的官方线路无法映射到任何域名：移除整个 [edge] 表（等效 off）。
            lines.drain(edge_start..edge_end);
            if edge_start > 0
                && edge_start < lines.len()
                && lines[edge_start].trim().is_empty()
                && lines[edge_start - 1].trim().is_empty()
            {
                lines.remove(edge_start);
            }
            report.migrated_official_edge = true;
            report.migrated_official_ip_mode |= ip_official;
        } else {
            if mode_official {
                if let Some((idx, _)) = mode_line {
                    lines[idx] = "mode = \"custom\"".to_string();
                }
                report.migrated_official_edge = true;
            }
            if ip_official {
                if let Some((idx, _)) = ip_mode_line {
                    lines[idx] = if has_ip {
                        "connect_ip_mode = \"custom\"".to_string()
                    } else {
                        "connect_ip_mode = \"auto_dns\"".to_string()
                    };
                }
                report.migrated_official_ip_mode = true;
            }
        }
    }

    report.changed = report.added_local_api
        || report.fixed_data_dir.is_some()
        || report.reset_placeholder
        || report.migrated_official_edge
        || report.migrated_official_ip_mode;
    if report.changed {
        let mut text = lines.join("\n");
        text.push('\n');
        // 原子写：tmp + rename，避免半写配置让服务起不来。
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, &text).with_context(|| format!("写入 {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("替换 {}", path.display()))?;
    }
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_cfg(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mh-cfgmig-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node.toml");
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn adds_local_api_when_missing_but_keeps_user_values() {
        // 模拟早期版本写出的配置：没有 local_api_listen，psk 是用户真实值。
        let p = write_cfg(
            "missing",
            "network_name = \"my-net\"\npsk = \"real-secret\"\nlisten = \"0.0.0.0:51820\"\ndata_dir = '/var/lib/mobihop'\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .expect("文件存在应返回报告");
        assert!(r.added_local_api && r.changed);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("local_api_listen = \"127.0.0.1:19900\""));
        assert!(text.contains("psk = \"real-secret\""), "用户配置必须保留");
        assert!(text.contains("network_name = \"my-net\""));
    }

    #[test]
    fn is_idempotent_when_already_configured() {
        let p = write_cfg(
            "present",
            "network_name = \"n\"\npsk = \"p\"\nlocal_api_listen = \"127.0.0.1:19900\"\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(!r.changed, "已配置时不得改写文件");
        assert!(!r.added_local_api);
    }

    #[test]
    fn does_not_override_a_custom_local_api_address() {
        let p = write_cfg(
            "custom",
            "network_name = \"n\"\npsk = \"p\"\nlocal_api_listen = \"127.0.0.1:29900\"\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(!r.changed);
        assert!(std::fs::read_to_string(&p).unwrap().contains("29900"));
    }

    #[test]
    fn replaces_empty_data_dir() {
        for empty in ["data_dir = \"\"", "data_dir = ''"] {
            let p = write_cfg(
                "empty",
                &format!("network_name = \"n\"\npsk = \"p\"\n{empty}\n"),
            );
            let r = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
                .unwrap()
                .unwrap();
            assert!(r.changed);
            assert_eq!(
                r.fixed_data_dir.as_deref(),
                Some("C:\\ProgramData\\MobiHop\\data")
            );
            let text = std::fs::read_to_string(&p).unwrap();
            assert!(!text.contains("data_dir = \"\""), "空 data_dir 必须被替换");
            assert!(text.contains("data_dir = 'C:\\ProgramData\\MobiHop\\data'"));
        }
    }

    #[test]
    fn commented_local_api_is_still_treated_as_missing() {
        let p = write_cfg(
            "commented",
            "network_name = \"n\"\npsk = \"p\"\n# local_api_listen = \"127.0.0.1:19900\"\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.added_local_api, "注释掉的不算已配置");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text
            .lines()
            .any(|l| l.trim() == "local_api_listen = \"127.0.0.1:19900\""));
    }

    #[test]
    fn resets_placeholder_pair_to_idle_once() {
        let p = write_cfg(
            "placeholder",
            "network_name = \"CHANGE-ME\"\npsk = \"CHANGE-ME\"\nlocal_api_listen = \"127.0.0.1:19900\"\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.changed, "占位符必须触发改写");
        assert!(r.reset_placeholder);

        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains(PLACEHOLDER), "占位符必须被清掉");
        assert!(text.contains("network_name = \"\""), "{text}");
        assert!(text.contains("psk = \"\""), "{text}");

        // 幂等：第二次运行不得再改。
        let again = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(!again.changed);
        assert!(!again.reset_placeholder);
    }

    #[test]
    fn placeholder_psk_resets_name_too_so_config_stays_valid() {
        let p = write_cfg(
            "user-name",
            "network_name = \"my-net\"\npsk = \"CHANGE-ME\"\nlocal_api_listen = \"127.0.0.1:19900\"\n",
        );
        let r = ensure_config(&p, "/var/lib/mobihop", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.reset_placeholder);
        let text = std::fs::read_to_string(&p).unwrap();
        // 只清 psk 会留下「有网络名、没凭据」的半配置（节点拒绝启动）。
        assert!(!text.contains(PLACEHOLDER));
        assert!(text.contains("network_name = \"\""));
        assert!(text.contains("psk = \"\""));
    }

    #[test]
    fn missing_file_is_reported_as_none() {
        let p = std::env::temp_dir().join("mh-cfgmig-none/nothing.toml");
        assert!(ensure_config(&p, "/x", LOCAL_API_LOOPBACK)
            .unwrap()
            .is_none());
    }

    fn assert_loads_and_validates(p: &Path) -> crate::config::Config {
        let cfg =
            crate::config::Config::load(p).expect("迁移后的 node.toml 必须能被 Config::load 加载");
        cfg.validate().expect("迁移后的配置必须通过 validate()");
        cfg
    }

    #[test]
    fn official_only_edge_block_removed_and_config_loads() {
        // [edge] 放在文件末尾且原本没有 local_api_listen：同时验证 local_api 不会插进 [edge] 内。
        let body = "network_name = \"my-net\"\npsk = \"secret-psk\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\n\n[edge]\nmode = \"official\"\nconnect_ip_mode = \"official_auto\"\n";
        let p = write_cfg("official-only", body);
        let r = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.changed && r.migrated_official_edge);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("official"), "official 字段必须清理: {text}");
        assert!(
            !text.contains("[edge]"),
            "无 url 的官方 [edge] 段必须移除: {text}"
        );
        assert!(text.contains("psk = \"secret-psk\""), "用户 psk 不得被改动");
        let cfg = assert_loads_and_validates(&p);
        assert!(cfg.edge.is_none(), "官方边缘退役后应等效关闭 edge");

        let again = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(!again.changed, "迁移必须幂等");
    }

    #[test]
    fn custom_edge_with_official_auto_and_ip_keeps_ip_in_custom_mode() {
        let body = "network_name = \"my-net\"\npsk = \"secret-psk\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\nlocal_api_listen = \"127.0.0.1:19900\"\n\n[edge]\nmode = \"custom\"\nurl = \"wss://edge.example.com\"\nconnect_ip = \"104.16.1.1\"\nconnect_ip_mode = \"official_auto\"\n";
        let p = write_cfg("official-auto-ip", body);
        let r = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.migrated_official_ip_mode && !r.migrated_official_edge);
        let cfg = assert_loads_and_validates(&p);
        let edge = cfg.edge.expect("custom 边缘地址保留");
        assert_eq!(edge.url, "wss://edge.example.com");
        assert_eq!(
            edge.connect_ip.map(|ip| ip.to_string()).as_deref(),
            Some("104.16.1.1"),
            "有固定 IP 时保留 fixed IP"
        );
        assert_eq!(edge.connect_ip_mode.as_deref(), Some("custom"));
    }

    #[test]
    fn official_auto_without_ip_becomes_auto_dns_and_loads() {
        let body = "network_name = \"my-net\"\npsk = \"secret-psk\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\nlocal_api_listen = \"127.0.0.1:19900\"\n\n[edge]\nurl = \"wss://edge.example.com\"\nconnect_ip_mode = \"official_auto\"\n";
        let p = write_cfg("official-auto-noip", body);
        let r = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.migrated_official_ip_mode);
        let cfg = assert_loads_and_validates(&p);
        assert_eq!(
            cfg.edge.and_then(|e| e.connect_ip_mode).as_deref(),
            Some("auto_dns")
        );
    }

    #[test]
    fn official_mode_with_custom_url_becomes_custom_and_loads() {
        let body = "network_name = \"my-net\"\npsk = \"secret-psk\"\nlisten = \"0.0.0.0:51820\"\nvirtual_ipv4 = \"10.77.0.1/24\"\n\n[edge]\nmode = \"official\"\nurl = \"wss://my-own.example.com\"\n";
        let p = write_cfg("official-with-url", body);
        let r = ensure_config(&p, "C:\\ProgramData\\MobiHop\\data", LOCAL_API_LOOPBACK)
            .unwrap()
            .unwrap();
        assert!(r.migrated_official_edge && r.added_local_api);
        let cfg = assert_loads_and_validates(&p);
        assert_eq!(
            cfg.local_api_listen.map(|s| s.to_string()).as_deref(),
            Some("127.0.0.1:19900"),
            "local_api_listen 必须在根表区而非 [edge] 内"
        );
        assert_eq!(cfg.edge.and_then(|e| e.mode).as_deref(), Some("custom"));
    }
}
