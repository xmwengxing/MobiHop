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
//! - `network_name` / `psk` 仍是模板占位符 `CHANGE-ME` → 重置为空（未入网态）。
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

    // 2) 缺 local_api_listen → 追加（放文件末尾，附注释说明用途）。
    let has_local_api = lines
        .iter()
        .any(|l| active_key_value(l, "local_api_listen").is_some());
    if !has_local_api {
        if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("# 本地控制 API（桌面托盘 / Web UI 需要；仅回环，不暴露到局域网）".to_string());
        lines.push(format!("local_api_listen = \"{local_api}\""));
        report.added_local_api = true;
    }

    report.changed =
        report.added_local_api || report.fixed_data_dir.is_some() || report.reset_placeholder;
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
}
