//! Phase B：`mobihop diag export` —— 一键诊断包。
//!
//! 设计：**只读本地文件 + 本地 RPC**，不做任何上传。
//! - 节点在跑：额外抓一份 Status/Peers/Routes/Paths 快照；
//! - 节点没跑：跳过 RPC，仍导出配置/日志/事件/体检报告（离线排障最常见的场景）。
//!
//! 所有文本都过一遍 `mhop_rpc::redact`（PSK / token / 邀请 URI / Bearer / 私钥）。

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mhop_rpc::{DiagManifest, DiagSection};
use mobihop_node::rpc::{self, RpcRequest, RpcResponse};

/// 采集参数。
pub struct ExportArgs {
    pub data_dir: PathBuf,
    /// 节点配置文件（用于取脱敏后的 node.toml 与同目录的 service.log）。
    pub config: Option<PathBuf>,
    pub out: Option<PathBuf>,
    /// service.log 尾部行数。
    pub log_lines: usize,
    /// 事件日志最多导出条数。
    pub event_lines: usize,
}

/// 导出诊断包，返回实际写出的路径。
pub async fn export(args: ExportArgs) -> Result<PathBuf> {
    let config = args.config.clone().filter(|p| p.exists()).or_else(|| {
        let default = PathBuf::from("mobihop.toml");
        default.exists().then_some(default)
    });

    // 1) RPC 快照（尽力而为：节点离线不是错误）。
    let (rpc_sections, rpc_status, node_id, network) = collect_rpc(&args.data_dir).await;

    // 2) 本地文件（与 `POST /api/v1/diag/export` **共用** `mhop_rpc::collect_files`，
    //    保证界面导出的包与 CLI 导出的内容一致 —— 两处各写一份必然漂移）。
    let mut sections = mhop_rpc::collect_files(
        &args.data_dir,
        config.as_deref(),
        args.log_lines,
        args.event_lines,
    )?;
    sections.extend(rpc_sections);

    // 3) 清单（最后算，保证列出全部节；manifest 自身不计入）。
    let manifest = DiagManifest::new(node_id.clone(), network.clone()).with_files(&sections);
    let to_section = |name: &str, value: &serde_json::Value| {
        DiagSection::json(name, value).map_err(|e| anyhow::anyhow!("{name} 序列化失败: {e}"))
    };
    let manifest_value =
        serde_json::to_value(&manifest).map_err(|e| anyhow::anyhow!("manifest 序列化失败: {e}"))?;
    let mut all = Vec::with_capacity(sections.len() + 2);
    all.push(to_section("manifest.json", &manifest_value)?);
    all.push(to_section(
        "meta.json",
        &meta_json(&args, config.as_deref(), &rpc_status),
    )?);
    all.extend(sections);

    let out = args.out.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "mobihop-diag-{}-{}.tar",
            node_id.unwrap_or_else(|| "offline".into()),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ))
    });
    mhop_rpc::write_tar(&out, &all).with_context(|| format!("写入诊断包 {}", out.display()))?;
    Ok(out)
}

/// RPC 快照；失败时返回说明而不是报错。
async fn collect_rpc(
    data_dir: &Path,
) -> (
    Vec<DiagSection>,
    serde_json::Value,
    Option<String>,
    Option<String>,
) {
    let endpoint = rpc::endpoint(data_dir);
    let mut sections = Vec::new();
    let mut node_id = None;
    let mut network = None;

    let status = match rpc::request(&endpoint, RpcRequest::Status).await {
        Ok(RpcResponse::Status(status)) => {
            node_id = Some(status.node_id.clone());
            network = Some(status.network_name.clone());
            serde_json::to_value(&*status).ok()
        }
        Ok(other) => Some(serde_json::json!({ "available": false, "error": format!("{other:?}") })),
        Err(e) => Some(serde_json::json!({ "available": false, "error": e.to_string() })),
    };
    let status = status.unwrap_or_else(|| serde_json::json!({ "available": false }));
    let status_section = DiagSection::json("status.json", &status).unwrap_or_else(|error| {
        // 理论上不会失败；真失败也不 panic，给出一份可解析的错误节。
        DiagSection::new(
            "status.json",
            serde_json::json!({
                "available": false,
                "error": format!("状态快照序列化失败: {error}"),
            })
            .to_string()
            .into_bytes(),
        )
    });
    sections.push(status_section);

    for (name, request) in [
        ("peers.json", RpcRequest::Peers),
        ("routes.json", RpcRequest::Routes),
        ("paths.json", RpcRequest::Paths),
    ] {
        let value = match rpc::request(&endpoint, request).await {
            Ok(RpcResponse::Peers(v)) => serde_json::to_value(v).ok(),
            Ok(RpcResponse::Routes(v)) => serde_json::to_value(v).ok(),
            Ok(RpcResponse::Paths(v)) => serde_json::to_value(v).ok(),
            _ => None,
        };
        if let Some(value) = value {
            if let Ok(section) = DiagSection::json(name, &value) {
                sections.push(section);
            }
        }
    }

    (sections, status, node_id, network)
}

fn meta_json(
    args: &ExportArgs,
    config: Option<&Path>,
    rpc_status: &serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "tool": "mobihop diag export",
        "cliVersion": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "dataDir": args.data_dir.display().to_string(),
        "configPath": config.map(|p| p.display().to_string()),
        "rpcAvailable": rpc_status.get("available").and_then(|v| v.as_bool()).unwrap_or(true),
        "generatedAtMs": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mh-cli-diag-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn collects_files_and_redacts_secrets() {
        let dir = temp_dir("collect");
        std::fs::create_dir_all(dir.join("observability")).unwrap();
        std::fs::create_dir_all(dir.join("doctor")).unwrap();
        std::fs::write(
            dir.join("observability/events.jsonl"),
            "{\"seq\":1,\"message\":\"peer up\"}\n",
        )
        .unwrap();
        std::fs::write(dir.join("doctor/2026-latest.json"), "{\"score\":88}").unwrap();
        let config = dir.join("mobihop.toml");
        std::fs::write(&config, "network_name = \"home\"\npsk = \"deadbeef\"\n").unwrap();
        std::fs::write(
            dir.join("service.log"),
            "boot\njoined mobihop://join/v1/AAA= ok\n",
        )
        .unwrap();

        // 采集实现已上移到 `mhop_rpc::collect_files`（与控制 API 共用，
        // 保证界面导出的包与 CLI 导出的内容一致）；这里只验证 CLI 走的仍是同一份。
        let sections = mhop_rpc::collect_files(&dir, Some(&config), 100, 100).unwrap();
        let names: Vec<&str> = sections.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"events.jsonl"));
        assert!(names.contains(&"doctor/2026-latest.json"));
        assert!(names.contains(&"config.node.toml"));
        assert!(names.contains(&"logs/service.log"));

        let config_section = sections
            .iter()
            .find(|s| s.name == "config.node.toml")
            .unwrap();
        let text = String::from_utf8_lossy(&config_section.bytes);
        assert!(
            text.contains("network_name = \"home\""),
            "非秘密字段必须保留"
        );
        assert!(!text.contains("deadbeef"), "PSK 必须脱敏");

        let log = sections
            .iter()
            .find(|s| s.name == "logs/service.log")
            .unwrap();
        let text = String::from_utf8_lossy(&log.bytes);
        assert!(!text.contains("AAA="), "邀请 URI 必须脱敏");
    }

    #[test]
    fn offline_data_dir_still_produces_a_bundle() {
        let dir = temp_dir("empty");
        let sections = mhop_rpc::collect_files(&dir, None, 50, 50).unwrap();
        assert!(sections.is_empty(), "空目录不应凭空造节");

        let out = dir.join("bundle.tar");
        let manifest = DiagManifest::new(None, None).with_files(&sections);
        let mut all = vec![DiagSection::json("manifest.json", &manifest).unwrap()];
        all.extend(sections);
        mhop_rpc::write_tar(&out, &all).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.len() >= 1024, "至少包含一个文件头 + 结束块");
        assert!(bytes.starts_with(b"manifest.json"));
    }

    #[test]
    fn read_tail_keeps_last_lines() {
        let dir = temp_dir("tail");
        let path = dir.join("x.log");
        std::fs::write(&path, "a\nb\nc\nd\n").unwrap();
        // 实现已上移到 `mhop_rpc::read_tail`（与控制 API 共用）。
        let text = mhop_rpc::read_tail(&path, 2).unwrap();
        assert_eq!(text, "c\nd\n");
        assert!(mhop_rpc::read_tail(&dir.join("missing.log"), 2).is_none());
    }
}
