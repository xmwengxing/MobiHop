//! P1-3：诊断包导出的控制 API（`POST /api/v1/diag/export`）。
//!
//! 补齐此前只有 CLI 能导出诊断包的缺口（矩阵 K4：能力有、入口缺）。
//!
//! 三条纪律：
//! 1. **与 CLI 同一份采集与脱敏实现**：文件节走 [`crate::diag::collect_files`]，
//!    打包走 [`crate::diag::tar_bytes`]，脱敏走 [`crate::diag::redact`]。
//!    两处各写一份必然漂移，验收口径「界面导出的包与 CLI 导出的内容一致」就守不住。
//! 2. **不上传任何端点**：包在本机内存里生成后直接回给浏览器，节点上**不落盘**。
//! 3. **需 Bearer Token**：诊断包含配置与日志，按本机敏感信息对待。

use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::diag::{collect_files, tar_bytes, DiagManifest, DiagSection};
use crate::server::{authorize, ApiError, ApiState};

/// 运行中节点的快照提供者（由 `mobihop-node` 注入；未注入时只导出文件节）。
///
/// `mhop-rpc` 不反向依赖 `mobihop-node`（避免循环依赖），因此走 trait 注入 ——
/// 与 `TunnelBackend` / `DoctorBackend` 同一模式。
pub trait DiagBackend: Send + Sync {
    /// 节点 ID（十六进制）；取不到时 `None`。
    fn node_id(&self) -> Option<String>;
    /// 网络名；取不到时 `None`。
    fn network_name(&self) -> Option<String>;
    /// 运行中快照（`status.json` / `peers.json` / `routes.json` / `paths.json`）。
    ///
    /// 节点没跑或某项取不到时**跳过该节**，不伪造内容。
    ///
    /// 异步：节点侧的状态快照要跨 `await` 读链路与路由表，不能在 blocking 池里
    /// 用同步锁硬取（既可能死锁，也会卡住运行时）。
    fn snapshots(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + '_>>;
    /// 数据目录（事件 / 体检报告 / 配置所在位置）。
    fn data_dir(&self) -> PathBuf;
    /// 节点配置文件路径（同时用于定位同目录的 `service.log`）。
    fn config_path(&self) -> Option<PathBuf>;
}

/// 导出请求（两个上限都可调；缺省与 CLI 一致）。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagExportRequest {
    /// `service.log` 尾部行数（缺省 400，与 CLI `--log-lines` 默认相同）。
    #[serde(default)]
    pub log_lines: Option<usize>,
    /// 事件日志最多行数（缺省 4000，与 CLI `--event-lines` 默认相同）。
    #[serde(default)]
    pub event_lines: Option<usize>,
}

/// 导出结果元信息（响应头之外的可读摘要；包体本身是 tar）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagExportInfo {
    pub file_name: String,
    pub bytes: usize,
    pub sections: Vec<String>,
}

/// 与 CLI `--log-lines` / `--event-lines` 的默认值保持一致。
pub const DEFAULT_LOG_LINES: usize = 400;
pub const DEFAULT_EVENT_LINES: usize = 4000;

/// 上限：防止一次请求把超大日志整包读进内存。
const MAX_LINES: usize = 200_000;

/// 组装诊断包所需的全部输入。
///
/// 拆成结构体而不是直接传 `&dyn DiagBackend`：采集文件要进 blocking 池，
/// 而 `DiagBackend` 不是 `Clone`（快照是一次性取出的），因此先把异步侧能取的
/// 都取好，再把「纯数据」交给 blocking 闭包。
pub struct BundleParts {
    pub data_dir: PathBuf,
    pub config: Option<PathBuf>,
    pub node_id: Option<String>,
    pub network: Option<String>,
    pub snapshots: Vec<DiagSection>,
}

/// 组装诊断包（文件节 + 运行中快照 + manifest/meta），返回 tar 字节与文件名。
pub fn build_bundle_from_parts(
    parts: Option<BundleParts>,
    log_lines: usize,
    event_lines: usize,
) -> Result<(Vec<u8>, DiagExportInfo), String> {
    let log_lines = log_lines.clamp(1, MAX_LINES);
    let event_lines = event_lines.clamp(1, MAX_LINES);

    let mut sections = match &parts {
        Some(p) => {
            let config = p.config.as_deref().filter(|c| c.exists());
            collect_files(&p.data_dir, config, log_lines, event_lines)
                .map_err(|e| format!("采集本地文件失败: {e}"))?
        }
        None => Vec::new(),
    };
    let backend_present = parts.is_some();
    let (node_id, network) = match &parts {
        Some(p) => (p.node_id.clone(), p.network.clone()),
        None => (None, None),
    };
    if let Some(p) = parts {
        sections.extend(p.snapshots);
    }

    let manifest = DiagManifest::new(node_id.clone(), network).with_files(&sections);
    let manifest_value =
        serde_json::to_value(&manifest).map_err(|e| format!("manifest 序列化失败: {e}"))?;
    let meta = serde_json::json!({
        "tool": "POST /api/v1/diag/export",
        "cliVersion": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "rpcAvailable": backend_present,
        "generatedAtMs": manifest.generated_ms,
        "uploaded": false,
    });

    let to_section = |name: &str, value: &serde_json::Value| {
        DiagSection::json(name, value).map_err(|e| format!("{name} 序列化失败: {e}"))
    };
    let mut all = Vec::with_capacity(sections.len() + 2);
    all.push(to_section("manifest.json", &manifest_value)?);
    all.push(to_section("meta.json", &meta)?);
    all.extend(sections);

    let bytes = tar_bytes(&all).map_err(|e| format!("打包失败: {e}"))?;
    let file_name = format!(
        "mobihop-diag-{}-{}.tar",
        node_id.unwrap_or_else(|| "offline".into()),
        manifest.generated_ms / 1000
    );
    let info = DiagExportInfo {
        file_name,
        bytes: bytes.len(),
        sections: all.iter().map(|s| s.name.clone()).collect(),
    };
    Ok((bytes, info))
}

/// 端点路由（挂到控制 API 上）。
pub fn router() -> Router<Arc<ApiState>> {
    Router::new().route("/api/v1/diag/export", post(diag_export))
}

async fn diag_export(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: Option<Json<DiagExportRequest>>,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, None)?;
    let request = body.map(|Json(r)| r).unwrap_or(DiagExportRequest {
        log_lines: None,
        event_lines: None,
    });
    let backend = state.diag_backend()?;

    // 采集要读文件：放 blocking 池，别卡住异步运行时；快照在异步侧取。
    let log_lines = request.log_lines.unwrap_or(DEFAULT_LOG_LINES);
    let event_lines = request.event_lines.unwrap_or(DEFAULT_EVENT_LINES);
    let (bytes, info) = match backend {
        Some(b) => {
            let snapshots = b.snapshots().await;
            let (data_dir, config) = (b.data_dir(), b.config_path());
            let node_id = b.node_id();
            let network = b.network_name();
            tokio::task::spawn_blocking(move || {
                build_bundle_from_parts(
                    Some(BundleParts {
                        data_dir,
                        config,
                        node_id,
                        network,
                        snapshots,
                    }),
                    log_lines,
                    event_lines,
                )
            })
            .await
            .map_err(|e| ApiError::Internal(format!("诊断包导出任务失败: {e}")))?
            .map_err(ApiError::Internal)?
        }
        None => {
            build_bundle_from_parts(None, log_lines, event_lines).map_err(ApiError::Internal)?
        }
    };

    state.record_event(
        crate::events::EventKind::Config,
        crate::events::Severity::Info,
        format!(
            "已导出诊断包（{} 字节，{} 个文件）",
            info.bytes,
            info.sections.len()
        ),
        Some(serde_json::json!({ "bytes": info.bytes, "sections": info.sections }).to_string()),
    );

    let mut response = ([(header::CONTENT_TYPE, "application/x-tar")], bytes).into_response();
    let headers = response.headers_mut();
    // 文件名只有 ASCII 安全字符（节点 ID 是十六进制），仍按附件处理。
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{}\"", info.file_name)
            .parse()
            .map_err(|_| ApiError::Internal("诊断包文件名非法".into()))?,
    );
    // 包内含配置与日志：绝不允许中间缓存。
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::PRAGMA, "no-cache".parse().unwrap());
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("mhop-diag-export-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Demo {
        dir: PathBuf,
        config: PathBuf,
        node_id: Option<String>,
    }

    /// 测试用后端：快照是固定的（真实实现要跨 await 读链路与路由表）。
    fn boxed_snapshots(
        sections: Vec<DiagSection>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + 'static>>
    {
        Box::pin(async move { sections })
    }

    impl DiagBackend for Demo {
        fn node_id(&self) -> Option<String> {
            self.node_id.clone()
        }
        fn network_name(&self) -> Option<String> {
            Some("home".into())
        }
        fn snapshots(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + '_>>
        {
            boxed_snapshots(vec![DiagSection::json(
                "status.json",
                &serde_json::json!({"nodeId":"aa"}),
            )
            .unwrap()])
        }
        fn data_dir(&self) -> PathBuf {
            self.dir.clone()
        }
        fn config_path(&self) -> Option<PathBuf> {
            Some(self.config.clone())
        }
    }

    /// 由后端取齐异步侧输入，再走纯数据组装（与端点里的顺序一致）。
    async fn build(
        backend: &dyn DiagBackend,
        log_lines: usize,
        event_lines: usize,
    ) -> Result<(Vec<u8>, DiagExportInfo), String> {
        build_bundle_from_parts(
            Some(BundleParts {
                data_dir: backend.data_dir(),
                config: backend.config_path(),
                node_id: backend.node_id(),
                network: backend.network_name(),
                snapshots: backend.snapshots().await,
            }),
            log_lines,
            event_lines,
        )
    }

    #[tokio::test]
    async fn bundle_contains_cli_sections_plus_manifest_and_meta() {
        let dir = scratch("sections");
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
        std::fs::write(dir.join("service.log"), "boot\n").unwrap();

        let backend = Demo {
            dir: dir.clone(),
            config,
            node_id: Some("aabbccddeeff0011".into()),
        };
        let (bytes, info) = build(&backend, 100, 100).await.unwrap();
        assert!(bytes.len() > 1024, "tar 至少含两个 512 字节块");
        assert!(
            info.file_name.starts_with("mobihop-diag-aabbccddeeff0011-"),
            "文件名应含节点 ID：{}",
            info.file_name
        );
        assert!(info.file_name.ends_with(".tar"));
        for name in [
            "manifest.json",
            "meta.json",
            "events.jsonl",
            "doctor/2026-latest.json",
            "config.node.toml",
            "logs/service.log",
            "status.json",
        ] {
            assert!(
                info.sections.iter().any(|s| s == name),
                "缺节 {name}: {:?}",
                info.sections
            );
        }
        // tar 是未压缩的：PSK 明文不应出现在任何字节里。
        let raw = String::from_utf8_lossy(&bytes);
        assert!(!raw.contains("deadbeef"), "PSK 必须脱敏");
        assert!(raw.contains("network_name"), "非秘密字段必须保留");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_backend_still_produces_manifest_only_bundle() {
        let (bytes, info) = build_bundle_from_parts(None, 10, 10).unwrap();
        assert!(bytes.len() >= 1024);
        assert!(info.file_name.starts_with("mobihop-diag-offline-"));
        assert_eq!(info.sections.len(), 2, "只有 manifest 与 meta");
    }

    #[tokio::test]
    async fn line_limits_are_clamped_instead_of_reading_whole_files() {
        let dir = scratch("clamp");
        let config = dir.join("mobihop.toml");
        std::fs::write(&config, "network_name = \"home\"\n").unwrap();
        std::fs::write(dir.join("service.log"), "a\nb\nc\n").unwrap();
        let backend = Demo {
            dir: dir.clone(),
            config,
            node_id: None,
        };
        // 0 与超大值都必须被夹到合法范围（不 panic、不整读）。
        assert!(build(&backend, 0, 0).await.is_ok());
        assert!(build(&backend, usize::MAX, usize::MAX).await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backend_without_config_still_collects_events_and_reports() {
        let dir = scratch("noconfig");
        std::fs::create_dir_all(dir.join("observability")).unwrap();
        std::fs::write(dir.join("observability/events.jsonl"), "{\"seq\":1}\n").unwrap();
        struct Bare(PathBuf);
        impl DiagBackend for Bare {
            fn node_id(&self) -> Option<String> {
                None
            }
            fn network_name(&self) -> Option<String> {
                None
            }
            fn snapshots(
                &self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + '_>>
            {
                Box::pin(async { Vec::new() })
            }
            fn data_dir(&self) -> PathBuf {
                self.0.clone()
            }
            fn config_path(&self) -> Option<PathBuf> {
                None
            }
        }
        let (_, info) = build(&Bare(dir.clone()), 10, 10).await.unwrap();
        assert!(info.sections.iter().any(|s| s == "events.jsonl"));
        assert!(!info.sections.iter().any(|s| s == "config.node.toml"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redaction_policy_is_declared_in_manifest() {
        let manifest = DiagManifest::new(Some("aa".into()), Some("home".into()));
        let value = serde_json::to_value(&manifest).unwrap();
        let redaction = value["redaction"].as_array().unwrap();
        assert!(!redaction.is_empty(), "manifest 必须声明脱敏策略");
        assert_eq!(value["format"], "mobihop-diag/1");
    }

    /// 路径穿越：包内文件名由后端生成，不接受外部输入。
    #[test]
    fn tar_rejects_traversal_names() {
        let err = tar_bytes(&[DiagSection::new("../evil", b"x".to_vec())]).unwrap_err();
        assert!(err.to_string().contains("路径非法"), "{err}");
    }

    /// 验收口径「界面导出的包与 CLI 导出的内容一致」：两条路径的**文件节**
    /// 必须来自同一份实现，因此节名集合与脱敏结果逐字节相同。
    #[test]
    fn api_and_cli_share_one_file_collection_and_redaction() {
        let dir = scratch("parity");
        std::fs::create_dir_all(dir.join("observability")).unwrap();
        std::fs::create_dir_all(dir.join("doctor")).unwrap();
        std::fs::write(
            dir.join("observability/events.jsonl"),
            "{\"seq\":1,\"message\":\"peer up\"}\n",
        )
        .unwrap();
        std::fs::write(dir.join("doctor/a.json"), "{\"score\":88}").unwrap();
        let config = dir.join("mobihop.toml");
        std::fs::write(
            &config,
            "network_name = \"home\"\npsk = \"deadbeef\"\nmonitoring_token: abc123\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("service.log"),
            "boot\njoined mobihop://join/v1/AAA= ok\nAuthorization: Bearer tok-secret\n",
        )
        .unwrap();

        // CLI 走 `mhop_rpc::collect_files`（`mobihop-cli` 已改为直接调用它）。
        let cli_sections = collect_files(&dir, Some(&config), 100, 100).unwrap();
        // API 走同一个函数（`build_bundle_from_parts` 内部）。
        let (_, info) = build_bundle_from_parts(
            Some(BundleParts {
                data_dir: dir.clone(),
                config: Some(config.clone()),
                node_id: None,
                network: None,
                snapshots: Vec::new(),
            }),
            100,
            100,
        )
        .unwrap();

        for section in &cli_sections {
            assert!(
                info.sections.iter().any(|n| n == &section.name),
                "API 包缺少 CLI 的节 {}：{:?}",
                section.name,
                info.sections
            );
        }

        // 脱敏口径一致：PSK / token / 邀请 URI / Bearer 都不得出现。
        let config_section = cli_sections
            .iter()
            .find(|s| s.name == "config.node.toml")
            .unwrap();
        let text = String::from_utf8_lossy(&config_section.bytes);
        assert!(text.contains("network_name = \"home\""), "非秘密字段保留");
        assert!(!text.contains("deadbeef"), "PSK 必须脱敏");
        assert!(!text.contains("abc123"), "token 必须脱敏");

        let log = cli_sections
            .iter()
            .find(|s| s.name == "logs/service.log")
            .unwrap();
        let log_text = String::from_utf8_lossy(&log.bytes);
        assert!(!log_text.contains("AAA="), "邀请 URI 必须脱敏");
        assert!(!log_text.contains("tok-secret"), "Bearer 必须脱敏");

        // 包体同样不得含明文秘密（tar 未压缩，可直接搜字节）。
        let (bytes, _) = build_bundle_from_parts(
            Some(BundleParts {
                data_dir: dir.clone(),
                config: Some(config.clone()),
                node_id: None,
                network: None,
                snapshots: Vec::new(),
            }),
            100,
            100,
        )
        .unwrap();
        let raw = String::from_utf8_lossy(&bytes);
        for secret in ["deadbeef", "abc123", "AAA=", "tok-secret"] {
            assert!(!raw.contains(secret), "包体泄露 {secret}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 声明「不上传」：meta.json 必须显式写 `uploaded: false`。
    #[test]
    fn bundle_declares_that_nothing_was_uploaded() {
        let (bytes, _) = build_bundle_from_parts(None, 10, 10).unwrap();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("\"uploaded\": false"), "meta 必须声明未上传");
    }
}
