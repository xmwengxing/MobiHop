//! P1-3：诊断包导出的节点侧后端（`POST /api/v1/diag/export`）。
//!
//! 与 CLI（`mobihop diag export`）的关系：
//! - **文件节完全共用** `mhop_rpc::collect_files`（事件 / 体检报告 / 配置 / service.log）；
//! - **快照节取自同一份状态**：CLI 走本地 RPC 管道拿 `Status/Peers/Routes/Paths`，
//!   这里在进程内直接调 `RpcState` 的同名方法 —— 同源数据，不另造视图。
//!
//! 纪律：**不上传任何端点**；包在本机内存生成后直接回给浏览器，节点上不落盘。

use std::path::PathBuf;
use std::sync::Arc;

use mhop_rpc::diag::DiagSection;
use mhop_rpc::diag_export::DiagBackend;

use crate::rpc::{RpcResponse, RpcState};

/// 节点侧诊断后端。
pub struct NodeDiagBackend {
    state: Arc<RpcState>,
    data_dir: PathBuf,
    config_path: Option<PathBuf>,
}

impl NodeDiagBackend {
    pub fn new(state: Arc<RpcState>, data_dir: PathBuf, config_path: Option<PathBuf>) -> Self {
        Self {
            state,
            data_dir,
            config_path,
        }
    }
}

impl DiagBackend for NodeDiagBackend {
    fn node_id(&self) -> Option<String> {
        Some(self.state.node_id.to_string())
    }

    fn network_name(&self) -> Option<String> {
        Some(self.state.current_network_name())
    }

    fn snapshots(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<DiagSection>> + Send + '_>> {
        Box::pin(async move {
            let mut sections = Vec::new();
            // 与 CLI 的 `collect_rpc` 同一组节名与顺序；取不到就跳过该节，不伪造内容。
            let status = self.state.status().await;
            if let RpcResponse::Status(v) = &status {
                if let Ok(section) = DiagSection::json("status.json", &**v) {
                    sections.push(section);
                }
            }
            if let RpcResponse::Peers(v) = self.state.peers().await {
                if let Ok(section) = DiagSection::json("peers.json", &v) {
                    sections.push(section);
                }
            }
            if let RpcResponse::Routes(v) = self.state.routes() {
                if let Ok(section) = DiagSection::json("routes.json", &v) {
                    sections.push(section);
                }
            }
            if let RpcResponse::Paths(v) = self.state.paths() {
                if let Ok(section) = DiagSection::json("paths.json", &v) {
                    sections.push(section);
                }
            }
            sections
        })
    }

    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    fn config_path(&self) -> Option<PathBuf> {
        self.config_path.clone()
    }
}
