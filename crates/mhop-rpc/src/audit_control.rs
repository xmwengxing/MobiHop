//! Phase 4：审计哈希链校验与签名导出控制契约。
//!
//! 签名导出需要节点的身份私钥（只存在于节点进程），控制 API 不反向依赖节点 crate，
//! 因此由节点注入实现。

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// 签名后的审计导出包：审计 JSONL 原文 + 旁路签名清单。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditExportBundle {
    /// 建议的下载文件名（不含路径）。
    pub filename: String,
    /// 审计日志 JSONL 原文。
    pub audit_log: String,
    /// `audit_export::ExportManifest` 序列化后的清单。
    pub manifest: serde_json::Value,
}

#[async_trait]
pub trait AuditExportControl: Send + Sync {
    /// 校验哈希链后签名导出；链不完整或日志为空时必须报错拒绝导出。
    async fn export_signed(&self) -> Result<AuditExportBundle, String>;
}
