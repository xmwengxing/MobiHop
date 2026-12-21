//! 迭代 1：本地节点运行状态、系统路径与服务控制契约。
//!
//! 安全边界：
//! - 只返回路径与状态，不返回 Token、PSK、私钥或服务凭据；
//! - 所有写操作必须显式确认，并由节点侧审计；
//! - “停止”暂停业务流量但保留控制 API，确保还能从同一界面“启动”；
//! - “重启”重新加载磁盘配置，控制台会短暂断开。

use serde::{Deserialize, Serialize};

/// 节点运行控制动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeAction {
    Start,
    Stop,
    Restart,
}

/// `POST /api/v1/node/runtime` 请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRuntimeRequest {
    pub action: RuntimeAction,
    /// 必须显式确认；`false` / 缺省会被拒绝。
    #[serde(default)]
    pub confirm: bool,
}

/// 节点运行状态。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeRuntimeStatus {
    /// 业务流量是否启用。`false` 表示已暂停，控制 API 仍在线。
    pub enabled: bool,
    /// `running` / `paused` / `restarting`。
    pub state: String,
    /// 是否支持从控制台重启。
    pub supports_restart: bool,
    /// 面向用户的补充说明；不包含秘密。
    pub detail: Option<String>,
}

impl NodeRuntimeStatus {
    pub fn running(supports_restart: bool) -> Self {
        Self {
            enabled: true,
            state: "running".into(),
            supports_restart,
            detail: None,
        }
    }

    pub fn paused(supports_restart: bool) -> Self {
        Self {
            enabled: false,
            state: "paused".into(),
            supports_restart,
            detail: Some("业务流量已暂停；控制 API 保持在线，可从本页重新启动。".into()),
        }
    }

    pub fn restarting() -> Self {
        Self {
            enabled: false,
            state: "restarting".into(),
            supports_restart: true,
            detail: Some("节点正在重启并重新加载磁盘配置；控制台会短暂断开。".into()),
        }
    }
}

/// 系统服务状态（不包含服务凭据）。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    /// 当前平台是否实现了服务管理。
    pub supported: bool,
    /// 系统服务是否已安装。
    pub installed: bool,
    /// 系统服务是否正在运行。
    pub running: bool,
    /// `service` / `foreground` / `unknown`。
    pub mode: String,
    /// 服务名（Windows SCM / systemd unit）。
    pub name: String,
    /// 是否开机自启。
    pub auto_start: bool,
    /// 查询失败或平台限制说明；不包含秘密。
    pub detail: Option<String>,
}

impl ServiceStatus {
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            supported: false,
            installed: false,
            running: false,
            mode: "unknown".into(),
            name: "MobiHop".into(),
            auto_start: false,
            detail: Some(detail.into()),
        }
    }
}

/// 系统页所需的安全信息。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub version: String,
    /// 当前加载的配置文件路径；未通过 CLI/service 启动时可能为 `null`。
    pub config_path: Option<String>,
    /// 数据目录（密钥 / descriptor-seq / 审计所在目录）。
    pub data_dir: Option<String>,
    /// 控制 API Token 文件路径（只返回路径，绝不返回值）。
    pub token_path: Option<String>,
    /// 服务日志路径；只有文件存在时才返回。
    pub log_path: Option<String>,
    /// 当前运行状态。
    pub runtime: NodeRuntimeStatus,
    /// 系统服务状态。
    pub service: ServiceStatus,
}

/// 服务控制动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
}

/// `POST /api/v1/system/service` 请求体。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceActionRequest {
    pub action: ServiceAction,
    #[serde(default)]
    pub confirm: bool,
}

/// 服务控制结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceActionResult {
    pub accepted: bool,
    pub message: String,
    pub state: ServiceStatus,
}

/// 系统控制错误；HTTP 层据此映射状态码。
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Internal(String),
}

/// 节点侧实现：运行时、路径与服务管理。
///
/// 所有方法都可能做阻塞文件/进程操作，HTTP 层对耗时操作使用 `spawn_blocking`；
/// `runtime_action` 本身只做内存开关和异步重启调度，必须快速返回。
pub trait NodeSystemControl: Send + Sync {
    /// 当前运行状态。
    fn runtime_status(&self) -> NodeRuntimeStatus;
    /// 启动 / 暂停业务流量，或重启并重载配置。
    fn runtime_action(&self, action: RuntimeAction) -> Result<NodeRuntimeStatus, SystemError>;
    /// 系统页安全信息（路径、版本、服务状态）。
    fn system_info(&self) -> Result<SystemInfo, SystemError>;
    /// 安装 / 卸载 / 启停系统服务。
    fn service_action(&self, action: ServiceAction) -> Result<ServiceActionResult, SystemError>;
    /// 请求整个节点进程优雅退出。
    ///
    /// 仅由本机桌面端在「前台节点」所有权下调用；系统服务模式不得通过它停服。
    /// 实现方必须先让 HTTP 响应写完，再触发停机。
    fn shutdown(&self) -> Result<(), SystemError> {
        Err(SystemError::Unsupported(
            "当前节点未提供进程退出控制".into(),
        ))
    }
    /// 读取服务日志尾部（默认不可用；实现方必须保证内容已脱敏）。
    fn log_tail(&self, _limit: usize) -> Result<crate::logs::LogTail, SystemError> {
        Err(SystemError::Unsupported(
            "当前节点未提供日志内容读取".into(),
        ))
    }
    /// 当前日志级别与是否可在运行时切换。
    fn log_level(&self) -> crate::logs::LogLevelView {
        crate::logs::level_view()
    }
    /// 运行时切换日志级别；未装配重载句柄时必须返回不可用。
    fn set_log_level(&self, level: &str) -> Result<crate::logs::LogLevelView, SystemError> {
        if !crate::logs::available() {
            return Err(SystemError::Unsupported(
                "当前进程未装配 tracing 重载句柄，日志级别不可切换".into(),
            ));
        }
        crate::logs::set_level(level).map_err(SystemError::Internal)
    }
}
