//! Host 能力的统一错误类型。
//!
//! 与 `mhop-rpc` 的 `ApiError` 一一对应（Invalid→400、NotFound→404、Conflict→409、
//! Unauthorized→401/403、Exhausted→429、Unavailable→503），但本 crate 不依赖
//! 控制 API，方便插件宿主 / CLI 复用。

/// Host 层错误。
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("参数非法: {0}")]
    Invalid(String),
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("状态冲突: {0}")]
    Conflict(String),
    #[error("未授权: {0}")]
    Unauthorized(String),
    #[error("资源耗尽: {0}")]
    Exhausted(String),
    #[error("后端不可用: {0}")]
    Unavailable(String),
    #[error("内部错误: {0}")]
    Internal(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl HostError {
    /// 稳定的错误码（审计与前端分支用，不随文案变化）。
    pub fn code(&self) -> &'static str {
        match self {
            HostError::Invalid(_) => "invalid_argument",
            HostError::NotFound(_) => "not_found",
            HostError::Conflict(_) => "conflict",
            HostError::Unauthorized(_) => "permission_denied",
            HostError::Exhausted(_) => "resource_exhausted",
            HostError::Unavailable(_) => "unavailable",
            HostError::Internal(_) => "internal",
            HostError::Io(_) => "io",
        }
    }
}

impl From<serde_json::Error> for HostError {
    fn from(err: serde_json::Error) -> Self {
        HostError::Internal(format!("JSON 处理失败: {err}"))
    }
}

/// Host 层结果。
pub type HostResult<T> = Result<T, HostError>;

/// 当前墙钟毫秒（统一口径；测试可传入固定值，不依赖系统时钟）。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
