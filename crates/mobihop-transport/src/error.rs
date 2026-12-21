//! 传输层错误。

/// 传输层错误。
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// 链路已关闭（对端 inbox 释放或 socket 关闭）。
    #[error("link closed")]
    Closed,
    /// 底层 I/O 错误。
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// 帧超过上限。
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    /// 畸形线速帧头部。
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
}
