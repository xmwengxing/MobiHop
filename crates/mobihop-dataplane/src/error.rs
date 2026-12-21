//! 数据面错误类型。

/// 数据面统一错误。
#[derive(Debug, thiserror::Error)]
pub enum DataPlaneError {
    #[error("tun device: {0}")]
    Tun(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("platform configuration: {0}")]
    Platform(String),
    #[error("protocol: {0}")]
    Proto(String),
    #[error("crypto: {0}")]
    Crypto(#[from] mobihop_crypto::CryptoError),
    #[error("routing: {0}")]
    Routing(#[from] mobihop_routing::RoutingError),
    #[error("transport: {0}")]
    Transport(#[from] mobihop_transport::TransportError),
    #[error("wintun bootstrap: {0}")]
    Wintun(String),
}
