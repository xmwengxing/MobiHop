use std::path::PathBuf;

/// Phase 5 运行时错误。
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Plugin(#[from] mhop_plugin::PluginError),

    #[error("plugin {0} is not enabled")]
    NotEnabled(String),

    #[error("plugin {0} has not granted permission {1}")]
    PermissionDenied(String, String),

    #[error(
        "plugin {id} instance is stale: loaded version {loaded_version}, current version {current_version}"
    )]
    StaleInstance {
        id: String,
        loaded_version: String,
        current_version: String,
    },

    #[error("installed package integrity check failed: {0}")]
    Integrity(String),

    #[error("plugin {id} runtime is {actual}; this adapter requires {expected}")]
    WrongRuntime {
        id: String,
        actual: String,
        expected: String,
    },

    #[error("manifest is missing phase-5 runtime configuration: {0}")]
    Config(String),

    #[error("invalid entrypoint {0}")]
    Entrypoint(PathBuf),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("operation timed out")]
    Timeout,

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("external service returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },

    #[error("tool {0} is not exposed by this service")]
    ToolNotFound(String),

    #[error("native companion exited before responding")]
    ProcessExited,

    #[error("backend error: {0}")]
    Backend(String),
}
