//! 跨组件共享的平台路径约定（macOS 安装形态 + Linux deb 安装形态）。
//!
//! 单一真源：`mobihop-node`、`mobihop-cli` 与 `mhop-desktop` 都依赖 `mhop-rpc`，
//! 安装器（`tools/build-macos.sh` / `tools/build-linux.sh`）、LaunchDaemon plist、
//! systemd 单元、桌面端默认路径与内置插件定位都从这里取值，避免多处字面量各自漂移。

/// Linux deb 安装形态的系统配置目录。
pub const LINUX_CONFIG_DIR: &str = "/etc/mobihop";

/// Linux 系统配置文件（升级保留，缺失时由 postinst 写入默认）。
pub const LINUX_CONFIG_PATH: &str = "/etc/mobihop/node.toml";

/// Linux 服务数据目录（密钥 / Token / 插件数据；0755，root 服务可读写）。
pub const LINUX_DATA_DIR: &str = "/var/lib/mobihop";

/// Linux 服务日志目录（systemd 单元把 stdout/stderr append 到这里）。
pub const LINUX_LOG_DIR: &str = "/var/log/mobihop";

/// Linux systemd 单元名。
pub const LINUX_SERVICE_UNIT: &str = "mobihop.service";

/// Linux systemd 单元安装路径（deb 的 `/lib/systemd/system`）。
pub const LINUX_SYSTEMD_UNIT_PATH: &str = "/lib/systemd/system/mobihop.service";

/// macOS 后台服务（LaunchDaemon）标识，与 `.app` 的 `CFBundleIdentifier` 同前缀。
pub const MACOS_LAUNCHD_LABEL: &str = "dev.mobihop.node";

/// macOS LaunchDaemon plist 安装路径（系统级，root 所有）。
pub const MACOS_LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/dev.mobihop.node.plist";

/// macOS 系统配置目录。
pub const MACOS_CONFIG_DIR: &str = "/Library/Application Support/MobiHop";

/// macOS 系统配置文件（升级保留，缺失时由安装器写入默认）。
pub const MACOS_CONFIG_PATH: &str = "/Library/Application Support/MobiHop/node.toml";

/// macOS 服务数据目录（密钥 / Token / 插件数据，root 服务可读写）。
pub const MACOS_DATA_DIR: &str = "/Library/Application Support/MobiHop/data";

/// macOS 服务与桌面端日志目录。
pub const MACOS_LOG_DIR: &str = "/Library/Logs/MobiHop";
