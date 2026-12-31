//! macOS 平台实现（Stage D）：CoreGraphics 采集 + CGEvent 输入。
//!
//! 与 Linux 后端同样的纪律：所有系统框架都通过 `libc::dlopen` 运行时按需加载，
//! 缺框架 / 缺权限时返回结构化错误而不是崩溃或假成功。

pub mod audio;
pub mod device_account;
pub mod encode;
pub mod input;
pub mod screen;
pub mod viewer;
pub mod vt_dec;
