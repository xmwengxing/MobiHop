//! Linux 平台实现（RD4）：X11 采集 + XTest 输入 + 系统 GStreamer H.264 编码。
//!
//! 所有 X11 / XRandR / XTest 共享库均通过 `dlopen` 运行时按需加载，不引入编译期 C 头文件依赖，
//! 也不把任何 Linux 专属依赖带入 Windows 包。

pub mod audio;
pub mod dec;
pub mod device_account;
pub mod encode;
pub mod gtk_ui;
pub mod input;
pub mod viewer;
pub mod x11;
