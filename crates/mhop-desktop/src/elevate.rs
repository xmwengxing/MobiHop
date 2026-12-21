//! 独立提权进程。
//!
//! 桌面端本身**不以管理员身份运行**。只有两类动作需要更高权限：
//! 1. 系统服务未安装时，启动前台节点（创建 TUN 需要管理员）；
//! 2. 安装/卸载系统服务。
//!
//! 两者都通过 `ShellExecuteExW` 的 `runas` 动词启动**独立进程**：WebView 与
//! 普通托盘逻辑不进入高权限上下文。用户取消 UAC 时返回可读错误，不伪造成功。

use std::path::Path;

/// 以管理员身份启动一个独立进程。
///
/// - `wait = false`：只负责拉起（前台节点守护进程），立即返回；
/// - `wait = true`：等待进程结束，非 0 退出码视为失败（服务安装/卸载）。
///
/// 返回已等待进程的退出码；未等待时返回 `None`。
pub fn run_as_admin(exe: &Path, args: &[String], wait: bool) -> Result<Option<i32>, String> {
    if !exe.exists() {
        return Err(format!("找不到可执行文件：{}", exe.display()));
    }
    imp::run_as_admin(exe, args, wait)
}

/// 原生是/否确认框；非 Windows 直接返回 `true`（由调用方的终端确认兜底）。
pub fn confirm(title: &str, message: &str) -> bool {
    imp::confirm(title, message)
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_ICONWARNING, MB_YESNO, SW_HIDE,
    };

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Windows 命令行参数 quoting（CommandLineToArgvW 规则）。
    fn quote_arg(arg: &str) -> String {
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    if backslashes > 0 {
                        out.extend(std::iter::repeat_n('\\', backslashes));
                        backslashes = 0;
                    }
                    out.push(ch);
                }
            }
        }
        if backslashes > 0 {
            out.extend(std::iter::repeat_n('\\', backslashes * 2));
        }
        out.push('"');
        out
    }

    fn join_args(args: &[String]) -> String {
        args.iter()
            .map(|arg| quote_arg(arg))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// 当前进程是否已提升到 High IL（管理员）。读失败按“未提升”处理。
    fn is_elevated() -> bool {
        let mut token: HANDLE = ptr::null_mut();
        let opened = unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            )
        };
        if opened == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    /// 已提权时直接 CreateProcess：不经 ShellExecute/AppInfo，避免 Session 0
    /// 无交互桌面时“返回成功但进程没起来”。
    ///
    /// 后台启动（`wait == false`）时额外要求：
    /// - `DETACHED_PROCESS`：子进程不共享父进程控制台，父进程所在控制台关闭时不会收到
    ///   `CTRL_CLOSE_EVENT`（节点会把它当停机信号，表现为“切前台成功、进程随后消失”）；
    /// - `CREATE_BREAKAWAY_FROM_JOB`：父进程若在带 `KILL_ON_JOB_CLOSE` 的作业对象里
    ///   （Tauri/Explorer/远程执行环境常见），子进程显式 breakaway，不随父进程退出被杀。
    ///   父作业未放开 breakaway 时 CreateProcess 会失败，回退到不带该标志再试一次。
    fn spawn_direct(exe: &Path, args: &[String], wait: bool) -> Result<Option<i32>, String> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

        let build = |flags: u32| {
            let mut command = Command::new(exe);
            command.args(args).creation_flags(flags);
            command.spawn()
        };
        let spawned = if wait {
            build(CREATE_NO_WINDOW)
        } else {
            build(DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB).or_else(|_| build(DETACHED_PROCESS))
        };
        let mut child = spawned.map_err(|e| format!("启动前台节点失败：{e}"))?;
        if !wait {
            return Ok(None);
        }
        let status = child
            .wait()
            .map_err(|e| format!("等待前台节点结束失败：{e}"))?;
        if !status.success() {
            return Err(format!(
                "提权进程失败（退出码 {}）",
                status.code().unwrap_or(-1)
            ));
        }
        Ok(Some(status.code().unwrap_or(0)))
    }

    pub fn run_as_admin(exe: &Path, args: &[String], wait: bool) -> Result<Option<i32>, String> {
        // 已在管理员上下文（如调试器、提权终端、无 UAC 的 CI 主机）时不要再走
        // `runas`：Session 0 / 无交互桌面下 ShellExecute 只返回成功但不落地进程，
        // 表现为“切前台失败”。直接 CreateProcess 保持了当前令牌与桌面会话。
        if is_elevated() {
            return spawn_direct(exe, args, wait);
        }
        let verb = wide(OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let params = wide(OsStr::new(&join_args(args)));

        // ShellExecuteEx 文档要求调用方初始化 COM；工作线程可能尚未初始化。
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED as u32) };
        let com_ready = hr >= 0;

        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;

        let launched = unsafe { ShellExecuteExW(&mut info) };
        if launched == 0 {
            let code = unsafe { GetLastError() };
            if com_ready {
                unsafe { CoUninitialize() };
            }
            if code == ERROR_CANCELLED {
                return Err("已取消管理员授权，未启动提权后台进程".into());
            }
            return Err(format!("启动提权进程失败（Windows 错误 {code}）"));
        }

        let handle: HANDLE = info.hProcess;
        if handle.is_null() {
            if com_ready {
                unsafe { CoUninitialize() };
            }
            return Err("提权进程未返回句柄（未实际启动）".into());
        }
        if !wait {
            unsafe { CloseHandle(handle) };
            if com_ready {
                unsafe { CoUninitialize() };
            }
            return Ok(None);
        }

        let waited = unsafe { WaitForSingleObject(handle, INFINITE) };
        let mut exit_code: u32 = 1;
        let got_code = unsafe { GetExitCodeProcess(handle, &mut exit_code) } != 0;
        unsafe { CloseHandle(handle) };
        if com_ready {
            unsafe { CoUninitialize() };
        }
        if waited != 0 {
            return Err("等待提权进程结束失败".into());
        }
        if !got_code {
            return Err("无法读取提权进程退出码".into());
        }
        if exit_code != 0 {
            return Err(format!("提权进程失败（退出码 {exit_code}）"));
        }
        Ok(Some(exit_code as i32))
    }

    pub fn confirm(title: &str, message: &str) -> bool {
        let title = wide(OsStr::new(title));
        let message = wide(OsStr::new(message));
        let result = unsafe {
            MessageBoxW(
                ptr::null_mut(),
                message.as_ptr(),
                title.as_ptr(),
                MB_YESNO | MB_ICONWARNING,
            )
        };
        result == IDYES
    }

    #[cfg(test)]
    mod tests {
        use super::quote_arg;

        #[test]
        fn quotes_paths_with_spaces_and_quotes() {
            assert_eq!(
                quote_arg(r"C:\Program Files\MobiHop"),
                r#""C:\Program Files\MobiHop""#
            );
            assert_eq!(quote_arg("a\"b"), r#""a\"b""#);
            assert_eq!(quote_arg("trailing\\"), r#""trailing\\""#);
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::imp::{osascript_script, shell_quote};

    #[test]
    fn posix_single_quote_handles_spaces_and_quotes() {
        assert_eq!(
            shell_quote("/Library/Application Support/MobiHop/node.toml"),
            "'/Library/Application Support/MobiHop/node.toml'"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("$HOME `id`"), "'$HOME `id`'");
    }

    #[test]
    fn osascript_script_waits_or_backgrounds() {
        let exe = std::path::Path::new("/Applications/MobiHop.app/Contents/MacOS/mobihop");
        let args = vec![
            "service".to_string(),
            "install".to_string(),
            "--config".to_string(),
            "/Library/Application Support/MobiHop/node.toml".to_string(),
        ];
        let wait = osascript_script(exe, &args, true);
        assert!(wait.starts_with("do shell script \""));
        assert!(wait.ends_with("\" with administrator privileges"));
        assert!(!wait.contains("nohup"));
        assert!(wait.contains("'/Library/Application Support/MobiHop/node.toml'"));

        let bg_args = vec![
            "up".to_string(),
            "--config".to_string(),
            "/Library/Application Support/MobiHop/node.toml".to_string(),
        ];
        let bg = osascript_script(exe, &bg_args, false);
        assert!(bg.contains("nohup '/Applications/MobiHop.app/Contents/MacOS/mobihop'"));
        assert!(bg.contains("</dev/null &"));
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;
    use std::process::Command;

    fn is_root() -> bool {
        // 安全地读取 euid：`id -u` 在桌面 Linux 上始终可用。
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|text| text.trim() == "0")
            .unwrap_or(false)
    }

    #[cfg(target_os = "macos")]
    pub fn run_as_admin(exe: &Path, args: &[String], wait: bool) -> Result<Option<i32>, String> {
        if is_root() {
            let mut command = Command::new(exe);
            command.args(args);
            if wait {
                let status = command
                    .status()
                    .map_err(|e| format!("启动提权进程失败：{e}"))?;
                if !status.success() {
                    return Err(format!("提权进程失败（{status}）"));
                }
                return Ok(status.code());
            }
            command
                .spawn()
                .map_err(|e| format!("启动提权进程失败：{e}"))?;
            return Ok(None);
        }
        // macOS 没有 pkexec：经 osascript 的 `do shell script ... with administrator
        // privileges` 弹出系统授权框，由系统以 root 身份执行同一条命令。
        let script = osascript_script(exe, args, wait);
        let output = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("启动 osascript 失败：{e}"))?;
        if output.status.success() {
            return Ok(wait.then_some(0));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128")
            || stderr.contains("User canceled")
            || stderr.contains("User cancelled")
        {
            Err("已取消管理员授权，未启动提权后台进程".into())
        } else if stderr.trim().is_empty() {
            Err(format!("提权执行失败（退出码 {:?}）", output.status.code()))
        } else {
            Err(format!("提权执行失败：{}", stderr.trim()))
        }
    }

    /// POSIX 单引号转义：作为 `/bin/sh` 的一个参数原样传递。
    #[cfg(target_os = "macos")]
    pub(super) fn shell_quote(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    #[cfg(target_os = "macos")]
    fn shell_command(exe: &Path, args: &[String]) -> String {
        let mut parts = vec![shell_quote(&exe.display().to_string())];
        parts.extend(args.iter().map(|arg| shell_quote(arg)));
        parts.join(" ")
    }

    #[cfg(target_os = "macos")]
    fn applescript_escape(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"")
    }

    /// `osascript -e` 脚本：`wait=false` 时把命令放后台并立即返回（前台节点不随
    /// 桌面端退出）；`wait=true` 时等待命令结束。
    #[cfg(target_os = "macos")]
    pub(super) fn osascript_script(exe: &Path, args: &[String], wait: bool) -> String {
        let line = shell_command(exe, args);
        let body = if wait {
            line
        } else {
            format!("nohup {line} >/dev/null 2>&1 </dev/null &")
        };
        format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&body)
        )
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    pub fn run_as_admin(exe: &Path, args: &[String], wait: bool) -> Result<Option<i32>, String> {
        let mut command = if is_root() {
            Command::new(exe)
        } else {
            let mut command = Command::new("pkexec");
            command.arg(exe);
            command
        };
        command.args(args);
        if wait {
            let status = command
                .status()
                .map_err(|e| format!("启动提权进程失败：{e}"))?;
            if !status.success() {
                return Err(format!("提权进程失败（{status}）"));
            }
            Ok(status.code())
        } else {
            command
                .spawn()
                .map_err(|e| format!("启动提权进程失败：{e}"))?;
            Ok(None)
        }
    }

    /// Linux：优先用桌面环境自带的 zenity / kdialog；macOS 用 osascript。
    ///
    /// 找不到图形确认工具时保留原来的放行行为（否则托盘会像「点了没反应」），
    /// 但正常桌面环境下卸载服务会得到一次独立确认。
    pub fn confirm(title: &str, message: &str) -> bool {
        #[cfg(target_os = "macos")]
        {
            let escape = |value: &str| value.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                "display dialog \"{}\" with title \"{}\" buttons {{\"取消\", \"继续\"}} default button \"取消\" with icon caution",
                escape(message),
                escape(title)
            );
            // osascript 只要脚本没抛错就返回 0，点「取消」也会成功退出并输出按钮文本，
            // 所以必须看 stdout 里是否真的是「继续」。
            if let Ok(out) = Command::new("osascript").args(["-e", &script]).output() {
                return out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains("继续");
            }
            return true;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let attempts: [(&str, Vec<&str>); 2] = [
                (
                    "zenity",
                    vec!["--question", "--title", title, "--text", message],
                ),
                ("kdialog", vec!["--warningyesno", message, "--title", title]),
            ];
            for (program, args) in attempts {
                match Command::new(program).args(args).status() {
                    Ok(status) => return status.success(),
                    Err(_) => continue,
                }
            }
            tracing::warn!("未找到 zenity/kdialog，后台服务卸载未弹出图形确认");
            true
        }
    }
}
