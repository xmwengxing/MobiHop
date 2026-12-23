//! RD18：把 Companion 从 session 0（服务）重新拉进**交互式用户会话**。
//!
//! 背景：MobiHop 以系统服务（SYSTEM / session 0）运行时，插件 Companion 会被拉在
//! session 0 里，而 DXGI Desktop Duplication 在 session 0 **无法采集桌面**
//! （`not_interactive_session`）。用户从插件面板点「开启本机被控」就会直接失败。
//!
//! 做法：枚举会话 → 找一个 `WTSActive` 且有用户名的会话 → `WTSQueryUserToken` 取令牌
//! → `DuplicateTokenEx` 成主令牌 → `CreateProcessAsUserW` 以 `winsta0\default` 桌面
//! 重新拉起**自己**，父子之间用匿名管道转发 stdin/stdout，父进程等子进程退出后
//! 以同样的退出码结束。对宿主而言 stdio JSON-RPC 语义完全不变。
//!
//! 失败时**不静默**：返回错误，由调用方记录（`session::record_relaunch_failure`），
//! 随后 `desktop_host_start` 会带 `not_interactive_session` 明确失败，
//! 绝不出现「进程起来了但采集不可用」的半死不活状态。

use std::ffi::c_void;
use std::io::{Read, Write};
use std::ptr::null_mut;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenUIAccess,
    TOKEN_ALL_ACCESS,
};
use windows::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSION_INFOW,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

/// 当前进程是否在 session 0（服务会话）。
pub fn is_session_zero() -> bool {
    crate::win::dxgi::is_session_zero()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 会话选择（纯逻辑，便于单测）：优先物理控制台会话（winsta 名为 `Console`），
/// 其次任意 `WTSActive` 且令牌可取的会话。
///
/// 真机教训：枚举顺序选到 session 1（另一个仍 Active 的会话）时，
/// DXGI 采集与 SendInput 都落在那个会话的桌面里，用户在控制台会话（session 2）
/// 前操作完全看不到反应、远程画面也只剩保活帧。
fn pick_interactive_session(candidates: &[(u32, String, bool)]) -> Option<u32> {
    // 第一遍：Console 会话（物理显示器前的主登录会话）。
    for (id, name, token_ok) in candidates {
        if *token_ok && name.eq_ignore_ascii_case("Console") {
            return Some(*id);
        }
    }
    // 第二遍：任意 Active 且令牌可取的会话。
    candidates
        .iter()
        .find(|(_, _, token_ok)| *token_ok)
        .map(|(id, _, _)| *id)
}

/// 找一个可用的交互会话 ID：`WTSActive` 且 `WTSQueryUserToken`，能成功（有已登录用户）。
/// 选择策略见 `pick_interactive_session`：优先 Console 会话。
fn find_interactive_session() -> Option<u32> {
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = null_mut();
        let mut count: u32 = 0;
        if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
            .is_err()
        {
            return None;
        }
        if info.is_null() || count == 0 {
            if !info.is_null() {
                WTSFreeMemory(info as *mut c_void);
            }
            return None;
        }
        let sessions = std::slice::from_raw_parts(info, count as usize);
        let mut candidates: Vec<(u32, String, bool)> = Vec::with_capacity(sessions.len());
        for s in sessions {
            if s.State != WTSActive {
                continue;
            }
            // 令牌取得到才算真的登录了（console 锁屏界面取不到）。
            let mut token = HANDLE::default();
            let token_ok = WTSQueryUserToken(s.SessionId, &mut token).is_ok();
            if token_ok {
                let _ = CloseHandle(token);
            }
            let name = if s.pWinStationName.is_null() {
                String::new()
            } else {
                s.pWinStationName.to_string().unwrap_or_default()
            };
            candidates.push((s.SessionId, name, token_ok));
        }
        WTSFreeMemory(info as *mut c_void);
        pick_interactive_session(&candidates)
    }
}

/// 把当前进程显式绑到交互窗口站 `WinSta0` 与 `Default` 桌面（RD21.11）。
///
/// 背景：从 session 0 服务经 `CreateProcessAsUserW` 拉起的子进程，其进程窗口站
/// 可能不是会话的 `WinSta0`（真机证据：SendInput 返回成功却落不到用户看的桌面，
/// 画面纹丝不动）。在子进程入口主动 `SetProcessWindowStation` + `SetThreadDesktop`
/// 后，新建的 tokio 工作线程继承同一窗口站，注入才落到可见桌面。
/// 只应在非 session 0（已重拉起的自己）时调用；失败返回 Err 由调用方留痕，不中断主流程。
pub fn attach_to_interactive_desktop() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::StationsAndDesktops::{
        OpenDesktopW, OpenWindowStationW, SetProcessWindowStation, SetThreadDesktop,
    };
    // WINSTA_ALL_ACCESS / DESKTOP_ALL_ACCESS 在 windows 0.101 未导出为常量名，用字面值。
    const WINSTA_ALL_ACCESS: u32 = 0x37F;
    const DESKTOP_ALL_ACCESS: u32 = 0x1FF;
    unsafe {
        let station_name: Vec<u16> = "WinSta0".encode_utf16().chain(std::iter::once(0)).collect();
        let station = OpenWindowStationW(PCWSTR(station_name.as_ptr()), false, WINSTA_ALL_ACCESS)
            .map_err(|e| format!("OpenWindowStationW(WinSta0) 失败：{e}"))?;
        SetProcessWindowStation(station)
            .map_err(|e| format!("SetProcessWindowStation 失败：{e}"))?;
        let desktop_name: Vec<u16> = "Default".encode_utf16().chain(std::iter::once(0)).collect();
        let desktop = OpenDesktopW(
            PCWSTR(desktop_name.as_ptr()),
            windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ALL_ACCESS,
        )
        .map_err(|e| format!("OpenDesktopW(Default) 失败：{e}"))?;
        SetThreadDesktop(desktop).map_err(|e| format!("SetThreadDesktop 失败：{e}"))?;
        Ok(())
    }
}

/// 把令牌的全部组置为启用（清 USE_FOR_DENY_ONLY）。见 relaunch 处注释。
fn enable_all_token_groups(token: HANDLE) -> Result<(), String> {
    use windows::Win32::Security::{
        AdjustTokenGroups, GetTokenInformation, TokenGroups, SID_AND_ATTRIBUTES, TOKEN_GROUPS,
    };
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenGroups, None, 0, &mut needed);
        if needed == 0 {
            return Ok(());
        }
        // P1-16：用 8 字节对齐的 u64 缓冲区承载 TOKEN_GROUPS，避免 Vec<u8> 1 字节对齐强转 UB；
        // 并对 GroupCount / 偏移做显式边界校验，杜绝 32 位越界。
        let needed = needed as usize;
        if needed < 8 {
            return Ok(());
        }
        let mut buf = vec![0u64; needed.div_ceil(8)];
        let buf_ptr = buf.as_mut_ptr() as *mut core::ffi::c_void;
        let mut out_needed = needed as u32;
        GetTokenInformation(
            token,
            TokenGroups,
            Some(buf_ptr),
            needed as u32,
            &mut out_needed,
        )
        .map_err(|e| format!("GetTokenInformation(TokenGroups) 失败：{e}"))?;
        let base = buf.as_mut_ptr() as *mut u8;
        let count = std::ptr::read_unaligned(base as *const u32) as usize;
        let groups_offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        let max_groups =
            (needed.saturating_sub(groups_offset)) / std::mem::size_of::<SID_AND_ATTRIBUTES>();
        if count > max_groups {
            return Err("GetTokenInformation(TokenGroups) 返回的组数越界".into());
        }
        let groups = std::slice::from_raw_parts_mut(
            base.add(groups_offset) as *mut SID_AND_ATTRIBUTES,
            count,
        );
        for g in groups.iter_mut() {
            g.Attributes = (g.Attributes | 0x4) & !0x10;
        }
        AdjustTokenGroups(
            token,
            false,
            Some(&*(base as *const TOKEN_GROUPS)),
            needed as u32,
            None,
            None,
        )
        .map_err(|e| format!("AdjustTokenGroups(全启用) 失败：{e}"))?;
        Ok(())
    }
}

/// Phase 3：为 SYSTEM 服务令牌启用规范的 UIAccess 属性（替代旧的高完整性链接令牌暴力提权）。
/// 需要调用方具备 SeTcbPrivilege（服务会话下的 SYSTEM 令牌默认具备）；失败时调用方回退普通令牌。
fn enable_ui_access_token(primary: HANDLE) -> Result<(), String> {
    let value: u32 = 1;
    unsafe {
        SetTokenInformation(
            primary,
            TokenUIAccess,
            &value as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    }
    .map_err(|e| format!("SetTokenInformation(TokenUIAccess) 失败：{e}"))
}

fn set_ui_access_flag(primary: HANDLE, enabled: bool) {
    let value: u32 = u32::from(enabled);
    let _ = unsafe {
        SetTokenInformation(
            primary,
            TokenUIAccess,
            &value as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
}

/// UIAccess 镜像必须位于受信任的 Program Files 目录；其他路径不尝试设置该令牌属性。
fn exe_in_program_files(exe: &std::path::Path) -> bool {
    let exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(root) = std::env::var(var) {
            let root = std::path::PathBuf::from(root);
            let root = std::fs::canonicalize(&root).unwrap_or(root);
            if exe.starts_with(&root) {
                return true;
            }
        }
    }
    false
}

/// 把自己重新拉进交互会话；成功时**本函数不返回**（等子进程结束后以它的退出码退出）。
pub fn relaunch_in_interactive_session() -> Result<(), String> {
    let session = find_interactive_session().ok_or_else(|| {
        "没有找到已登录的交互会话（全部会话都不是 WTSActive 或无用户）".to_string()
    })?;

    unsafe {
        let mut user_token = HANDLE::default();
        WTSQueryUserToken(session, &mut user_token).map_err(|e| {
            format!("WTSQueryUserToken(session={session}) 失败：{e}（需要 SYSTEM/SeTcbPrivilege）")
        })?;

        let mut primary = HANDLE::default();
        let dup = DuplicateTokenEx(
            user_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        );
        let _ = CloseHandle(user_token);
        dup.map_err(|e| format!("DuplicateTokenEx 失败：{e}"))?;

        // RD21.12：WTSQueryUserToken 来的令牌有组处于 deny-only（如登录会话 SID），
        // 带着它拉起的子进程会被交互桌面拒之门外（SetCursorPos/AttachThreadInput
        // ACCESS_DENIED、SendInput 假成功）。复制后把全部分组启用。失败只留痕不中断拉起。
        if let Err(e) = enable_all_token_groups(primary) {
            eprintln!("[rd] 启用令牌全部分组失败（注入可能被拒）：{e}");
        }

        let exe = std::env::current_exe().map_err(|e| format!("current_exe 失败：{e}"))?;
        // Phase 3：仅当程序位于受信任 Program Files 目录时尝试设置 UIAccess（可穿透 UAC/任务管理器窗口）；
        // 失败不阻断启动，降级为普通交互令牌（绝不把普通用户强行提升完整性）。
        let mut ui_access = false;
        if exe_in_program_files(&exe) {
            match enable_ui_access_token(primary) {
                Ok(()) => ui_access = true,
                Err(e) => eprintln!("[rd] 未启用 UIAccess（将降级为普通令牌）：{e}"),
            }
        }

        // 匿名管道：父写 → 子 stdin；子 stdout → 父 stdout；子 stderr → 父 stderr（独立管道！
        // RD21.14：旧实现把 stderr 与 stdout 合并进同一管道直通父 stdout，任何子进程
        // stderr（含 panic）都会污染 JSON-RPC 流。现分离：stderr 只进服务日志）。
        let (mut child_in_read, mut child_in_write) = (HANDLE::default(), HANDLE::default());
        let (mut child_out_read, mut child_out_write) = (HANDLE::default(), HANDLE::default());
        let (mut child_err_read, mut child_err_write) = (HANDLE::default(), HANDLE::default());
        CreatePipe(&mut child_in_read, &mut child_in_write, None, 0)
            .map_err(|e| format!("CreatePipe(stdin) 失败：{e}"))?;
        CreatePipe(&mut child_out_read, &mut child_out_write, None, 0)
            .map_err(|e| format!("CreatePipe(stdout) 失败：{e}"))?;
        CreatePipe(&mut child_err_read, &mut child_err_write, None, 0)
            .map_err(|e| format!("CreatePipe(stderr) 失败：{e}"))?;

        // 只有子进程那一端可继承。
        let _ = SetHandleInformation(child_in_read, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT);
        let _ = SetHandleInformation(child_out_write, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT);
        let _ = SetHandleInformation(child_err_write, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT);
        let _ = SetHandleInformation(
            child_in_write,
            HANDLE_FLAG_INHERIT.0,
            windows::Win32::Foundation::HANDLE_FLAGS(0),
        );
        let _ = SetHandleInformation(
            child_out_read,
            HANDLE_FLAG_INHERIT.0,
            windows::Win32::Foundation::HANDLE_FLAGS(0),
        );

        let exe_w = wide(&exe.to_string_lossy());
        let mut cmdline = wide(&format!("\"{}\"", exe.to_string_lossy()));

        let desktop = wide("winsta0\\default");
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_ptr() as *mut u16),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: child_in_read,
            hStdOutput: child_out_write,
            hStdError: child_err_write,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let mut env_block: *mut core::ffi::c_void = null_mut();
        let env_ok = CreateEnvironmentBlock(&mut env_block, Some(primary), false).is_ok()
            && !env_block.is_null();
        if !env_ok {
            env_block = null_mut();
        }
        let env_arg = if env_ok {
            Some(env_block as *const _)
        } else {
            None
        };
        let creation_flags = if env_ok {
            CREATE_UNICODE_ENVIRONMENT
        } else {
            windows::Win32::System::Threading::CREATE_NO_WINDOW
        };

        let mut created = CreateProcessAsUserW(
            Some(primary),
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            true,
            creation_flags,
            env_arg,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        if created.is_err() && ui_access {
            // UIAccess 令牌对镜像签名/路径有额外要求；创建失败时取消该属性并重试一次普通令牌。
            eprintln!(
                "[rd] UIAccess 令牌启动被拒，回退普通交互令牌重试：{}",
                created.err().map(|e| e.to_string()).unwrap_or_default()
            );
            set_ui_access_flag(primary, false);
            cmdline = wide(&format!("\"{}\"", exe.to_string_lossy()));
            pi = PROCESS_INFORMATION::default();
            created = CreateProcessAsUserW(
                Some(primary),
                PCWSTR(exe_w.as_ptr()),
                Some(PWSTR(cmdline.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_UNICODE_ENVIRONMENT,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            );
        }
        if env_ok {
            let _ = DestroyEnvironmentBlock(env_block);
        }
        let _ = CloseHandle(primary);
        let _ = CloseHandle(child_in_read);
        let _ = CloseHandle(child_out_write);
        let _ = CloseHandle(child_err_write);
        if let Err(e) = created {
            // 失败路径同样要释放其余管道端，避免句柄泄漏。
            let _ = CloseHandle(child_in_write);
            let _ = CloseHandle(child_out_read);
            let _ = CloseHandle(child_err_read);
            return Err(format!(
                "CreateProcessAsUserW 失败：{e}（常见原因：插件包目录 ACL 不允许交互用户读取/执行）"
            ));
        }

        // P1-16：父进程标准句柄通过 DuplicateHandle 复制后再包装成 File，
        // 绝不对 GetStdHandle 返回的借来句柄调用 from_raw_handle（drop 会误关父进程 stdout/stdin）。
        fn dup_std(h: HANDLE) -> Option<HANDLE> {
            if h.is_invalid() || h.0.is_null() {
                return None;
            }
            let mut dup = HANDLE::default();
            let ok = unsafe {
                windows::Win32::Foundation::DuplicateHandle(
                    windows::Win32::System::Threading::GetCurrentProcess(),
                    h,
                    windows::Win32::System::Threading::GetCurrentProcess(),
                    &mut dup,
                    0,
                    false,
                    windows::Win32::Foundation::DUPLICATE_SAME_ACCESS,
                )
            }
            .is_ok();
            ok.then_some(dup)
        }

        // 父 → 子 stdin。
        let mut stdin_pipe = std::fs::File::from_raw_handle(child_in_write.0);
        if let Some(dup) = dup_std(GetStdHandle(STD_INPUT_HANDLE).unwrap_or_default()) {
            let mut parent_in = std::fs::File::from_raw_handle(dup.0);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match parent_in.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stdin_pipe
                                .write_all(&buf[..n])
                                .and_then(|_| stdin_pipe.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // 子 stderr → 父 stderr（独立线程，与 JSON-RPC 流完全分离，见上）。
        let mut child_err = std::fs::File::from_raw_handle(child_err_read.0);
        if let Some(dup) = dup_std(GetStdHandle(STD_ERROR_HANDLE).unwrap_or_default()) {
            let mut parent_err = std::fs::File::from_raw_handle(dup.0);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match child_err.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if parent_err.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // 子 stdout → 父 stdout。
        let mut child_out = std::fs::File::from_raw_handle(child_out_read.0);
        if let Some(dup) = dup_std(GetStdHandle(STD_OUTPUT_HANDLE).unwrap_or_default()) {
            let mut parent_out = std::fs::File::from_raw_handle(dup.0);
            let pump = std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match child_out.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if parent_out
                                .write_all(&buf[..n])
                                .and_then(|_| parent_out.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
            let _ = WaitForSingleObject(pi.hProcess, u32::MAX);
            let mut code: u32 = 0;
            let _ = GetExitCodeProcess(pi.hProcess, &mut code);
            let _ = pump.join();
            let _ = CloseHandle(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
            std::process::exit(code as i32);
        }
        let _ = WaitForSingleObject(pi.hProcess, u32::MAX);
        let _ = CloseHandle(pi.hProcess);
        let _ = CloseHandle(pi.hThread);
        Ok(())
    }
}

use std::os::windows::io::FromRawHandle;

#[cfg(test)]
mod pick_session_tests {
    use super::pick_interactive_session;

    fn cand(id: u32, name: &str, ok: bool) -> (u32, String, bool) {
        (id, name.to_string(), ok)
    }

    #[test]
    fn prefers_console_session_over_earlier_active_session() {
        // 真机形态：session 1（RDP 等）枚举在前，session 2 是 Console——必须选 2。
        let list = vec![cand(1, "RDP-Tcp#0", true), cand(2, "Console", true)];
        assert_eq!(pick_interactive_session(&list), Some(2));
    }

    #[test]
    fn falls_back_to_first_usable_when_no_console() {
        let list = vec![cand(1, "RDP-Tcp#0", true), cand(3, "RDP-Tcp#1", true)];
        assert_eq!(pick_interactive_session(&list), Some(1));
    }

    #[test]
    fn skips_sessions_without_usable_token() {
        let list = vec![cand(2, "Console", false), cand(1, "RDP-Tcp#0", true)];
        assert_eq!(pick_interactive_session(&list), Some(1));
        assert_eq!(pick_interactive_session(&[]), None);
        assert_eq!(pick_interactive_session(&[cand(2, "Console", false)]), None);
    }
}
