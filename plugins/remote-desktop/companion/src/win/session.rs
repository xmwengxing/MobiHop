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
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
    TokenUIAccess, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE,
    TOKEN_QUERY,
};
use windows::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    WTSActive, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW,
    WTSQueryUserToken, WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

/// 当前进程是否在 session 0（服务会话）。
pub fn is_session_zero() -> bool {
    crate::win::dxgi::is_session_zero()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 当前物理控制台会话 ID（过滤 0 与 0xFFFFFFFF 无效值）。
pub fn active_console_session_id() -> Option<u32> {
    extern "system" {
        fn WTSGetActiveConsoleSessionId() -> u32;
    }
    let sid = unsafe { WTSGetActiveConsoleSessionId() };
    (sid != 0 && sid != u32::MAX).then_some(sid)
}

/// 当前进程是否以 `LocalSystem`（SID `S-1-5-18`）运行（进程内缓存）。
pub fn current_process_is_system() -> bool {
    static IS_SYSTEM: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_SYSTEM.get_or_init(|| unsafe {
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};

        let mut token_raw = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw).is_err() {
            return false;
        }
        let token = OwnedHandle::from_raw(token_raw);
        let mut needed = 0u32;
        let _ = GetTokenInformation(token.get(), TokenUser, None, 0, &mut needed);
        if needed < std::mem::size_of::<TOKEN_USER>() as u32 {
            return false;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let mut out_len = needed;
        if GetTokenInformation(
            token.get(),
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut out_len,
        )
        .is_err()
        {
            return false;
        }
        let user = std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = PWSTR::null();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_str).is_err() || sid_str.is_null() {
            return false;
        }
        let text = sid_str.to_string().unwrap_or_default();
        let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            sid_str.0 as *mut c_void,
        )));
        text == "S-1-5-18"
    })
}

/// 跨 Session 0 重拉起目标：优先未锁屏的交互用户会话（最小权限）；
/// 控制台锁屏/LogonUI/注销态且无其他未锁屏活跃会话时回退为 `SYSTEM` 控制台代理进入 `Winlogon`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchTarget {
    UserSession(u32),
    SystemConsole(u32),
}

/// 查询指定会话当前是否已有已登录用户令牌（冷开机 LogonUI 界面返回 `false`）。
pub fn session_has_user_token(session_id: u32) -> bool {
    let mut token = HANDLE::default();
    let ok = unsafe { WTSQueryUserToken(session_id, &mut token) }.is_ok();
    if ok && !token.is_invalid() && !token.0.is_null() {
        unsafe {
            let _ = CloseHandle(token);
        }
    }
    ok
}

fn should_handback_to_user_session(
    has_user_token: bool,
    locked: bool,
    input_desktop: Option<&str>,
) -> bool {
    has_user_token && !locked && input_desktop.is_some_and(|n| n.eq_ignore_ascii_case("default"))
}

/// 仅当控制台已登录（可取到用户令牌）、未锁屏且当前输入桌面是 `Default` 时，
/// `SYSTEM` 登录代理才应退出交回最小权限用户态进程。冷开机 LogonUI 阶段
/// `WTSSessionInfoEx` 不报 `WTS_SESSIONSTATE_LOCK`，必须结合令牌与桌面名判断，
/// 防止每 15 秒无意义重启循环。
pub fn session_ready_for_user_handback(session_id: u32) -> bool {
    let has_token = session_has_user_token(session_id);
    let locked = has_token && session_is_locked(session_id);
    let desktop = crate::win::dxgi::input_desktop_name();
    should_handback_to_user_session(has_token, locked, desktop.as_deref())
}

/// 通过 `WTSSessionInfoEx` 判断会话是否处于锁屏态（`WTS_SESSIONSTATE_LOCK == 0`）。
/// 查询失败时保守返回 `false`，避免误杀正常的用户态会话。
pub fn session_is_locked(session_id: u32) -> bool {
    const WTS_SESSIONSTATE_LOCK: i32 = 0;
    unsafe {
        let mut buf: PWSTR = PWSTR::null();
        let mut bytes: u32 = 0;
        let ok = WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session_id,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes,
        )
        .is_ok();
        if !ok || buf.0.is_null() {
            if !buf.0.is_null() {
                WTSFreeMemory(buf.0 as *mut c_void);
            }
            return false;
        }
        let locked = if (bytes as usize) >= std::mem::size_of::<WTSINFOEXW>() {
            let info = &*(buf.0 as *const WTSINFOEXW);
            info.Level == 1 && info.Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK
        } else {
            false
        };
        WTSFreeMemory(buf.0 as *mut c_void);
        locked
    }
}

fn pick_launch_target(
    candidates: &[(u32, String, bool, bool)],
    active_console_sid: Option<u32>,
) -> Option<LaunchTarget> {
    // 1) 优先物理控制台上已登录且未锁屏的交互用户（最小权限原则）。
    for (id, name, token_ok, locked) in candidates {
        if *token_ok && !*locked && name.eq_ignore_ascii_case("Console") {
            return Some(LaunchTarget::UserSession(*id));
        }
    }
    // 2) 其次任意已登录、活跃且未锁屏的会话（如活跃 RDP），避免抢占正在使用的远程桌面。
    if let Some((id, _, _, _)) = candidates
        .iter()
        .find(|(_, _, token_ok, locked)| *token_ok && !*locked)
    {
        return Some(LaunchTarget::UserSession(*id));
    }
    // 3) 物理控制台处于锁屏 / LogonUI / 注销态且无其他未锁屏活跃会话时，
    //    以 SYSTEM 令牌拉起控制台代理进入 Winlogon 桌面供远端输入登录密码与 SendSAS。
    active_console_sid
        .filter(|&sid| sid != 0 && sid != u32::MAX)
        .map(LaunchTarget::SystemConsole)
}

/// 会话选择（保留给单测及只读兼容）：仅挑选存在可用用户令牌且未锁屏的活跃会话。
#[cfg(test)]
fn pick_interactive_session(candidates: &[(u32, String, bool)]) -> Option<u32> {
    let with_lock: Vec<(u32, String, bool, bool)> = candidates
        .iter()
        .map(|(id, name, ok)| (*id, name.clone(), *ok, false))
        .collect();
    match pick_launch_target(&with_lock, None) {
        Some(LaunchTarget::UserSession(id)) => Some(id),
        _ => None,
    }
}

/// 找一个重拉起目标：未锁屏活跃用户会话优先，锁屏/LogonUI 态选 `SystemConsole`。
fn find_launch_target() -> Option<LaunchTarget> {
    let active_console = active_console_session_id();
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = null_mut();
        let mut count: u32 = 0;
        if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
            .is_err()
        {
            return active_console.map(LaunchTarget::SystemConsole);
        }
        if info.is_null() || count == 0 {
            if !info.is_null() {
                WTSFreeMemory(info as *mut c_void);
            }
            return active_console.map(LaunchTarget::SystemConsole);
        }
        let sessions = std::slice::from_raw_parts(info, count as usize);
        let mut candidates: Vec<(u32, String, bool, bool)> = Vec::with_capacity(sessions.len());
        for s in sessions {
            if s.State != WTSActive {
                continue;
            }
            // 令牌取得到才算真的登录了（console LogonUI 界面取不到）。
            let mut token = HANDLE::default();
            let token_ok = WTSQueryUserToken(s.SessionId, &mut token).is_ok();
            if token_ok {
                let _ = CloseHandle(token);
            }
            let locked = token_ok && session_is_locked(s.SessionId);
            let name = if s.pWinStationName.is_null() {
                String::new()
            } else {
                s.pWinStationName.to_string().unwrap_or_default()
            };
            candidates.push((s.SessionId, name, token_ok, locked));
        }
        WTSFreeMemory(info as *mut c_void);
        pick_launch_target(&candidates, active_console)
    }
}

/// 以当前 Session 0 `LocalSystem` 令牌复制一个指向目标控制台会话的主令牌。
fn create_system_console_token(session_id: u32) -> Result<OwnedHandle, String> {
    if !current_process_is_system() {
        return Err("当前服务进程不是 LocalSystem（S-1-5-18），无法拉起 Winlogon 登录代理".into());
    }
    unsafe {
        let mut self_tok_raw = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            &mut self_tok_raw,
        )
        .map_err(|e| format!("OpenProcessToken(SYSTEM) 失败：{e}"))?;
        let self_tok = OwnedHandle::from_raw(self_tok_raw);
        let mut primary_raw = HANDLE::default();
        DuplicateTokenEx(
            self_tok.get(),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_raw,
        )
        .map_err(|e| format!("DuplicateTokenEx(SYSTEM) 失败：{e}"))?;
        let primary = OwnedHandle::from_raw(primary_raw);
        SetTokenInformation(
            primary.get(),
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
        .map_err(|e| format!("SetTokenInformation(TokenSessionId={session_id}) 失败：{e}"))?;
        Ok(primary)
    }
}

/// 在 `SYSTEM` 身份下触发安全注意序列（`Ctrl+Alt+Del` / SAS）。
/// 依赖系统 `SoftwareSASGeneration` 策略；失败安全返回错误，不修改注册表。
pub fn send_sas() -> Result<(), String> {
    if !current_process_is_system() {
        return Err("send_sas requires LocalSystem process".into());
    }
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    type SendSasFn = unsafe extern "system" fn(i32);
    unsafe {
        let module =
            LoadLibraryW(w!("sas.dll")).map_err(|e| format!("LoadLibraryW(sas.dll): {e}"))?;
        let sym = GetProcAddress(module, s!("SendSAS"));
        if let Some(proc_ptr) = sym {
            let func: SendSasFn = std::mem::transmute(proc_ptr);
            func(0);
            let _ = FreeLibrary(module);
            Ok(())
        } else {
            let _ = FreeLibrary(module);
            Err("SendSAS symbol unavailable in sas.dll".into())
        }
    }
}

/// 上报当前伴生进程所在会话与桌面状态（只读，供 `desktop_status` 与 UI 提示断开/锁屏状态）。
pub fn session_status_snapshot() -> serde_json::Value {
    let session_id = crate::win::dxgi::current_session_id();
    let active_console = active_console_session_id();
    let input_desktop = crate::win::dxgi::input_desktop_name();
    let is_system = current_process_is_system();

    let mut wts_state: Option<String> = None;
    if session_id != u32::MAX {
        unsafe {
            let mut info: *mut WTS_SESSION_INFOW = null_mut();
            let mut count: u32 = 0;
            if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
                .is_ok()
                && !info.is_null()
            {
                let sessions = std::slice::from_raw_parts(info, count as usize);
                if let Some(cur) = sessions.iter().find(|s| s.SessionId == session_id) {
                    wts_state = Some(if cur.State == WTSActive {
                        "active".to_string()
                    } else if cur.State == WTSDisconnected {
                        "disconnected".to_string()
                    } else {
                        "other".to_string()
                    });
                }
                WTSFreeMemory(info as *mut c_void);
            }
        }
    }

    let state = if session_id == 0 {
        "service"
    } else if wts_state.as_deref() == Some("disconnected") {
        "disconnected"
    } else if input_desktop
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case("winlogon"))
    {
        "console_logonui"
    } else if wts_state.as_deref() == Some("active") {
        "active"
    } else {
        "unknown"
    };

    serde_json::json!({
        "sessionId": (session_id != u32::MAX).then_some(session_id),
        "activeConsoleSessionId": active_console,
        "state": state,
        "inputDesktop": input_desktop,
        "isSystem": is_system,
        "canCaptureSecureDesktop": is_system,
    })
}

/// 把当前进程显式绑到交互窗口站 `WinSta0` 与目标桌面（RD21.11）。
///
/// - 普通用户令牌：绑定 `Default` 桌面；
/// - `SYSTEM` 控制台代理：优先通过 `OpenInputDesktop` 附着当前活跃输入桌面（含 `Winlogon` 登录/锁屏桌面），
///   失败再回退 `Default`。
///
/// 只应在非 session 0（已重拉起的自己）时调用；失败返回 Err 由调用方留痕，不中断主流程。
pub fn attach_to_interactive_desktop() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, OpenDesktopW, OpenInputDesktop, OpenWindowStationW,
        SetProcessWindowStation, SetThreadDesktop,
    };
    // WINSTA_ALL_ACCESS / DESKTOP_ALL_ACCESS 在 windows 0.101 未导出为常量名，用字面值。
    const WINSTA_ALL_ACCESS: u32 = 0x37F;
    const DESKTOP_ALL_ACCESS: u32 = 0x1FF;
    unsafe {
        let station_name: Vec<u16> = "WinSta0".encode_utf16().chain(std::iter::once(0)).collect();
        let station = OpenWindowStationW(PCWSTR(station_name.as_ptr()), false, WINSTA_ALL_ACCESS)
            .map_err(|e| format!("OpenWindowStationW(WinSta0) 失败：{e}"))?;
        if let Err(e) = SetProcessWindowStation(station) {
            let _ = CloseWindowStation(station);
            return Err(format!("SetProcessWindowStation 失败：{e}"));
        }
        let desktop = if current_process_is_system() {
            OpenInputDesktop(
                windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
                false,
                windows::Win32::System::StationsAndDesktops::DESKTOP_ACCESS_FLAGS(
                    DESKTOP_ALL_ACCESS,
                ),
            )
            .or_else(|_| {
                let default_name: Vec<u16> =
                    "Default".encode_utf16().chain(std::iter::once(0)).collect();
                OpenDesktopW(
                    PCWSTR(default_name.as_ptr()),
                    windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
                    false,
                    DESKTOP_ALL_ACCESS,
                )
            })
            .map_err(|e| format!("OpenInputDesktop/OpenDesktopW 失败：{e}"))?
        } else {
            let desktop_name: Vec<u16> =
                "Default".encode_utf16().chain(std::iter::once(0)).collect();
            OpenDesktopW(
                PCWSTR(desktop_name.as_ptr()),
                windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
                false,
                DESKTOP_ALL_ACCESS,
            )
            .map_err(|e| format!("OpenDesktopW(Default) 失败：{e}"))?
        };
        if let Err(e) = SetThreadDesktop(desktop) {
            let _ = CloseDesktop(desktop);
            return Err(format!("SetThreadDesktop 失败：{e}"));
        }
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

/// 尝试取当前用户**自己已验证的 UAC 高完整性链接令牌**（仅管理员用户存在）。
/// 普通标准用户无链接令牌，返回 `None` 保持原完整性（绝不强行把普通用户提到 High）。
/// 通过 `DuplicateTokenEx(..., TokenPrimary, ...)` 保证返回可用主令牌。
fn linked_elevated_token(token: HANDLE) -> Option<OwnedHandle> {
    use windows::Win32::Security::{GetTokenInformation, TokenLinkedToken, TOKEN_LINKED_TOKEN};
    unsafe {
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenLinkedToken,
            Some(&mut linked as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut ret_len,
        )
        .is_ok();
        if !ok || linked.LinkedToken.is_invalid() || linked.LinkedToken.0.is_null() {
            return None;
        }
        let raw_linked = OwnedHandle::from_raw(linked.LinkedToken);
        let mut primary_raw = HANDLE::default();
        let dup = DuplicateTokenEx(
            raw_linked.get(),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_raw,
        );
        if dup.is_ok() && !primary_raw.is_invalid() && !primary_raw.0.is_null() {
            Some(OwnedHandle::from_raw(primary_raw))
        } else {
            None
        }
    }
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

/// RAII 句柄守卫，确保早返回和失败路径都不会泄漏内核句柄。
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn from_raw(h: HANDLE) -> Self {
        Self(h)
    }

    fn get(&self) -> HANDLE {
        self.0
    }

    fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = HANDLE::default();
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// 跨 Session 0 → 交互会话重拉时，必须从父进程保留并覆盖的宿主/插件控制变量。
/// 用户目录与 PATH 等仍以 `CreateEnvironmentBlock(..., false)` 生成的目标用户环境为准。
fn should_inherit_parent_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("MHOP_") || upper.starts_with("MRD_")
}

/// 把 `CreateEnvironmentBlock` 产出的双 NUL 结尾 UTF-16 环境块与父进程控制变量合并。
/// - 保留目标交互用户的 `USERPROFILE`、`LOCALAPPDATA`、`APPDATA`、`TEMP`、`TMP`、`PATH` 等；
/// - 忽略大小写覆盖/注入 `overlays`（`MHOP_*`、`MRD_*`）；
/// - 保留形如 `=C:=C:\Windows` 的盘符当前目录条目；
/// - 按 MSDN `CREATE_UNICODE_ENVIRONMENT` 要求按名称不区分大小写排序并以双 NUL 结尾。
fn merge_env_block(base_utf16: &[u16], overlays: &[(String, String)]) -> Vec<u16> {
    let mut special: Vec<String> = Vec::new();
    let mut named: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();

    let mut pos = 0;
    while pos < base_utf16.len() {
        let end = match base_utf16[pos..].iter().position(|&c| c == 0) {
            Some(0) => break,
            Some(rel) => pos + rel,
            None => base_utf16.len(),
        };
        let entry = String::from_utf16_lossy(&base_utf16[pos..end]);
        pos = end + 1;
        if entry.starts_with('=') {
            special.push(entry);
        } else if let Some((k, v)) = entry.split_once('=') {
            if !k.is_empty() {
                named.insert(k.to_uppercase(), (k.to_string(), v.to_string()));
            }
        }
    }

    for (k, v) in overlays {
        if !k.is_empty() {
            named.insert(k.to_uppercase(), (k.clone(), v.clone()));
        }
    }

    let mut out: Vec<u16> = Vec::new();
    for entry in special {
        out.extend(entry.encode_utf16());
        out.push(0);
    }
    for (_, (k, v)) in named {
        out.extend(k.encode_utf16());
        out.push(b'=' as u16);
        out.extend(v.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

/// 从 `CreateEnvironmentBlock` 返回的指针读取双 NUL 结尾 UTF-16 块（带 1 MiB 上界保护）。
unsafe fn read_env_block(ptr: *const core::ffi::c_void) -> Vec<u16> {
    const MAX_UNITS: usize = 512 * 1024;
    if ptr.is_null() {
        return vec![0, 0];
    }
    let base = ptr as *const u16;
    let mut len = 0usize;
    while len + 1 < MAX_UNITS {
        let ch = *base.add(len);
        if ch == 0 && (len == 0 || *base.add(len - 1) == 0) {
            len += 1;
            break;
        }
        len += 1;
    }
    std::slice::from_raw_parts(base, len).to_vec()
}

/// 从环境变量块里提取指定键（不区分大小写）。
fn find_env_var(utf16: &[u16], want_key: &str) -> Option<String> {
    let mut pos = 0;
    while pos < utf16.len() {
        let end = match utf16[pos..].iter().position(|&c| c == 0) {
            Some(0) => break,
            Some(rel) => pos + rel,
            None => utf16.len(),
        };
        let entry = String::from_utf16_lossy(&utf16[pos..end]);
        pos = end + 1;
        if let Some((k, v)) = entry.split_once('=') {
            if k.eq_ignore_ascii_case(want_key) && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

const LAST_USER_DATA_DIR_FILE: &str = "last-user-data-dir.txt";

fn machine_data_dir() -> std::path::PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    base.join("MobiHop").join("remote-desktop")
}

fn last_user_data_dir_path(machine_dir: &std::path::Path) -> std::path::PathBuf {
    machine_dir.join(LAST_USER_DATA_DIR_FILE)
}

fn record_last_user_data_dir(machine_dir: &std::path::Path, user_dir: &str) {
    let trimmed = user_dir.trim();
    if trimmed.is_empty() {
        return;
    }
    if std::fs::create_dir_all(machine_dir).is_err() {
        return;
    }
    let dest = last_user_data_dir_path(machine_dir);
    let tmp = dest.with_extension(format!("txt.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, trimmed).is_ok() {
        if std::fs::rename(&tmp, &dest).is_err() {
            let _ = std::fs::copy(&tmp, &dest);
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn copy_file_atomic(src: &std::path::Path, dst: &std::path::Path) {
    let Some(parent) = dst.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(bytes) = std::fs::read(src) else {
        return;
    };
    let tmp = dst.with_extension(format!("json.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, &bytes).is_ok() {
        if std::fs::rename(&tmp, dst).is_err() {
            let _ = std::fs::copy(&tmp, dst);
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// 在机器级目录（`%ProgramData%\MobiHop\remote-desktop`）与用户/代理目录之间
/// 原子同步 `host-identity.json`（及缺失时的 `host-autostart.json`），确保冷开机
/// 首次启动与首次用户登录看到同一份 TLS 身份证书指纹，不再出现 `host_key_changed`。
fn sync_machine_host_identity(machine_dir: &std::path::Path, target_dir: &std::path::Path) {
    if target_dir == machine_dir {
        return;
    }
    let machine_id = machine_dir.join("host-identity.json");
    let target_id = target_dir.join("host-identity.json");
    match (target_id.is_file(), machine_id.is_file()) {
        (true, false) => copy_file_atomic(&target_id, &machine_id),
        (false, true) => copy_file_atomic(&machine_id, &target_id),
        _ => {}
    }
    let machine_auto = machine_dir.join("host-autostart.json");
    let target_auto = target_dir.join("host-autostart.json");
    if !target_auto.is_file() && machine_auto.is_file() {
        copy_file_atomic(&machine_auto, &target_auto);
    }
}

/// 冷开机且尚无 `last-user-data-dir.txt` 指针时，扫描 `C:\Users\*` 查找已有
/// `host-identity.json` 的真实用户目录（优先同时含 `host-autostart.json`，其次取最新修改时间）。
fn scan_existing_user_data_dir(users_root: Option<&std::path::Path>) -> Option<String> {
    let root = users_root?;
    let entries = std::fs::read_dir(root).ok()?;
    let mut best: Option<(bool, std::time::SystemTime, std::path::PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if ["public", "default", "default user", "all users"]
            .iter()
            .any(|skip| name_s.eq_ignore_ascii_case(skip))
        {
            continue;
        }
        let dir = entry
            .path()
            .join("AppData")
            .join("Local")
            .join("MobiHop")
            .join("remote-desktop");
        let id_path = dir.join("host-identity.json");
        let Ok(meta) = std::fs::metadata(&id_path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let has_auto = dir.join("host-autostart.json").is_file();
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let better = match &best {
            None => true,
            Some((best_auto, best_mtime, _)) => (has_auto, mtime) > (*best_auto, *best_mtime),
        };
        if better {
            best = Some((has_auto, mtime, dir));
        }
    }
    best.map(|(_, _, p)| p.to_string_lossy().into_owned())
}

/// 解析 `SYSTEM` 控制台登录代理应使用的共享数据目录（纯逻辑，便于单测）：
/// 1) 当前已登录锁屏会话的 `<LOCALAPPDATA>\MobiHop\remote-desktop`；
/// 2) 冷开机尚未登录时，回退 `last-user-data-dir.txt` 中记录且存在的目录；
/// 3) 尚无指针文件（首次从旧版升级后冷开机）时，扫描 `C:\Users\*\AppData\Local\MobiHop\remote-desktop`；
/// 4) 全新装机无任何用户目录时回退 `%ProgramData%\MobiHop\remote-desktop`。
fn resolve_system_console_data_dir_with(
    locked_session_dir: Option<String>,
    machine_dir: &std::path::Path,
    users_root: Option<&std::path::Path>,
) -> String {
    if let Some(dir) = locked_session_dir {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = std::fs::read_to_string(last_user_data_dir_path(machine_dir)) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && std::path::Path::new(trimmed).is_dir() {
            return trimmed.to_string();
        }
    }
    if let Some(scanned) = scan_existing_user_data_dir(users_root) {
        return scanned;
    }
    machine_dir.to_string_lossy().into_owned()
}

fn default_users_root() -> Option<std::path::PathBuf> {
    let sys_drive = std::env::var_os("SystemDrive")
        .filter(|v| !v.is_empty())
        .map(|v| format!("{}\\", v.to_string_lossy().trim_end_matches('\\')))
        .unwrap_or_else(|| r"C:\".to_string());
    let path = std::path::PathBuf::from(sys_drive).join("Users");
    path.is_dir().then_some(path)
}

fn resolve_system_console_data_dir(session_id: u32) -> String {
    let locked = unsafe { shared_data_dir_for_locked_session(session_id) };
    let machine_dir = machine_data_dir();
    let users_root = default_users_root();
    resolve_system_console_data_dir_with(locked, &machine_dir, users_root.as_deref())
}

/// 当以 `SYSTEM` 代理接管一个已登录但锁屏的用户会话时，提取该用户的
/// `<LOCALAPPDATA>\MobiHop\remote-desktop` 作为共享 `MRD_DATA_DIR`，
/// 确保锁屏切换后 TLS 指纹（host-identity.json）、自启配置与日志完全一致。
unsafe fn shared_data_dir_for_locked_session(session_id: u32) -> Option<String> {
    let mut user_tok_raw = HANDLE::default();
    if WTSQueryUserToken(session_id, &mut user_tok_raw).is_err() {
        return None;
    }
    let user_tok = OwnedHandle::from_raw(user_tok_raw);
    let mut env_block: *mut core::ffi::c_void = null_mut();
    let ok = CreateEnvironmentBlock(&mut env_block, Some(user_tok.get()), false).is_ok()
        && !env_block.is_null();
    if !ok {
        return None;
    }
    let base = read_env_block(env_block);
    let _ = DestroyEnvironmentBlock(env_block);
    let local_appdata = find_env_var(&base, "LOCALAPPDATA")?;
    Some(format!("{local_appdata}\\MobiHop\\remote-desktop"))
}

/// 为交互用户会话构造合并后的 Unicode 环境块；失败返回 `None`（回退继承父环境）。
unsafe fn build_interactive_env_block(
    primary: HANDLE,
    extra_overlays: &[(String, String)],
) -> Option<Vec<u16>> {
    let mut env_block: *mut core::ffi::c_void = null_mut();
    let ok = CreateEnvironmentBlock(&mut env_block, Some(primary), false).is_ok()
        && !env_block.is_null();
    if !ok {
        return None;
    }
    let base = read_env_block(env_block);
    let _ = DestroyEnvironmentBlock(env_block);
    let mut overlays: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| should_inherit_parent_env_var(k))
        .collect();
    overlays.extend(extra_overlays.iter().cloned());
    Some(merge_env_block(&base, &overlays))
}

/// 把自己重新拉进交互会话（或在物理控制台处于登录/锁屏态时以 `SYSTEM` 令牌拉起 Winlogon 登录代理）；
/// 成功时**本函数不返回**（等子进程结束后以它的退出码退出）。
pub fn relaunch_in_interactive_session() -> Result<(), String> {
    let target = find_launch_target()
        .ok_or_else(|| "没有找到已登录的交互会话，也没有可用的物理控制台会话".to_string())?;

    unsafe {
        let (mut primary, ui_access, is_system_console, session_id) = match target {
            LaunchTarget::UserSession(session) => {
                let mut user_token = HANDLE::default();
                WTSQueryUserToken(session, &mut user_token).map_err(|e| {
                    format!(
                        "WTSQueryUserToken(session={session}) 失败：{e}（需要 SYSTEM/SeTcbPrivilege）"
                    )
                })?;

                let mut primary_raw = HANDLE::default();
                let dup = DuplicateTokenEx(
                    user_token,
                    TOKEN_ALL_ACCESS,
                    None,
                    SecurityImpersonation,
                    TokenPrimary,
                    &mut primary_raw,
                );
                let _ = CloseHandle(user_token);
                dup.map_err(|e| format!("DuplicateTokenEx 失败：{e}"))?;
                let mut primary = OwnedHandle::from_raw(primary_raw);

                // RD21.12：WTSQueryUserToken 来的令牌有组处于 deny-only（如登录会话 SID），
                // 带着它拉起的子进程会被交互桌面拒之门外（SetCursorPos/AttachThreadInput
                // ACCESS_DENIED、SendInput 假成功）。复制后把全部分组启用。失败只留痕不中断拉起。
                if let Err(e) = enable_all_token_groups(primary.get()) {
                    eprintln!("[rd] 启用令牌全部分组失败（注入可能被拒）：{e}");
                }

                let exe = std::env::current_exe().map_err(|e| format!("current_exe 失败：{e}"))?;
                // 优先在受信任 Program Files 目录尝试 UIAccess；
                // 插件实际安装在 ProgramData 下无法启用 UIAccess 时，回退使用用户自身已有的
                // UAC 链接高完整性令牌（仅管理员存在），否则 Medium 进程向 High 窗口发 SendInput
                // 会返回 sent=1 但被 UIPI 静默丢弃。
                let mut ui_access = false;
                if exe_in_program_files(&exe) {
                    match enable_ui_access_token(primary.get()) {
                        Ok(()) => ui_access = true,
                        Err(e) => {
                            eprintln!("[rd] 未启用 UIAccess（将回退链接令牌或普通令牌）：{e}")
                        }
                    }
                }
                if !ui_access {
                    if let Some(elevated) = linked_elevated_token(primary.get()) {
                        primary = elevated;
                        if let Err(e) = enable_all_token_groups(primary.get()) {
                            eprintln!("[rd] 启用链接令牌全部分组失败（注入可能被拒）：{e}");
                        }
                    }
                }
                (primary, ui_access, false, session)
            }
            LaunchTarget::SystemConsole(session) => {
                let primary = create_system_console_token(session)?;
                eprintln!(
                    "[rd] 物理控制台无已登录用户令牌，改以 SYSTEM 拉起 Winlogon 登录代理 session={session}"
                );
                (primary, false, true, session)
            }
        };

        let exe = std::env::current_exe().map_err(|e| format!("current_exe 失败：{e}"))?;

        // 匿名管道：父写 → 子 stdin；子 stdout → 父 stdout；子 stderr → 父 stderr（独立管道！
        // RD21.14：旧实现把 stderr 与 stdout 合并进同一管道直通父 stdout，任何子进程
        // stderr（含 panic）都会污染 JSON-RPC 流。现分离：stderr 只进服务日志）。
        let (mut in_r, mut in_w) = (HANDLE::default(), HANDLE::default());
        CreatePipe(&mut in_r, &mut in_w, None, 0)
            .map_err(|e| format!("CreatePipe(stdin) 失败：{e}"))?;
        let child_in_read = OwnedHandle::from_raw(in_r);
        let child_in_write = OwnedHandle::from_raw(in_w);

        let (mut out_r, mut out_w) = (HANDLE::default(), HANDLE::default());
        CreatePipe(&mut out_r, &mut out_w, None, 0)
            .map_err(|e| format!("CreatePipe(stdout) 失败：{e}"))?;
        let child_out_read = OwnedHandle::from_raw(out_r);
        let child_out_write = OwnedHandle::from_raw(out_w);

        let (mut err_r, mut err_w) = (HANDLE::default(), HANDLE::default());
        CreatePipe(&mut err_r, &mut err_w, None, 0)
            .map_err(|e| format!("CreatePipe(stderr) 失败：{e}"))?;
        let child_err_read = OwnedHandle::from_raw(err_r);
        let child_err_write = OwnedHandle::from_raw(err_w);

        // 只有子进程那一端可继承，父进程三端全部显式清继承位。
        let _ = SetHandleInformation(
            child_in_read.get(),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        );
        let _ = SetHandleInformation(
            child_out_write.get(),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        );
        let _ = SetHandleInformation(
            child_err_write.get(),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        );
        let _ = SetHandleInformation(
            child_in_write.get(),
            HANDLE_FLAG_INHERIT.0,
            windows::Win32::Foundation::HANDLE_FLAGS(0),
        );
        let _ = SetHandleInformation(
            child_out_read.get(),
            HANDLE_FLAG_INHERIT.0,
            windows::Win32::Foundation::HANDLE_FLAGS(0),
        );
        let _ = SetHandleInformation(
            child_err_read.get(),
            HANDLE_FLAG_INHERIT.0,
            windows::Win32::Foundation::HANDLE_FLAGS(0),
        );

        let exe_w = wide(&exe.to_string_lossy());
        let mut cmdline = wide(&format!("\"{}\"", exe.to_string_lossy()));

        let desktop = wide(if is_system_console {
            "winsta0\\winlogon"
        } else {
            "winsta0\\default"
        });
        let mut si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_ptr() as *mut u16),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: child_in_read.get(),
            hStdOutput: child_out_write.get(),
            hStdError: child_err_write.get(),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // 基于目标交互用户环境块合并 MHOP_*/MRD_*，确保子进程收到 MHOP_COMPANION=1 等标识。
        // - UserSession：记录该用户的数据目录到 ProgramData 指针文件，供下次冷开机未登录时复用 TLS 指纹与配置；
        // - SystemConsole：依次复用锁屏会话目录 → 上次用户目录 → ProgramData 机器目录。
        let mut extra_overlays: Vec<(String, String)> = Vec::new();
        let machine_dir = machine_data_dir();
        if is_system_console {
            let dir = resolve_system_console_data_dir(session_id);
            sync_machine_host_identity(&machine_dir, std::path::Path::new(&dir));
            eprintln!("[rd] SYSTEM Winlogon 代理复用数据目录：{dir}");
            extra_overlays.push(("MRD_DATA_DIR".into(), dir));
        } else if let Some(user_dir) = shared_data_dir_for_locked_session(session_id) {
            record_last_user_data_dir(&machine_dir, &user_dir);
            sync_machine_host_identity(&machine_dir, std::path::Path::new(&user_dir));
        }
        let merged_env = build_interactive_env_block(primary.get(), &extra_overlays);
        let env_arg = merged_env.as_ref().map(|b| b.as_ptr() as *const _);
        let creation_flags = CREATE_NO_WINDOW
            | if merged_env.is_some() {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                PROCESS_CREATION_FLAGS(0)
            };

        let mut created = CreateProcessAsUserW(
            Some(primary.get()),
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
        if created.is_err() && is_system_console {
            // 部分系统启动瞬间尚未暴露 winlogon 桌面句柄：回退 winsta0\default，子进程运行期再动态切换。
            let fallback_desktop = wide("winsta0\\default");
            si.lpDesktop = PWSTR(fallback_desktop.as_ptr() as *mut u16);
            cmdline = wide(&format!("\"{}\"", exe.to_string_lossy()));
            pi = PROCESS_INFORMATION::default();
            created = CreateProcessAsUserW(
                Some(primary.get()),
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
        }
        if created.is_err() && ui_access {
            // UIAccess 令牌对镜像签名/路径有额外要求；创建失败时取消该属性并重试一次普通令牌。
            eprintln!(
                "[rd] UIAccess 令牌启动被拒，回退普通交互令牌重试：{}",
                created.err().map(|e| e.to_string()).unwrap_or_default()
            );
            set_ui_access_flag(primary.get(), false);
            if let Some(elevated) = linked_elevated_token(primary.get()) {
                primary = elevated;
                if let Err(e) = enable_all_token_groups(primary.get()) {
                    eprintln!("[rd] 启用回退链接令牌全部分组失败：{e}");
                }
            }
            cmdline = wide(&format!("\"{}\"", exe.to_string_lossy()));
            pi = PROCESS_INFORMATION::default();
            created = CreateProcessAsUserW(
                Some(primary.get()),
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
        }
        drop(merged_env);
        drop(primary);
        drop(child_in_read);
        drop(child_out_write);
        drop(child_err_write);
        if let Err(e) = created {
            // 其余管道端由 OwnedHandle 自动关闭。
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
        let mut stdin_pipe = std::fs::File::from_raw_handle(child_in_write.into_raw().0);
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
        let mut child_err = std::fs::File::from_raw_handle(child_err_read.into_raw().0);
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

        // 双向会话监控（1.5s 轮询，均带 2 次 = 3s 防抖）：
        // - SYSTEM 控制台代理：物理控制台持续切走后才退出，防止登录瞬间会话 ID 抖动误杀推流；
        // - UserSession：连续 2 次检测到锁屏时主动退出，由宿主切到 SYSTEM Winlogon 代理，
        //   彻底解决锁屏后远程桌面黑屏超时、永久失联问题。
        let watch_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watch_handle = {
            let done_t = watch_done.clone();
            let child_proc_raw = pi.hProcess.0 as usize;
            Some(std::thread::spawn(move || {
                let mut locked_streak = 0u32;
                let mut switch_streak = 0u32;
                while !done_t.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    if done_t.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    if is_system_console {
                        if let Some(now_sid) = active_console_session_id() {
                            if now_sid != session_id {
                                switch_streak += 1;
                                if switch_streak >= 2 {
                                    eprintln!(
                                        "[rd] 物理控制台会话持续切换 old={session_id} new={now_sid}，终止旧 Winlogon 代理以重拉"
                                    );
                                    let h = HANDLE(child_proc_raw as *mut c_void);
                                    let _ = TerminateProcess(h, 0);
                                    break;
                                }
                            } else {
                                switch_streak = 0;
                            }
                        } else {
                            switch_streak = 0;
                        }
                    } else if session_is_locked(session_id) {
                        locked_streak += 1;
                        if locked_streak >= 2 {
                            eprintln!(
                                "[rd] 检测到用户会话锁屏 session={session_id}，终止用户态伴生进程以切至 SYSTEM Winlogon 代理"
                            );
                            let h = HANDLE(child_proc_raw as *mut c_void);
                            let _ = TerminateProcess(h, 0);
                            break;
                        }
                    } else {
                        locked_streak = 0;
                    }
                }
            }))
        };

        // 子 stdout → 父 stdout。
        let mut child_out = std::fs::File::from_raw_handle(child_out_read.into_raw().0);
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
            watch_done.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(h) = watch_handle {
                let _ = h.join();
            }
            let mut code: u32 = 0;
            let _ = GetExitCodeProcess(pi.hProcess, &mut code);
            let _ = pump.join();
            let _ = CloseHandle(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
            std::process::exit(code as i32);
        }
        let _ = WaitForSingleObject(pi.hProcess, u32::MAX);
        watch_done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(h) = watch_handle {
            let _ = h.join();
        }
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

    #[test]
    fn pick_launch_target_uses_system_console_when_locked_or_no_user_session() {
        use super::{pick_launch_target, LaunchTarget};

        let cand_lock =
            |id: u32, name: &str, ok: bool, locked: bool| (id, name.to_string(), ok, locked);

        // 1) 控制台已登录且未锁屏 ⇒ 走最小权限 UserSession。
        let logged_in = vec![
            cand_lock(1, "RDP-Tcp#0", true, false),
            cand_lock(2, "Console", true, false),
        ];
        assert_eq!(
            pick_launch_target(&logged_in, Some(2)),
            Some(LaunchTarget::UserSession(2))
        );
        // 2) 控制台锁屏但仍有未锁屏的活跃 RDP ⇒ 不抢占活跃 RDP。
        let active_rdp = vec![
            cand_lock(2, "Console", true, true),
            cand_lock(1, "RDP-Tcp#0", true, false),
        ];
        assert_eq!(
            pick_launch_target(&active_rdp, Some(2)),
            Some(LaunchTarget::UserSession(1))
        );
        // 3) 控制台已登录但处于锁屏态且无其他未锁屏会话 ⇒ 切 SYSTEM 控制台代理进入 Winlogon。
        let locked_console = vec![cand_lock(2, "Console", true, true)];
        assert_eq!(
            pick_launch_target(&locked_console, Some(2)),
            Some(LaunchTarget::SystemConsole(2))
        );
        // 4) 物理控制台处于 LogonUI（无任何可取令牌的活跃会话）⇒ SYSTEM 控制台代理。
        let logon_only = vec![cand_lock(2, "Console", false, false)];
        assert_eq!(
            pick_launch_target(&logon_only, Some(2)),
            Some(LaunchTarget::SystemConsole(2))
        );
        assert_eq!(
            pick_launch_target(&[], Some(2)),
            Some(LaunchTarget::SystemConsole(2))
        );
        // 5) 无效控制台会话 ID（0 或 u32::MAX）绝不误拉进 session 0。
        assert_eq!(pick_launch_target(&[], Some(0)), None);
        assert_eq!(pick_launch_target(&[], Some(u32::MAX)), None);
        assert_eq!(pick_launch_target(&[], None), None);
    }

    #[test]
    fn env_block_merge_preserves_user_env_and_overlays_companion_vars() {
        use super::{merge_env_block, should_inherit_parent_env_var};

        assert!(should_inherit_parent_env_var("MHOP_COMPANION"));
        assert!(should_inherit_parent_env_var("mhop_data_dir"));
        assert!(should_inherit_parent_env_var("MHOP_RD_KNOWN_HOSTS"));
        assert!(should_inherit_parent_env_var("MRD_DISABLE_HEVC"));
        assert!(!should_inherit_parent_env_var("USERPROFILE"));
        assert!(!should_inherit_parent_env_var("PATH"));

        let mut base = Vec::new();
        for s in [
            "=C:=C:\\Windows",
            "USERPROFILE=C:\\Users\\alice",
            "LOCALAPPDATA=C:\\Users\\alice\\AppData\\Local",
            "mhop_companion=0",
        ] {
            base.extend(s.encode_utf16());
            base.push(0);
        }
        base.push(0);

        let merged = merge_env_block(
            &base,
            &[
                ("MHOP_COMPANION".into(), "1".into()),
                ("MHOP_PLUGIN_ID".into(), "remote-desktop".into()),
                ("MRD_DEBUG_PROBE".into(), "1".into()),
            ],
        );
        assert!(merged.ends_with(&[0, 0]), "must be double-NUL terminated");
        let entries: Vec<String> = merged[..merged.len() - 2]
            .split(|&c| c == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            entries,
            vec![
                "=C:=C:\\Windows",
                "LOCALAPPDATA=C:\\Users\\alice\\AppData\\Local",
                "MHOP_COMPANION=1",
                "MHOP_PLUGIN_ID=remote-desktop",
                "MRD_DEBUG_PROBE=1",
                "USERPROFILE=C:\\Users\\alice",
            ]
        );

        assert_eq!(merge_env_block(&[0, 0], &[]), vec![0, 0]);
    }

    #[test]
    fn resolve_system_console_data_dir_prefers_locked_then_last_user_then_machine() {
        use super::{record_last_user_data_dir, resolve_system_console_data_dir_with};
        let tmp = std::env::temp_dir().join(format!(
            "mrd-sess-dir-test-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let machine = tmp.join("machine");
        let last_user = tmp.join("last-user");
        let locked_user = tmp.join("locked-user");
        std::fs::create_dir_all(&last_user).unwrap();
        std::fs::create_dir_all(&locked_user).unwrap();

        // 1) No locked session, no pointer file -> falls back to machine dir.
        assert_eq!(
            resolve_system_console_data_dir_with(None, &machine, None),
            machine.to_string_lossy()
        );
        // 2) Pointer file points to an existing dir -> reuses last user dir on cold boot.
        record_last_user_data_dir(&machine, &last_user.to_string_lossy());
        assert_eq!(
            resolve_system_console_data_dir_with(None, &machine, None),
            last_user.to_string_lossy()
        );
        // 3) Locked session dir takes highest precedence over pointer file.
        assert_eq!(
            resolve_system_console_data_dir_with(
                Some(locked_user.to_string_lossy().into_owned()),
                &machine,
                None
            ),
            locked_user.to_string_lossy()
        );
        // 4) Stale pointer file -> falls back to machine dir.
        record_last_user_data_dir(&machine, &tmp.join("missing").to_string_lossy());
        assert_eq!(
            resolve_system_console_data_dir_with(None, &machine, None),
            machine.to_string_lossy()
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn should_handback_to_user_session_blocks_cold_boot_logonui() {
        use super::should_handback_to_user_session;
        assert!(!should_handback_to_user_session(
            false,
            false,
            Some("Winlogon")
        ));
        assert!(!should_handback_to_user_session(
            false,
            false,
            Some("Default")
        ));
        assert!(!should_handback_to_user_session(
            true,
            true,
            Some("Default")
        ));
        assert!(!should_handback_to_user_session(
            true,
            false,
            Some("Winlogon")
        ));
        assert!(!should_handback_to_user_session(true, false, None));
        assert!(should_handback_to_user_session(
            true,
            false,
            Some("Default")
        ));
        assert!(should_handback_to_user_session(
            true,
            false,
            Some("default")
        ));
    }

    #[test]
    fn resolve_system_console_data_dir_scans_existing_users_before_machine_fallback() {
        use super::resolve_system_console_data_dir_with;
        let tmp = std::env::temp_dir().join(format!(
            "mrd-sess-scan-test-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let machine = tmp.join("machine");
        let users = tmp.join("Users");
        let pub_dir = users
            .join("Public")
            .join("AppData")
            .join("Local")
            .join("MobiHop")
            .join("remote-desktop");
        let alice_dir = users
            .join("Alice")
            .join("AppData")
            .join("Local")
            .join("MobiHop")
            .join("remote-desktop");
        let bob_dir = users
            .join("Bob")
            .join("AppData")
            .join("Local")
            .join("MobiHop")
            .join("remote-desktop");
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::create_dir_all(&alice_dir).unwrap();
        std::fs::create_dir_all(&bob_dir).unwrap();
        std::fs::write(pub_dir.join("host-identity.json"), "pub").unwrap();
        std::fs::write(alice_dir.join("host-identity.json"), "alice").unwrap();
        std::fs::write(bob_dir.join("host-identity.json"), "bob").unwrap();
        std::fs::write(bob_dir.join("host-autostart.json"), "{}").unwrap();

        let got = resolve_system_console_data_dir_with(None, &machine, Some(&users));
        assert_eq!(got, bob_dir.to_string_lossy());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sync_machine_host_identity_keeps_cert_consistent_between_cold_boot_and_user_login() {
        use super::sync_machine_host_identity;
        let tmp = std::env::temp_dir().join(format!(
            "mrd-sess-sync-test-{}-{}",
            std::process::id(),
            crate::session::now_epoch_ms()
        ));
        let machine = tmp.join("machine");
        let user_a = tmp.join("user-a");
        let user_b = tmp.join("user-b");
        std::fs::create_dir_all(&user_a).unwrap();
        std::fs::write(user_a.join("host-identity.json"), "cert-a").unwrap();

        // User A -> machine
        sync_machine_host_identity(&machine, &user_a);
        assert_eq!(
            std::fs::read_to_string(machine.join("host-identity.json")).unwrap(),
            "cert-a"
        );

        // Machine -> new User B
        std::fs::write(machine.join("host-autostart.json"), "{\"ok\":true}").unwrap();
        sync_machine_host_identity(&machine, &user_b);
        assert_eq!(
            std::fs::read_to_string(user_b.join("host-identity.json")).unwrap(),
            "cert-a"
        );
        assert_eq!(
            std::fs::read_to_string(user_b.join("host-autostart.json")).unwrap(),
            "{\"ok\":true}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
