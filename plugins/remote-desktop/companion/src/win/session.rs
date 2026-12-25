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
    CreateProcessAsUserW, GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW,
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
        CloseDesktop, CloseWindowStation, OpenDesktopW, OpenWindowStationW,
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
        let desktop_name: Vec<u16> = "Default".encode_utf16().chain(std::iter::once(0)).collect();
        let desktop = OpenDesktopW(
            PCWSTR(desktop_name.as_ptr()),
            windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ALL_ACCESS,
        )
        .map_err(|e| format!("OpenDesktopW(Default) 失败：{e}"))?;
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

/// 为交互用户会话构造合并后的 Unicode 环境块；失败返回 `None`（回退继承父环境）。
unsafe fn build_interactive_env_block(primary: HANDLE) -> Option<Vec<u16>> {
    let mut env_block: *mut core::ffi::c_void = null_mut();
    let ok = CreateEnvironmentBlock(&mut env_block, Some(primary), false).is_ok()
        && !env_block.is_null();
    if !ok {
        return None;
    }
    let base = read_env_block(env_block);
    let _ = DestroyEnvironmentBlock(env_block);
    let overlays: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| should_inherit_parent_env_var(k))
        .collect();
    Some(merge_env_block(&base, &overlays))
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
                Err(e) => eprintln!("[rd] 未启用 UIAccess（将回退链接令牌或普通令牌）：{e}"),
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

        let desktop = wide("winsta0\\default");
        let si = STARTUPINFOW {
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
        let merged_env = build_interactive_env_block(primary.get());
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
}
