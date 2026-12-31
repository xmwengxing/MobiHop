//! Windows `SendInput` 注入后端（运行时动态加载 `user32.dll`，不静态链接）。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows::core::{s, w, PCSTR};
use windows::Win32::Foundation::{POINT, RECT};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Controls::{
    HSYNTHETICPOINTERDEVICE, POINTER_FEEDBACK_DEFAULT, POINTER_TYPE_INFO, POINTER_TYPE_INFO_0,
};
use windows::Win32::UI::Input::Pointer::{
    POINTER_FLAGS, POINTER_INFO, POINTER_PEN_INFO, POINTER_TOUCH_INFO,
};
use windows::Win32::UI::WindowsAndMessaging::{PT_PEN, PT_TOUCH};

use crate::input::{
    dom_code_to_vk, DisplayGeometry, InputBackend, InputEvent, MouseButton, PointerKind,
    PointerPhase,
};
use crate::video::DisplayInfo;

const POINTER_FLAG_INRANGE: u32 = 0x0000_0002;
const POINTER_FLAG_INCONTACT: u32 = 0x0000_0004;
const POINTER_FLAG_PRIMARY: u32 = 0x0000_2000;
const POINTER_FLAG_CANCELED: u32 = 0x0000_8000;
const POINTER_FLAG_DOWN: u32 = 0x0001_0000;
const POINTER_FLAG_UPDATE: u32 = 0x0002_0000;
const POINTER_FLAG_UP: u32 = 0x0004_0000;
const TOUCH_MASK_CONTACTAREA: u32 = 0x0000_0001;
const TOUCH_MASK_ORIENTATION: u32 = 0x0000_0002;
const TOUCH_MASK_PRESSURE: u32 = 0x0000_0004;
const PEN_MASK_PRESSURE: u32 = 0x0000_0001;
const PEN_MASK_TILT_X: u32 = 0x0000_0004;
const PEN_MASK_TILT_Y: u32 = 0x0000_0008;
const MAX_SYNTHETIC_TOUCH: u32 = 10;

const INPUT_MOUSE: u32 = 0;
const INPUT_KEYBOARD: u32 = 1;

const MOUSEEVENTF_MOVE: u32 = 0x0001;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
const MOUSEEVENTF_XDOWN: u32 = 0x0080;
const MOUSEEVENTF_XUP: u32 = 0x0100;
const MOUSEEVENTF_WHEEL: u32 = 0x0800;
const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;

const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_UNICODE: u32 = 0x0004;
/// 单次 Unicode 文本注入的 UTF-16 码元上限（防止异常大文本长时间占用输入队列）。
const MAX_UNICODE_TEXT_UNITS: usize = 4096;

/// 把 UTF-8 文本编码为 `KEYEVENTF_UNICODE` 的 `SendInput` 事件序列。
/// 代理对（如 emoji）按高/低代理连续按下再成对抬起，避免目标应用只看到半个代理码元。
fn unicode_text_inputs(text: &str) -> Vec<WinInput> {
    let make_key = |unit: u16, up: bool| WinInput {
        r#type: INPUT_KEYBOARD,
        u: InputUnion {
            ki: KeybdInput {
                w_vk: 0,
                w_scan: unit,
                dw_flags: if up {
                    KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
                } else {
                    KEYEVENTF_UNICODE
                },
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    let mut inputs = Vec::new();
    let mut units_used = 0usize;
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        if ch == '\0' {
            continue;
        }
        let encoded = ch.encode_utf16(&mut buf);
        if units_used + encoded.len() > MAX_UNICODE_TEXT_UNITS {
            break;
        }
        units_used += encoded.len();
        for &u in encoded.iter() {
            inputs.push(make_key(u, false));
        }
        for &u in encoded.iter() {
            inputs.push(make_key(u, true));
        }
    }
    inputs
}

/// 构造一次绝对坐标鼠标移动输入（虚拟桌面坐标，0..65535）。
///
/// 必须走 `SendInput` 而不是 `SetCursorPos`：后者只改光标位置，不产生完整的鼠标输入事件，
/// Win11 任务栏（XAML/pointer）等依赖真实输入事件的控件收不到悬停/进入反馈。
fn absolute_move_input(ax: i32, ay: i32) -> WinInput {
    WinInput {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MouseInput {
                dx: ax,
                dy: ay,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MouseInput {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HardwareInput {
    u_msg: u32,
    w_param_l: u16,
    w_param_h: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union InputUnion {
    mi: MouseInput,
    ki: KeybdInput,
    hi: HardwareInput,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinInput {
    r#type: u32,
    u: InputUnion,
}

type SendInputFn = unsafe extern "system" fn(u32, *const WinInput, i32) -> u32;
type SetCursorPosFn = unsafe extern "system" fn(i32, i32) -> i32;
type GetCursorPosFn = unsafe extern "system" fn(*mut WinPoint) -> i32;
type GetSystemMetricsFn = unsafe extern "system" fn(i32) -> i32;
type MapVirtualKeyFn = unsafe extern "system" fn(u32, u32) -> u32;
type LockWorkStationFn = unsafe extern "system" fn() -> i32;
type OpenInputDesktopFn = unsafe extern "system" fn(u32, i32, u32) -> usize;
type SetThreadDesktopFn = unsafe extern "system" fn(usize) -> i32;
type CloseDesktopFn = unsafe extern "system" fn(usize) -> i32;
type SetThreadDpiCtxFn = unsafe extern "system" fn(isize) -> isize;
type MonitorEnumProc = unsafe extern "system" fn(isize, isize, *const WinRect, isize) -> i32;
type EnumDisplayMonitorsFn =
    unsafe extern "system" fn(isize, *const WinRect, MonitorEnumProc, isize) -> i32;
type CreateSyntheticPointerDeviceFn = unsafe extern "system" fn(
    windows::Win32::UI::WindowsAndMessaging::POINTER_INPUT_TYPE,
    u32,
    windows::Win32::UI::Controls::POINTER_FEEDBACK_MODE,
) -> HSYNTHETICPOINTERDEVICE;
type InjectSyntheticPointerInputFn = unsafe extern "system" fn(
    HSYNTHETICPOINTERDEVICE,
    *const POINTER_TYPE_INFO,
    u32,
) -> windows::core::BOOL;
type DestroySyntheticPointerDeviceFn = unsafe extern "system" fn(HSYNTHETICPOINTERDEVICE);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinPoint {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

struct User32InputApi {
    send_input: SendInputFn,
    set_cursor_pos: Option<SetCursorPosFn>,
    get_cursor_pos: Option<GetCursorPosFn>,
    get_system_metrics: Option<GetSystemMetricsFn>,
    map_virtual_key: Option<MapVirtualKeyFn>,
    lock_workstation: Option<LockWorkStationFn>,
    open_input_desktop: Option<OpenInputDesktopFn>,
    set_thread_desktop: Option<SetThreadDesktopFn>,
    close_desktop: Option<CloseDesktopFn>,
    set_thread_dpi_ctx: Option<SetThreadDpiCtxFn>,
    enum_display_monitors: Option<EnumDisplayMonitorsFn>,
    create_synthetic_pointer: Option<CreateSyntheticPointerDeviceFn>,
    inject_synthetic_pointer: Option<InjectSyntheticPointerInputFn>,
    destroy_synthetic_pointer: Option<DestroySyntheticPointerDeviceFn>,
}

/// RAII 桌面句柄状态：线程退出（thread_local 析构）时自动 CloseDesktop，避免泄漏 HDESK。
struct ThreadDesktop {
    handle: usize,
    close: Option<CloseDesktopFn>,
}
impl Drop for ThreadDesktop {
    fn drop(&mut self) {
        if self.handle != 0 {
            if let Some(close) = self.close {
                unsafe {
                    let _ = close(self.handle);
                }
            }
        }
    }
}
thread_local! {
    /// 本线程当前附着的输入桌面句柄（0 表示尚未附着）。
    /// 锁屏/屏保/UAC/息屏唤醒后会切换桌面，旧句柄失效，失败时需重附着并关闭旧句柄。
    static THREAD_DESKTOP: std::cell::RefCell<ThreadDesktop> =
        const { std::cell::RefCell::new(ThreadDesktop { handle: 0, close: None }) };
    /// 上次校验「线程桌面仍是当前输入桌面」的时刻（低频自检，避免每个输入事件都查）。
    static LAST_DESKTOP_CHECK: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// 判断当前进程是否允许附着到指定的输入桌面：
/// - 普通用户令牌：仅允许 `Default`（避免锁屏期间被切进安全桌面后解锁失效）；
/// - `SYSTEM` 控制台代理：允许在 `Default` 与 `Winlogon`（登录/锁屏/UAC 桌面）间动态切换。
fn should_attach_input_desktop(input_name: &str, can_access_secure_desktop: bool) -> bool {
    input_name.eq_ignore_ascii_case("default")
        || (can_access_secure_desktop && input_name.eq_ignore_ascii_case("winlogon"))
}

/// 供采集线程在 `SYSTEM` 模式下无条件重新附着到当前允许的输入桌面（`Default` 或 `Winlogon`），
/// 防止登录切换瞬间受 250ms 节流影响仍挂在旧桌面上导致重建采集失败。
/// 返回 `true` 表示当前线程已确认附着到最新输入桌面；返回 `false` 时调用方应上报瞬态
/// `AccessLost`，交由采集监督线程销毁旧线程并在全新的 OS 线程上重建。
pub fn ensure_capture_thread_desktop() -> bool {
    if !crate::win::session::current_process_is_system() {
        return true;
    }
    let Some(a) = api() else {
        crate::log_diag("[rd-capture] ensure_capture_thread_desktop: user32 api unavailable");
        return false;
    };
    let Some(input_name) = crate::win::dxgi::input_desktop_name() else {
        crate::log_diag(
            "[rd-capture] ensure_capture_thread_desktop: input_desktop_name unavailable",
        );
        return false;
    };
    if !reattach_thread_on_input_desktop(a) {
        let err = unsafe { windows::Win32::Foundation::GetLastError().0 };
        let thread_name = crate::win::dxgi::thread_desktop_name();
        crate::log_diag(&format!(
            "[rd-capture] SetThreadDesktop failed input={input_name} thread={thread_name:?} win32_err={err}"
        ));
        return false;
    }
    let thread_name = crate::win::dxgi::thread_desktop_name();
    let matched = thread_name
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case(&input_name));
    if !matched {
        crate::log_diag(&format!(
            "[rd-capture] thread desktop mismatch after reattach input={input_name} thread={thread_name:?}"
        ));
    }
    matched
}

/// 强制重新附着当前线程到最新活跃输入桌面（释放旧桌面句柄，防止锁屏/UAC/息屏后输入永久失效）。
fn reattach_thread_on_input_desktop(api: &User32InputApi) -> bool {
    let can_secure = crate::win::session::current_process_is_system();
    let Some(input_name) = crate::win::dxgi::input_desktop_name() else {
        return false;
    };
    if !should_attach_input_desktop(&input_name, can_secure) {
        return false;
    }
    let (Some(open_input), Some(set_thread)) = (api.open_input_desktop, api.set_thread_desktop)
    else {
        return false;
    };
    unsafe {
        // 必须包含 DESKTOP_JOURNALPLAYBACK(0x0020)（此处与 session.rs 对齐取 DESKTOP_ALL_ACCESS=0x01FF）：
        // 仅用 0x0181(READOBJECTS|WRITEOBJECTS|SWITCHDESKTOP) 时 SetThreadDesktop 会成功，
        // 但随后的 SendInput 会稳定返回 0 并报 ERROR_ACCESS_DENIED(5)。
        let desktop = open_input(0, 0, 0x01FF);
        if desktop == 0 {
            return false;
        }
        let ok = set_thread(desktop) != 0;
        if ok {
            THREAD_DESKTOP.with(|slot| {
                let mut state = slot.borrow_mut();
                let prev = state.handle;
                state.handle = desktop;
                state.close = api.close_desktop;
                if prev != 0 && prev != desktop {
                    if let Some(close_fn) = api.close_desktop {
                        let _ = close_fn(prev);
                    }
                }
            });
        } else if let Some(close_fn) = api.close_desktop {
            let _ = close_fn(desktop);
        }
        ok
    }
}

/// 把当前（工作）线程附着到输入桌面。首次调用附着；之后每 250ms 自检一次线程桌面
/// 是否仍与当前输入桌面一致（支持 `SYSTEM` 在 `Winlogon` ↔ `Default` 间快速切换），
/// 注入失败时仍由调用方立即触发重附着。
fn ensure_thread_on_input_desktop(api: &User32InputApi) {
    let already = THREAD_DESKTOP.with(|slot| slot.borrow().handle != 0);
    if !already {
        let _ = reattach_thread_on_input_desktop(api);
        return;
    }
    let due = LAST_DESKTOP_CHECK.with(|last| {
        let now = std::time::Instant::now();
        let due = last
            .get()
            .is_none_or(|t| now.duration_since(t) >= std::time::Duration::from_millis(250));
        if due {
            last.set(Some(now));
        }
        due
    });
    if !due {
        return;
    }
    let can_secure = crate::win::session::current_process_is_system();
    let Some(input_name) = crate::win::dxgi::input_desktop_name() else {
        return;
    };
    if !should_attach_input_desktop(&input_name, can_secure) {
        return;
    }
    let thread_matches = crate::win::dxgi::thread_desktop_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(&input_name));
    if !thread_matches && reattach_thread_on_input_desktop(api) {
        crate::log_diag(&format!(
            "[rd-host-input] thread re-attached to {input_name} desktop after desktop switch"
        ));
    }
}

unsafe fn sym<T: Copy>(module: windows::Win32::Foundation::HMODULE, name: PCSTR) -> Option<T> {
    let p = GetProcAddress(module, name)?;
    Some(std::mem::transmute_copy::<_, T>(&p))
}

fn api() -> Option<&'static User32InputApi> {
    static API: OnceLock<Option<User32InputApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let user = LoadLibraryW(w!("user32.dll")).ok()?;
        Some(User32InputApi {
            send_input: sym(user, s!("SendInput"))?,
            set_cursor_pos: sym(user, s!("SetCursorPos")),
            get_cursor_pos: sym(user, s!("GetCursorPos")),
            get_system_metrics: sym(user, s!("GetSystemMetrics")),
            map_virtual_key: sym(user, s!("MapVirtualKeyW")),
            lock_workstation: sym(user, s!("LockWorkStation")),
            open_input_desktop: sym(user, s!("OpenInputDesktop")),
            set_thread_desktop: sym(user, s!("SetThreadDesktop")),
            close_desktop: sym(user, s!("CloseDesktop")),
            set_thread_dpi_ctx: sym(user, s!("SetThreadDpiAwarenessContext")),
            enum_display_monitors: sym(user, s!("EnumDisplayMonitors")),
            create_synthetic_pointer: sym(user, s!("CreateSyntheticPointerDevice")),
            inject_synthetic_pointer: sym(user, s!("InjectSyntheticPointerInput")),
            destroy_synthetic_pointer: sym(user, s!("DestroySyntheticPointerDevice")),
        })
    })
    .as_ref()
}

/// RD8：执行系统电源/锁屏动作（由 Host 策略闸门前置校验权限后调用）。
pub fn execute_system_action(action: crate::session::SystemActionKind) -> Result<String, String> {
    use crate::session::SystemActionKind;
    match action {
        SystemActionKind::Lock => {
            let a = api().ok_or_else(|| "user32.dll unavailable".to_string())?;
            let f = a
                .lock_workstation
                .ok_or_else(|| "LockWorkStation unavailable".to_string())?;
            if unsafe { f() } != 0 {
                Ok("workstation locked".into())
            } else {
                Err("LockWorkStation failed".into())
            }
        }
        SystemActionKind::Logoff => run_shutdown(&["/l"], "logoff initiated"),
        SystemActionKind::Restart => run_shutdown(
            &["/r", "/t", "5", "/c", "MobiHop Remote Desktop restart"],
            "restart scheduled in 5s",
        ),
        SystemActionKind::Shutdown => run_shutdown(
            &["/s", "/t", "5", "/c", "MobiHop Remote Desktop shutdown"],
            "shutdown scheduled in 5s",
        ),
    }
}

fn run_shutdown(args: &[&str], ok_msg: &str) -> Result<String, String> {
    // P1-20：不依赖可能被环境白名单清空的 SystemRoot，直接查系统目录。
    extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, len: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sysdir = if n > 0 && n < buf.len() {
        String::from_utf16_lossy(&buf[..n])
    } else {
        std::env::var("SystemRoot")
            .map(|r| format!("{r}\\System32"))
            .unwrap_or_else(|_| "C:\\Windows\\System32".into())
    };
    let exe = format!("{sysdir}\\shutdown.exe");
    let status = std::process::Command::new(exe)
        .args(args)
        .status()
        .map_err(|e| format!("shutdown.exe failed: {e}"))?;
    if status.success() {
        Ok(ok_msg.into())
    } else {
        Err(format!("shutdown.exe exited with {:?}", status.code()))
    }
}

/// Wave 4：单个活跃触点的最近一次坐标与压力（用于组提交时补全其余触点状态）。
#[derive(Debug, Clone, Copy)]
struct TouchContact {
    remote_id: u32,
    px: i32,
    py: i32,
    pressure: f64,
}

/// Wave 4：按笔当前是否处于接触态，计算本次合成指针 flags 与更新后的接触状态。
///
/// `InjectSyntheticPointerInput` 要求笔悬停（非接触）包不能带 `INCONTACT`，且
/// `penMask=0 / pressure=0`；接触包才带压力/倾角数据。纯函数便于单测覆盖。
fn pen_flags_for(phase: PointerPhase, in_contact: bool) -> (u32, bool) {
    match phase {
        PointerPhase::Down => (
            POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
            true,
        ),
        PointerPhase::Move if in_contact => (
            POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
            true,
        ),
        PointerPhase::Move | PointerPhase::Hover => {
            (POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE, false)
        }
        PointerPhase::HoverEnd => (POINTER_FLAG_UPDATE, false),
        PointerPhase::Up => (POINTER_FLAG_UP, false),
        PointerPhase::Cancel => (POINTER_FLAG_UP | POINTER_FLAG_CANCELED, false),
    }
}

pub struct WinInputBackend {
    geometry: DisplayGeometry,
    /// 全部显示器（与 `geometry` 同一 DXGI 物理坐标系），供热切换时重建几何。
    displays: Vec<DisplayInfo>,
    /// 当前生效显示器序号的共享原子（与采集源共用同一 Arc）；`None` 时不跟随切换。
    active: Option<Arc<AtomicU32>>,
    active_index: u32,
    /// 坐标映射诊断剩余条数（前几次 MouseMove 写 stderr 落 desktop.log，
    /// 用于真机比对查看器归一化值与宿主绝对值是否同源）。
    diag_left: u32,
    /// 最近一次读到的实时屏幕布局签名 `(x, y, w, h, monitor_count)`（PMv2 物理像素）。
    /// 分辨率/DPI/显示器数量变化时签名改变，触发按实时几何重建映射。
    last_layout: Option<(i32, i32, u32, u32, i32)>,
    /// 最近一次几何刷新时刻（兜底：即使签名相同也每 2s 复核一次布局）。
    last_refresh_at: Instant,
    touch_device: Option<isize>,
    pen_device: Option<isize>,
    /// 查看器 pointerId → 合成触摸设备槽位（0..MAX_SYNTHETIC_TOUCH）。
    touch_slots: HashMap<u32, u32>,
    /// 当前主触点（合成设备要求第一个接触点标记 PRIMARY）。
    primary_touch: Option<u32>,
    /// Wave 4：活跃触点（槽位 → 坐标/压力），每次注入按整组提交所有触点状态。
    touch_contacts: BTreeMap<u32, TouchContact>,
    /// Wave 4：手写笔是否处于接触态（区分悬停与接触）。
    pen_in_contact: bool,
    /// 平滑滚轮累积余量（单位：滚轮 1/120 格）。
    wheel_accum_x: f64,
    wheel_accum_y: f64,
}

unsafe extern "system" fn collect_monitor_rect(
    _hmon: isize,
    _hdc: isize,
    rect: *const WinRect,
    lparam: isize,
) -> i32 {
    if !rect.is_null() && lparam != 0 {
        let r = *rect;
        let w = (r.right - r.left).max(0) as u32;
        let h = (r.bottom - r.top).max(0) as u32;
        if w > 0 && h > 0 {
            let out = &mut *(lparam as *mut Vec<(i32, i32, u32, u32)>);
            out.push((r.left, r.top, w, h));
        }
    }
    1
}

/// 在 PER_MONITOR_AWARE_V2 上下文下通过 `EnumDisplayMonitors` 枚举 Windows 真实虚拟桌面的
/// 全部活动显示器物理矩形（包含 DXGI 未枚举到的副屏/扩展坞/虚拟屏）。
pub(crate) fn enum_win32_monitor_rects() -> Vec<(i32, i32, u32, u32)> {
    enum_win32_monitor_rects_inner(false)
}

fn enum_win32_monitor_rects_inner(log_details: bool) -> Vec<(i32, i32, u32, u32)> {
    let Some(a) = api() else {
        return Vec::new();
    };
    ensure_thread_on_input_desktop(a);
    let Some(enum_fn) = a.enum_display_monitors else {
        return Vec::new();
    };
    let prev_dpi = a.set_thread_dpi_ctx.map(|f| unsafe { f(-4) }); // PER_MONITOR_AWARE_V2
    let mut rects: Vec<(i32, i32, u32, u32)> = Vec::new();
    unsafe {
        let _ = enum_fn(
            0,
            std::ptr::null(),
            collect_monitor_rect,
            (&mut rects as *mut Vec<(i32, i32, u32, u32)>) as isize,
        );
    }
    if log_details {
        if let Some(sm) = a.get_system_metrics {
            unsafe {
                let sm_x = sm(76); // SM_XVIRTUALSCREEN
                let sm_y = sm(77); // SM_YVIRTUALSCREEN
                let sm_w = sm(78); // SM_CXVIRTUALSCREEN
                let sm_h = sm(79); // SM_CYVIRTUALSCREEN
                let sm_n = sm(80); // SM_CMONITORS
                crate::log_diag(&format!(
                    "[rd-host-input] sm_monitors={sm_n} sm_virtual=({sm_x},{sm_y},{sm_w}x{sm_h})"
                ));
            }
        }
    }
    if let (Some(f), Some(prev)) = (a.set_thread_dpi_ctx, prev_dpi) {
        if prev != 0 {
            unsafe {
                let _ = f(prev);
            }
        }
    }
    rects
}

/// 查询当前桌面真实虚拟屏幕矩形 `(x, y, width, height)`（物理像素）。
///
/// 必须在 `PER_MONITOR_AWARE_V2` 线程上下文调用：`SendInput` 的
/// `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` 归一化正是以该矩形为基准。
fn live_virtual_screen_bounds(api: &User32InputApi) -> Option<(i32, i32, u32, u32)> {
    let sm = api.get_system_metrics?;
    let (x, y, w, h) = unsafe { (sm(76), sm(77), sm(78), sm(79)) };
    if w <= 1 || h <= 1 {
        return None;
    }
    Some((x, y, w as u32, h as u32))
}

/// 外部（dxgi 兜底枚举）读取实时物理虚拟屏幕矩形；自带 PMv2 线程上下文。
pub(crate) fn live_virtual_screen_bounds_pub() -> Option<(i32, i32, u32, u32)> {
    let a = api()?;
    ensure_thread_on_input_desktop(a);
    let prev_dpi = a.set_thread_dpi_ctx.map(|f| unsafe { f(-4) });
    let bounds = live_virtual_screen_bounds(a);
    if let (Some(f), Some(prev)) = (a.set_thread_dpi_ctx, prev_dpi) {
        if prev != 0 {
            unsafe {
                let _ = f(prev);
            }
        }
    }
    bounds
}

/// 判断虚拟屏幕矩形是否完整覆盖目标显示器矩形。
fn bounds_cover_display(bounds: (i32, i32, u32, u32), display: (i32, i32, u32, u32)) -> bool {
    let (bx, by, bw, bh) = bounds;
    let (dx, dy, dw, dh) = display;
    dx >= bx
        && dy >= by
        && dx.saturating_add(dw as i32) <= bx.saturating_add(bw as i32)
        && dy.saturating_add(dh as i32) <= by.saturating_add(bh as i32)
}

/// 由全部显示器的物理矩形并集构造目标显示器的输入几何。
///
/// 同时合并 `EnumDisplayMonitors`（在 `PER_MONITOR_AWARE_V2` 下返回全部物理屏，含 DXGI
/// 未枚举的异构/扩展坞副屏）与 DXGI 枚举结果：
/// - 解决「双屏机 DXGI 只枚举到 1 块屏，导致 `virtual` 少算副屏、点击全部偏向右/右上」；
/// - 若 `EnumDisplayMonitors` 因旧环境 DPI 感知失败返回小于 DXGI 物理尺寸的虚拟化矩形，
///   自动忽略该条并仅取物理尺寸，杜绝混算缩放错位。
/// - 虚拟桌面边界优先采用当前桌面真实的 `SM_*VIRTUALSCREEN`：DXGI 可能枚举到未参与当前
///   桌面的虚拟/停用显示器，若直接求并集会让虚拟桌面宽高偏大，SendInput 归一化坐标被压缩，
///   表现为远端响应位置整体偏左上（上方最明显）。
fn geometry_for_displays(displays: &[DisplayInfo], info: &DisplayInfo) -> DisplayGeometry {
    geometry_for_displays_inner(displays, info, true)
}

fn geometry_for_displays_inner(
    displays: &[DisplayInfo],
    info: &DisplayInfo,
    log_details: bool,
) -> DisplayGeometry {
    let target = (info.x, info.y, info.width.max(1), info.height.max(1));
    let mut rects: Vec<(i32, i32, u32, u32)> = displays
        .iter()
        .map(|d| (d.x, d.y, d.width, d.height))
        .collect();
    let dxgi_bounds = DisplayGeometry::virtual_bounds(&rects);
    let win32_rects = enum_win32_monitor_rects_inner(log_details);
    if !win32_rects.is_empty() {
        let win32_bounds = DisplayGeometry::virtual_bounds(&win32_rects);
        // 仅当 Win32 枚举的物理总范围不少于 DXGI 范围时采用（排除 DPI 虚拟化缩小）。
        if win32_bounds.2 >= dxgi_bounds.2 && win32_bounds.3 >= dxgi_bounds.3 {
            if log_details {
                crate::log_diag(&format!(
                    "[rd-host-input] win32_monitors={} bounds=({},{},{}x{})",
                    win32_rects
                        .iter()
                        .map(|(x, y, w, h)| format!("({x},{y},{w}x{h})"))
                        .collect::<Vec<_>>()
                        .join(" "),
                    win32_bounds.0,
                    win32_bounds.1,
                    win32_bounds.2,
                    win32_bounds.3
                ));
            }
            rects.extend(win32_rects);
        }
    }
    let union_bounds = DisplayGeometry::virtual_bounds(&rects);
    let live_bounds = api().and_then(|a| {
        ensure_thread_on_input_desktop(a);
        let prev_dpi = a.set_thread_dpi_ctx.map(|f| unsafe { f(-4) });
        let bounds = live_virtual_screen_bounds(a);
        if let (Some(f), Some(prev)) = (a.set_thread_dpi_ctx, prev_dpi) {
            if prev != 0 {
                unsafe {
                    let _ = f(prev);
                }
            }
        }
        bounds
    });
    let bounds = match live_bounds {
        Some(b) if bounds_cover_display(b, target) => b,
        _ => union_bounds,
    };
    if log_details {
        if let Some(b) = live_bounds {
            if b != union_bounds {
                crate::log_diag(&format!(
                    "[rd-host-input] virtual bounds mismatch: live=({},{},{}x{}) union=({},{},{}x{}) -> use live",
                    b.0, b.1, b.2, b.3, union_bounds.0, union_bounds.1, union_bounds.2, union_bounds.3
                ));
            }
        }
    }
    DisplayGeometry::for_display_in_virtual(target, bounds)
}

impl WinInputBackend {
    pub fn for_display(display: &DisplayInfo) -> Result<Self, String> {
        api().ok_or_else(|| "user32.dll SendInput unavailable".to_string())?;
        Ok(Self {
            geometry: geometry_for_displays(std::slice::from_ref(display), display),
            displays: vec![display.clone()],
            active: None,
            active_index: display.index,
            diag_left: 8,
            last_layout: Self::live_layout_signature(),
            last_refresh_at: Instant::now(),
            touch_device: None,
            pen_device: None,
            touch_slots: HashMap::new(),
            primary_touch: None,
            touch_contacts: BTreeMap::new(),
            pen_in_contact: false,
            wheel_accum_x: 0.0,
            wheel_accum_y: 0.0,
        })
    }

    /// 多显示器构造：虚拟桌面取全部 DXGI 矩形的并集，且跟随 `active` 热切换
    /// （旧实现几何在被控启动时钉死在首块屏，切到另一块屏后坐标整体错位）。
    pub fn for_displays(
        displays: Vec<DisplayInfo>,
        active: Arc<AtomicU32>,
    ) -> Result<Self, String> {
        let _ = api().ok_or_else(|| "user32.dll SendInput unavailable".to_string())?;
        let idx = active.load(Ordering::Acquire);
        let info = displays
            .iter()
            .find(|d| d.index == idx)
            .or_else(|| displays.first())
            .ok_or_else(|| "no_such_display: no displays available".to_string())?
            .clone();
        let geometry = geometry_for_displays(&displays, &info);
        crate::log_diag(&format!(
            "[rd-host-input] geometry display=({},{},{}x{} dpi{}%) virtual=({},{},{}x{}) displays={}",
            geometry.x,
            geometry.y,
            geometry.width,
            geometry.height,
            info.dpi_scale_percent,
            geometry.virtual_x,
            geometry.virtual_y,
            geometry.virtual_width,
            geometry.virtual_height,
            displays
                .iter()
                .map(|d| format!("#{}@{},{}){}x{}{}%", d.index, d.x, d.y, d.width, d.height, d.dpi_scale_percent))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        Ok(Self {
            geometry,
            active_index: info.index,
            displays,
            active: Some(active),
            diag_left: 8,
            last_layout: Self::live_layout_signature(),
            last_refresh_at: Instant::now(),
            touch_device: None,
            pen_device: None,
            touch_slots: HashMap::new(),
            primary_touch: None,
            touch_contacts: BTreeMap::new(),
            pen_in_contact: false,
            wheel_accum_x: 0.0,
            wheel_accum_y: 0.0,
        })
    }

    /// 在 PER_MONITOR_AWARE_V2 下读取实时屏幕布局签名：物理虚拟屏幕矩形 + 显示器数。
    fn live_layout_signature() -> Option<(i32, i32, u32, u32, i32)> {
        let a = api()?;
        ensure_thread_on_input_desktop(a);
        let prev_dpi = a.set_thread_dpi_ctx.map(|f| unsafe { f(-4) });
        let sig = a.get_system_metrics.and_then(|sm| unsafe {
            let (x, y, w, h, n) = (sm(76), sm(77), sm(78), sm(79), sm(80));
            if w > 1 && h > 1 {
                Some((x, y, w as u32, h as u32, n))
            } else {
                None
            }
        });
        if let (Some(f), Some(prev)) = (a.set_thread_dpi_ctx, prev_dpi) {
            if prev != 0 {
                unsafe {
                    let _ = f(prev);
                }
            }
        }
        sig
    }

    /// 按**实时**桌面布局刷新目标显示器矩形与几何（启动时/切屏时各算一次远远不够）。
    ///
    /// 根因（v0.11.68 真机日志实证）：`self.displays` 是 Host 启动时的 DXGI 快照，远程桌面
    /// 会话重连、显示器模式切换或 DPI 变化后实际屏幕变成 2560×1440，而快照仍停在启动时的
    /// 2874×1458@200%。`norm → 像素` 仍按旧宽高放大（点 79% 算成 2269 而非 2021），
    /// 光标随距离线性偏移，看起来像「漂移」；1080p 下恰好与启动尺寸一致所以正常。
    /// 这里在每次处理事件前比对实时布局签名；一旦变化立即重新枚举 DXGI（暂时不可用则用
    /// Win32 显示器矩形兜底）并重建映射。每 2s 也会复核一次，覆盖多屏重排但并集不变的情况。
    fn refresh_geometry_live(&mut self) {
        let sig = Self::live_layout_signature();
        let idx = self
            .active
            .as_ref()
            .map(|a| a.load(Ordering::Acquire))
            .unwrap_or(self.active_index);
        let switched = idx != self.active_index;
        let layout_changed =
            matches!((self.last_layout, sig), (Some(old), Some(new)) if old != new);
        // 布局签名（SM_*VIRTUALSCREEN + SM_CMONITORS）已覆盖分辨率/缩放/显示器增删，
        // 仅作 15s 低频兜底复核多屏并集不变的重排，避免每 2s 同步跑 dxgi::list_displays()（~100ms）卡住输入。
        let periodic = self.last_refresh_at.elapsed() >= Duration::from_secs(15);
        if !switched && !layout_changed && !periodic {
            return;
        }
        let log_details = switched || layout_changed;
        self.last_refresh_at = Instant::now();
        if let Some(s) = sig {
            self.last_layout = Some(s);
        }
        self.active_index = idx;
        let prev = self.geometry;

        // 1) 优先实时 DXGI 枚举：反映分辨率/缩放/显示器增删后的最新物理矩形。
        let mut info: Option<DisplayInfo> = None;
        if let Some(list) = crate::win::dxgi::list_displays()
            .ok()
            .filter(|v| !v.is_empty())
        {
            let picked = list
                .iter()
                .find(|d| d.index == idx)
                .or_else(|| if list.len() == 1 { list.first() } else { None })
                .cloned();
            if let Some(p) = picked {
                self.displays = list;
                info = Some(p);
            }
        }
        // 2) DXGI 不可用（RDP 会话断开 / 锁屏期间输出消失）时用实时 Win32 显示器矩形兜底，
        //    仍能跟上 SM 虚拟屏幕给出的新尺寸，避免沿用启动旧尺寸。
        if info.is_none() {
            if let Some(mut base) = self
                .displays
                .iter()
                .find(|d| d.index == idx)
                .or_else(|| self.displays.first())
                .cloned()
            {
                let rects = enum_win32_monitor_rects();
                let cx = prev.x + prev.width as i32 / 2;
                let cy = prev.y + prev.height as i32 / 2;
                let picked = rects
                    .iter()
                    .find(|&&(rx, ry, rw, rh)| {
                        cx >= rx && cx < rx + rw as i32 && cy >= ry && cy < ry + rh as i32
                    })
                    .copied()
                    .or_else(|| {
                        if rects.len() == 1 {
                            rects.first().copied()
                        } else {
                            None
                        }
                    })
                    .or_else(|| sig.map(|(x, y, w, h, _)| (x, y, w, h)));
                if let Some((x, y, w, h)) = picked {
                    base.x = x;
                    base.y = y;
                    base.width = w.max(1);
                    base.height = h.max(1);
                    info = Some(base);
                }
            }
        }
        let Some(info) = info else { return };
        let geometry = geometry_for_displays_inner(&self.displays, &info, log_details);
        let changed = geometry.x != prev.x
            || geometry.y != prev.y
            || geometry.width != prev.width
            || geometry.height != prev.height
            || geometry.virtual_x != prev.virtual_x
            || geometry.virtual_y != prev.virtual_y
            || geometry.virtual_width != prev.virtual_width
            || geometry.virtual_height != prev.virtual_height;
        if changed {
            self.diag_left = 8;
            crate::log_diag(&format!(
                "[rd-host-input] geometry refreshed{}: display=({},{},{}x{}) virtual=({},{},{}x{}) (was {}x{} virt {}x{})",
                if switched { " (display switch)" } else { "" },
                geometry.x,
                geometry.y,
                geometry.width,
                geometry.height,
                geometry.virtual_x,
                geometry.virtual_y,
                geometry.virtual_width,
                geometry.virtual_height,
                prev.width,
                prev.height,
                prev.virtual_width,
                prev.virtual_height,
            ));
        }
        self.geometry = geometry;
    }

    /// 归一化坐标 → 目标显示器物理像素坐标。
    fn norm_to_pixel(&self, x: f64, y: f64) -> (i32, i32) {
        let nx = x.clamp(0.0, 1.0);
        let ny = y.clamp(0.0, 1.0);
        (
            (self.geometry.x as f64 + nx * self.geometry.width.saturating_sub(1) as f64).round()
                as i32,
            (self.geometry.y as f64 + ny * self.geometry.height.saturating_sub(1) as f64).round()
                as i32,
        )
    }

    /// 懒创建合成触摸/笔设备（依赖 Windows 10 1809+ 的 user32 导出；不可用时返回 None）。
    fn ensure_pointer_device(&mut self, kind: PointerKind) -> Option<HSYNTHETICPOINTERDEVICE> {
        let existing = match kind {
            PointerKind::Touch => self.touch_device,
            PointerKind::Pen => self.pen_device,
        };
        if let Some(raw) = existing {
            return Some(HSYNTHETICPOINTERDEVICE(raw as *mut std::ffi::c_void));
        }
        let a = api()?;
        let create = a.create_synthetic_pointer?;
        let (pt, max) = match kind {
            PointerKind::Touch => (PT_TOUCH, MAX_SYNTHETIC_TOUCH),
            PointerKind::Pen => (PT_PEN, 1),
        };
        let dev = unsafe { create(pt, max, POINTER_FEEDBACK_DEFAULT) };
        if dev.is_invalid() {
            crate::log_diag(&format!(
                "[rd-host-input] CreateSyntheticPointerDevice failed for {kind:?}: {}",
                unsafe { windows::Win32::Foundation::GetLastError() }.0
            ));
            return None;
        }
        match kind {
            PointerKind::Touch => self.touch_device = Some(dev.0 as isize),
            PointerKind::Pen => self.pen_device = Some(dev.0 as isize),
        }
        Some(dev)
    }

    /// 注入触控/笔指针事件（Windows `CreateSyntheticPointerDevice` + `InjectSyntheticPointerInput`）。
    ///
    /// Wave 4：触控必须整组提交所有活跃触点（否则多指手势只看到单点）；笔区分悬停与接触态。
    #[allow(clippy::too_many_arguments)]
    fn inject_pointer(
        &mut self,
        kind: PointerKind,
        pointer_id: u32,
        phase: PointerPhase,
        x: f64,
        y: f64,
        pressure: f64,
        tilt_x: f64,
        tilt_y: f64,
    ) -> Result<(), String> {
        match kind {
            PointerKind::Touch => self.inject_touch(pointer_id, phase, x, y, pressure),
            PointerKind::Pen => self.inject_pen(phase, x, y, pressure, tilt_x, tilt_y),
        }
    }

    fn touch_pointer_info(
        &self,
        slot: u32,
        flags: u32,
        contact: TouchContact,
    ) -> POINTER_TYPE_INFO {
        let pixel = POINT {
            x: contact.px,
            y: contact.py,
        };
        let pressure_u32 = (contact.pressure.clamp(0.0, 1.0) * 1024.0).round() as u32;
        let radius = (self.geometry.width.min(self.geometry.height) / 100).max(4) as i32;
        POINTER_TYPE_INFO {
            r#type: PT_TOUCH,
            Anonymous: POINTER_TYPE_INFO_0 {
                touchInfo: POINTER_TOUCH_INFO {
                    pointerInfo: POINTER_INFO {
                        pointerType: PT_TOUCH,
                        pointerId: slot,
                        pointerFlags: POINTER_FLAGS(flags),
                        ptPixelLocation: pixel,
                        ptPixelLocationRaw: pixel,
                        ..Default::default()
                    },
                    touchFlags: 0,
                    touchMask: TOUCH_MASK_CONTACTAREA
                        | TOUCH_MASK_ORIENTATION
                        | TOUCH_MASK_PRESSURE,
                    rcContact: RECT {
                        left: contact.px - radius,
                        top: contact.py - radius,
                        right: contact.px + radius,
                        bottom: contact.py + radius,
                    },
                    rcContactRaw: RECT {
                        left: contact.px - radius,
                        top: contact.py - radius,
                        right: contact.px + radius,
                        bottom: contact.py + radius,
                    },
                    orientation: 90,
                    pressure: pressure_u32,
                },
            },
        }
    }

    fn refresh_primary_touch(&mut self) {
        if let Some(p) = self.primary_touch {
            if self.touch_contacts.values().any(|c| c.remote_id == p) {
                return;
            }
        }
        // 主触点抬起/失效后，由剩余触点中槽位最靠前者继任。
        self.primary_touch = self.touch_contacts.values().next().map(|c| c.remote_id);
    }

    fn inject_touch(
        &mut self,
        pointer_id: u32,
        phase: PointerPhase,
        x: f64,
        y: f64,
        pressure: f64,
    ) -> Result<(), String> {
        // 触控没有悬停态：忽略笔专用的 Hover/HoverEnd。
        if matches!(phase, PointerPhase::Hover | PointerPhase::HoverEnd) {
            return Ok(());
        }
        let a = api().ok_or_else(|| "user32.dll unavailable".to_string())?;
        ensure_thread_on_input_desktop(a);
        let Some(inject) = a.inject_synthetic_pointer else {
            // 旧系统没有合成指针 API：触控/笔事件静默忽略，鼠标键盘主路径不受影响。
            return Ok(());
        };
        let (px, py) = self.norm_to_pixel(x, y);
        let mut new_slot = false;
        let slot = match phase {
            PointerPhase::Down => {
                if let Some(&s) = self.touch_slots.get(&pointer_id) {
                    s
                } else {
                    let Some(free) = (0..MAX_SYNTHETIC_TOUCH)
                        .find(|cand| !self.touch_slots.values().any(|v| v == cand))
                    else {
                        // 槽位已满：忽略新按下的触点，不影响已有触点。
                        return Ok(());
                    };
                    self.touch_slots.insert(pointer_id, free);
                    new_slot = true;
                    free
                }
            }
            PointerPhase::Move | PointerPhase::Up | PointerPhase::Cancel => {
                match self.touch_slots.get(&pointer_id) {
                    Some(&s) => s,
                    None => return Ok(()),
                }
            }
            _ => return Ok(()),
        };
        if matches!(phase, PointerPhase::Down | PointerPhase::Move) {
            self.touch_contacts.insert(
                slot,
                TouchContact {
                    remote_id: pointer_id,
                    px,
                    py,
                    pressure,
                },
            );
        } else {
            // Up/Cancel 时缺失历史坐标（异常序列）：用本次坐标补一个临时触点以完成抬起注入。
            self.touch_contacts.entry(slot).or_insert(TouchContact {
                remote_id: pointer_id,
                px,
                py,
                pressure,
            });
        }
        if phase == PointerPhase::Down && self.primary_touch.is_none() {
            self.primary_touch = Some(pointer_id);
        }
        let current_flags = match phase {
            PointerPhase::Down => POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
            PointerPhase::Move => {
                POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT
            }
            PointerPhase::Up => POINTER_FLAG_UP,
            PointerPhase::Cancel => POINTER_FLAG_UP | POINTER_FLAG_CANCELED,
            _ => return Ok(()),
        };
        // 整组提交：本次事件触点用当前 phase flags，其余活跃触点补 UPDATE/INRANGE/INCONTACT
        // 及其最近坐标，主触点排数组首位并带 PRIMARY。
        let primary = self.primary_touch;
        let mut entries: Vec<(u32, TouchContact)> =
            self.touch_contacts.iter().map(|(&s, &c)| (s, c)).collect();
        entries.sort_by_key(|(s, c)| (Some(c.remote_id) != primary, *s));
        let infos: Vec<POINTER_TYPE_INFO> = entries
            .iter()
            .map(|(s, c)| {
                let mut flags = if *s == slot {
                    current_flags
                } else {
                    POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT
                };
                if Some(c.remote_id) == primary {
                    flags |= POINTER_FLAG_PRIMARY;
                }
                self.touch_pointer_info(*s, flags, *c)
            })
            .collect();
        let Some(device) = self.ensure_pointer_device(PointerKind::Touch) else {
            if new_slot {
                self.touch_slots.remove(&pointer_id);
                self.touch_contacts.remove(&slot);
            }
            self.refresh_primary_touch();
            return Ok(());
        };
        let ok = unsafe { inject(device, infos.as_ptr(), infos.len() as u32) };
        if !ok.as_bool() {
            crate::log_diag(&format!(
                "[rd-host-input] InjectSyntheticPointerInput failed kind=Touch phase={phase:?} err={}",
                unsafe { windows::Win32::Foundation::GetLastError() }.0
            ));
            // 新按下的触点注入失败：回滚槽位与触点，避免留下永不抬起的幽灵触点。
            if new_slot {
                self.touch_slots.remove(&pointer_id);
                self.touch_contacts.remove(&slot);
                self.refresh_primary_touch();
            }
            return Ok(());
        }
        if matches!(phase, PointerPhase::Up | PointerPhase::Cancel) {
            self.touch_slots.remove(&pointer_id);
            self.touch_contacts.remove(&slot);
            self.refresh_primary_touch();
        }
        Ok(())
    }

    fn inject_pen(
        &mut self,
        phase: PointerPhase,
        x: f64,
        y: f64,
        pressure: f64,
        tilt_x: f64,
        tilt_y: f64,
    ) -> Result<(), String> {
        let a = api().ok_or_else(|| "user32.dll unavailable".to_string())?;
        ensure_thread_on_input_desktop(a);
        let Some(inject) = a.inject_synthetic_pointer else {
            return Ok(());
        };
        let (px, py) = self.norm_to_pixel(x, y);
        let (flags, new_contact) = pen_flags_for(phase, self.pen_in_contact);
        let pixel = POINT { x: px, y: py };
        let (pen_mask, pressure_u32) = if new_contact {
            (
                PEN_MASK_PRESSURE | PEN_MASK_TILT_X | PEN_MASK_TILT_Y,
                (pressure.clamp(0.0, 1.0) * 1024.0).round() as u32,
            )
        } else {
            // 悬停/离开：不携带压力与倾角数据。
            (0, 0)
        };
        let info = POINTER_TYPE_INFO {
            r#type: PT_PEN,
            Anonymous: POINTER_TYPE_INFO_0 {
                penInfo: POINTER_PEN_INFO {
                    pointerInfo: POINTER_INFO {
                        pointerType: PT_PEN,
                        pointerId: 0,
                        pointerFlags: POINTER_FLAGS(flags),
                        ptPixelLocation: pixel,
                        ptPixelLocationRaw: pixel,
                        ..Default::default()
                    },
                    penFlags: 0,
                    penMask: pen_mask,
                    pressure: pressure_u32,
                    rotation: 0,
                    tiltX: tilt_x.round().clamp(-90.0, 90.0) as i32,
                    tiltY: tilt_y.round().clamp(-90.0, 90.0) as i32,
                },
            },
        };
        let Some(device) = self.ensure_pointer_device(PointerKind::Pen) else {
            return Ok(());
        };
        let ok = unsafe { inject(device, &info as *const POINTER_TYPE_INFO, 1) };
        if !ok.as_bool() {
            crate::log_diag(&format!(
                "[rd-host-input] InjectSyntheticPointerInput failed kind=Pen phase={phase:?} err={}",
                unsafe { windows::Win32::Foundation::GetLastError() }.0
            ));
            return Ok(());
        }
        self.pen_in_contact = new_contact;
        Ok(())
    }

    /// 平滑滚轮：把 CSS 像素增量累积成整数滚轮单位（120 为一格），按整数增量分片注入。
    fn apply_wheel_smooth(&mut self, dx: f64, dy: f64) -> Result<(), String> {
        const PX_PER_NOTCH: f64 = 100.0;
        let ux = self.wheel_accum_x + dx.clamp(-2000.0, 2000.0) * 120.0 / PX_PER_NOTCH;
        let uy = self.wheel_accum_y + dy.clamp(-2000.0, 2000.0) * 120.0 / PX_PER_NOTCH;
        let ix = ux.trunc() as i32;
        let iy = uy.trunc() as i32;
        self.wheel_accum_x = ux - ix as f64;
        self.wheel_accum_y = uy - iy as f64;
        // 浏览器 deltaY 正方向为向下；现有 MouseWheel 约定正值向上，所以取负。
        if iy != 0 {
            self.send(WinInput {
                r#type: INPUT_MOUSE,
                u: InputUnion {
                    mi: MouseInput {
                        dx: 0,
                        dy: 0,
                        mouse_data: (-iy) as u32,
                        dw_flags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            })?;
        }
        if ix != 0 {
            self.send(WinInput {
                r#type: INPUT_MOUSE,
                u: InputUnion {
                    mi: MouseInput {
                        dx: 0,
                        dy: 0,
                        mouse_data: ix as u32,
                        dw_flags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            })?;
        }
        Ok(())
    }

    fn send(&self, input: WinInput) -> Result<(), String> {
        self.send_batch(std::slice::from_ref(&input))
    }

    fn send_batch(&self, inputs: &[WinInput]) -> Result<(), String> {
        if inputs.is_empty() {
            return Ok(());
        }
        let a = api().ok_or_else(|| "user32.dll SendInput unavailable".to_string())?;
        ensure_thread_on_input_desktop(a);
        let count = inputs.len() as u32;
        let mut sent = unsafe {
            (a.send_input)(
                count,
                inputs.as_ptr(),
                std::mem::size_of::<WinInput>() as i32,
            )
        };
        if sent == 0 {
            // 锁屏/UAC/屏保/桌面切换后旧桌面句柄失效，重新附着到当前输入桌面并立即重试一次。
            if reattach_thread_on_input_desktop(a) {
                sent = unsafe {
                    (a.send_input)(
                        count,
                        inputs.as_ptr(),
                        std::mem::size_of::<WinInput>() as i32,
                    )
                };
                if sent > 0 {
                    crate::log_diag(&format!(
                        "[rd-host-input] SendInput recovered after desktop re-attach: sent={sent}"
                    ));
                }
            }
        }
        if sent == 0 {
            // 必须在调用 log_diag 之前读取 GetLastError，否则写日志文件会覆盖真实 Win32 错误码。
            let err = unsafe { windows::Win32::Foundation::GetLastError() }.0;
            static LAST_FAIL_LOG_MS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let now_ms = crate::session::now_epoch_ms();
            let prev = LAST_FAIL_LOG_MS.load(Ordering::Relaxed);
            if now_ms.saturating_sub(prev) >= 2000
                && LAST_FAIL_LOG_MS
                    .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                crate::log_diag(&format!(
                    "[rd-host-input] SendInput failed after desktop re-attach: Win32Error={err}"
                ));
            }
            return Err(format!(
                "SendInput rejected (UIPI / secure desktop), Win32Error={err}"
            ));
        }
        Ok(())
    }
}

impl InputBackend for WinInputBackend {
    fn apply(&mut self, event: &InputEvent) -> Result<(), String> {
        // 先按实时布局刷新几何（分辨率/DPI 变化或切屏后首次移动仍须精确落点）。
        self.refresh_geometry_live();
        match event {
            InputEvent::MouseMove { x, y } => {
                let nx = x.clamp(0.0, 1.0);
                let ny = y.clamp(0.0, 1.0);
                let px = (self.geometry.x as f64
                    + nx * (self.geometry.width.saturating_sub(1) as f64))
                    .round() as i32;
                let py = (self.geometry.y as f64
                    + ny * (self.geometry.height.saturating_sub(1) as f64))
                    .round() as i32;

                let a = api().ok_or_else(|| "user32.dll SendInput unavailable".to_string())?;
                ensure_thread_on_input_desktop(a);
                let prev_dpi = a.set_thread_dpi_ctx.map(|f| unsafe { f(-4) });

                // 主路径：SendInput 绝对移动（MOUSEEVENTF_MOVE | ABSOLUTE | VIRTUALDESK）。
                // 与真实鼠标一样产生完整输入事件（WM_MOUSEMOVE / WM_POINTERUPDATE / 低级钩子 /
                // TrackMouseEvent 悬停），Win11 任务栏等 XAML 控件才会给出悬浮选中反馈。
                // 旧实现用 SetCursorPos 只改光标位置，任务栏收不到输入事件所以没有任何悬浮反馈。
                //
                // 注意：绝不能在 SendInput 之后立刻 GetCursorPos 回读并「按像素偏差二次校准」。
                // SendInput 只是把事件异步入队，紧接着读到的位置可能仍是上一条移动的结果（甚至
                // 发送前位置）；把上一目标误当成本次落点后按差值重发，会把位移叠加放大，高频
                // 移动时光标在多个位置间乱跳、到处触发悬停反馈（v0.11.64 实测回归）。
                //
                // 归一化必须使用当前桌面真实虚拟屏幕（SM_*VIRTUALSCREEN，PMv2 物理像素）：
                // SendInput 内部按该矩形映射 0..65535。若用 DXGI 输出并集（可能含未参与桌面的
                // 虚拟/停用显示器）会得到偏大的虚拟桌面，归一化坐标被压缩，远端响应位置整体
                // 偏左上（上方最明显，v0.11.65 实测错位）。每帧读取实时指标还能跟上热插拔。
                let live_bounds = live_virtual_screen_bounds(a).filter(|b| {
                    px >= b.0
                        && py >= b.1
                        && px < b.0.saturating_add(b.2 as i32)
                        && py < b.1.saturating_add(b.3 as i32)
                });
                let used_bounds = live_bounds.unwrap_or((
                    self.geometry.virtual_x,
                    self.geometry.virtual_y,
                    self.geometry.virtual_width,
                    self.geometry.virtual_height,
                ));
                let (ax, ay) = DisplayGeometry::pixel_to_virtual_abs(px, py, used_bounds);
                let mut path = "SendInput";
                let mut send_err: Option<String> = None;
                let mut ok = true;
                if let Err(e) = self.send(absolute_move_input(ax, ay)) {
                    send_err = Some(e);
                    // 极端环境 SendInput 被拒时回退 SetCursorPos，保证至少能定位光标。
                    ok = a
                        .set_cursor_pos
                        .is_some_and(|set_pos| unsafe { set_pos(px, py) } != 0);
                    if ok {
                        path = "SetCursorPos-fallback";
                    }
                }
                if let (Some(f), Some(prev)) = (a.set_thread_dpi_ctx, prev_dpi) {
                    if prev != 0 {
                        unsafe {
                            let _ = f(prev);
                        }
                    }
                }
                if !ok {
                    return Err(send_err.unwrap_or_else(|| "mouse move failed".to_string()));
                }
                if self.diag_left > 0 {
                    self.diag_left -= 1;
                    let mut actual = WinPoint { x: px, y: py };
                    let have_actual = a
                        .get_cursor_pos
                        .is_some_and(|get_pos| unsafe { get_pos(&mut actual) != 0 });
                    crate::log_diag(&format!(
                        "[rd-host-input] move({path}) norm=({x:.4},{y:.4}) -> target=({px},{py}) cursor=({},{}) abs=({ax},{ay}) geom=({},{},{}x{}) virt=({},{},{}x{}) live={}",
                        if have_actual { actual.x } else { -1 },
                        if have_actual { actual.y } else { -1 },
                        self.geometry.x,
                        self.geometry.y,
                        self.geometry.width,
                        self.geometry.height,
                        used_bounds.0,
                        used_bounds.1,
                        used_bounds.2,
                        used_bounds.3,
                        live_bounds.is_some(),
                    ));
                }
                Ok(())
            }
            InputEvent::MouseMoveRel { dx, dy } => self.send(WinInput {
                r#type: INPUT_MOUSE,
                u: InputUnion {
                    mi: MouseInput {
                        dx: (*dx).clamp(-2000, 2000),
                        dy: (*dy).clamp(-2000, 2000),
                        mouse_data: 0,
                        dw_flags: MOUSEEVENTF_MOVE,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            }),
            InputEvent::MouseButton { button, down } => {
                let (flags, data) = match (button, *down) {
                    (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
                    (MouseButton::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1),
                    (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
                    (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2),
                };
                self.send(WinInput {
                    r#type: INPUT_MOUSE,
                    u: InputUnion {
                        mi: MouseInput {
                            dx: 0,
                            dy: 0,
                            mouse_data: data,
                            dw_flags: flags,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                })
            }
            InputEvent::MouseWheel { dx, dy } => {
                if *dy != 0 {
                    self.send(WinInput {
                        r#type: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: (*dy) as u32,
                                dw_flags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })?;
                }
                if *dx != 0 {
                    self.send(WinInput {
                        r#type: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: (*dx) as u32,
                                dw_flags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })?;
                }
                Ok(())
            }
            InputEvent::WheelSmooth { dx, dy } => self.apply_wheel_smooth(*dx, *dy),
            InputEvent::Pointer {
                pointer_kind,
                pointer_id,
                phase,
                x,
                y,
                pressure,
                tilt_x,
                tilt_y,
            } => self.inject_pointer(
                *pointer_kind,
                *pointer_id,
                *phase,
                *x,
                *y,
                *pressure,
                *tilt_x,
                *tilt_y,
            ),
            InputEvent::Key { code, down } => {
                // 仅在 SYSTEM 登录代理模式下拦截远端 Ctrl+Alt+Delete 并走 SendSAS；
                // 使用 4 位独立修饰键掩码避免左右键交替抬起时提前清零。
                static SAS_MOD_MASK: std::sync::atomic::AtomicU8 =
                    std::sync::atomic::AtomicU8::new(0);
                let mod_bit = match code.as_str() {
                    "ControlLeft" => Some(0x01u8),
                    "ControlRight" => Some(0x02u8),
                    "AltLeft" => Some(0x04u8),
                    "AltRight" => Some(0x08u8),
                    _ => None,
                };
                if let Some(bit) = mod_bit {
                    if *down {
                        SAS_MOD_MASK.fetch_or(bit, Ordering::Relaxed);
                    } else {
                        SAS_MOD_MASK.fetch_and(!bit, Ordering::Relaxed);
                    }
                }
                let mods = SAS_MOD_MASK.load(Ordering::Relaxed);
                let ctrl_held = (mods & 0x03) != 0;
                let alt_held = (mods & 0x0C) != 0;
                if *down
                    && code == "Delete"
                    && ctrl_held
                    && alt_held
                    && crate::win::session::current_process_is_system()
                {
                    return match crate::win::session::send_sas() {
                        Ok(()) => {
                            crate::log_diag("[rd-host-input] SendSAS dispatched");
                            Ok(())
                        }
                        Err(e) => {
                            crate::log_diag(&format!("[rd-host-input] SendSAS failed: {e}"));
                            Err(e)
                        }
                    };
                }
                let Some((vk, extended)) = dom_code_to_vk(code) else {
                    return Ok(()); // 未知键静默忽略，不中断会话
                };
                let scan = api()
                    .and_then(|a| a.map_virtual_key)
                    .map(|f| unsafe { f(vk as u32, 0) as u16 })
                    .unwrap_or(0);
                let mut flags = 0u32;
                if extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !down {
                    flags |= KEYEVENTF_KEYUP;
                }
                self.send(WinInput {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: KeybdInput {
                            w_vk: vk,
                            w_scan: scan,
                            dw_flags: flags,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                })
            }
            InputEvent::Text { text } => {
                let inputs = unicode_text_inputs(text);
                self.send_batch(&inputs)
            }
        }
    }
}

impl Drop for WinInputBackend {
    fn drop(&mut self) {
        if let Some(a) = api() {
            if let Some(destroy) = a.destroy_synthetic_pointer {
                for raw in [self.touch_device.take(), self.pen_device.take()]
                    .into_iter()
                    .flatten()
                {
                    unsafe { destroy(HSYNTHETICPOINTERDEVICE(raw as *mut std::ffi::c_void)) };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_text_inputs_builds_bmp_and_surrogate_pair_key_events() {
        let inputs = unicode_text_inputs("中\0😀");
        // "中" -> 1 个 UTF-16 码元 (down+up = 2)；"\0" 跳过；"😀" -> 2 个代理码元 (2 down + 2 up = 4)
        assert_eq!(inputs.len(), 6);
        let k0 = unsafe { inputs[0].u.ki };
        let k1 = unsafe { inputs[1].u.ki };
        assert_eq!(k0.w_vk, 0);
        assert_eq!(k0.w_scan, '中' as u16);
        assert_eq!(k0.dw_flags, KEYEVENTF_UNICODE);
        assert_eq!(k1.w_scan, '中' as u16);
        assert_eq!(k1.dw_flags, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);

        let hi_down = unsafe { inputs[2].u.ki };
        let lo_down = unsafe { inputs[3].u.ki };
        let hi_up = unsafe { inputs[4].u.ki };
        let lo_up = unsafe { inputs[5].u.ki };
        assert_eq!((hi_down.w_scan, lo_down.w_scan), (0xD83D, 0xDE00));
        assert_eq!(
            (hi_down.dw_flags, lo_down.dw_flags),
            (KEYEVENTF_UNICODE, KEYEVENTF_UNICODE)
        );
        assert_eq!((hi_up.w_scan, lo_up.w_scan), (0xD83D, 0xDE00));
        assert_eq!(
            (hi_up.dw_flags, lo_up.dw_flags),
            (
                KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
            )
        );
    }

    #[test]
    fn absolute_move_input_uses_virtual_desktop_sendinput_flags() {
        let input = absolute_move_input(1234, 5678);
        assert_eq!(input.r#type, INPUT_MOUSE);
        let mi = unsafe { input.u.mi };
        assert_eq!(mi.dx, 1234);
        assert_eq!(mi.dy, 5678);
        assert_eq!(
            mi.dw_flags,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
        );
        assert_eq!(mi.mouse_data, 0);
    }

    /// 真机缺陷回归：Host 启动时快照若是旧的 2874×1458（如 RDP 重连前的高 DPI 虚拟屏），
    /// 实际屏幕恢复到 2560×1440 后，首次鼠标事件前必须按实时布局纠正几何，不能再按旧宽高放大。
    #[test]
    fn refresh_geometry_live_corrects_stale_snapshot_to_real_layout() {
        let Some(sig) = WinInputBackend::live_layout_signature() else {
            return; // 无桌面会话（Session 0/无头环境）
        };
        if sig.4 != 1 {
            return; // 多显示器环境由真机验收覆盖，单元测试只断言单屏布局
        }
        let (lx, ly, lw, lh, _) = sig;
        // 从实时布局构造必然陈旧的快照，避免测试机真实分辨率恰好等于历史样例 2874×1458 时误报。
        let stale_w = if lw == 2874 { lw + 128 } else { 2874 };
        let stale_h = if lh == 1458 { lh + 64 } else { 1458 };
        let stale = DisplayInfo {
            index: 0,
            adapter_index: 0,
            output_index: 0,
            name: "\\\\.\\DISPLAY1".into(),
            adapter_name: "stale".into(),
            width: stale_w,
            height: stale_h,
            x: 0,
            y: 0,
            rotation: 0,
            dpi_scale_percent: 200,
            primary: true,
            hdr: Default::default(),
        };
        let mut backend =
            WinInputBackend::for_displays(vec![stale.clone()], Arc::new(AtomicU32::new(0)))
                .unwrap();
        // 模拟启动时拿到的陈旧快照与新布局签名不一致。
        backend.geometry = geometry_for_displays(std::slice::from_ref(&stale), &stale);
        backend.last_layout = Some((0, 0, stale_w, stale_h, 1));
        backend.last_refresh_at = Instant::now() - Duration::from_secs(10);
        backend.refresh_geometry_live();
        // 实时布局签名必须已更新（可能按进程 DPI 感知缩放为逻辑像素，宽度/高度不超过物理尺寸）。
        assert_eq!(backend.last_layout, Some((lx, ly, lw, lh, sig.4)));
        assert!(backend.geometry.width <= lw && backend.geometry.height <= lh);
        assert_eq!((backend.geometry.x, backend.geometry.y), (lx, ly));
        assert_ne!(
            (backend.geometry.width, backend.geometry.height),
            (stale_w, stale_h)
        );
        // 归一化坐标必须落在实时尺寸内（旧实现 0.79×2873=2269 会越过 2560 宽的实际屏幕缩放范围）。
        let nx = 0.7898f64;
        let px =
            (backend.geometry.x as f64 + nx * (backend.geometry.width as f64 - 1.0)).round() as i32;
        assert!(px < lx + lw as i32);
    }

    /// Wave 4：手写笔悬停（未接触）与接触态的 flags/状态必须分离，避免 hover 被当成按下拖动。
    #[test]
    fn pen_flags_separate_hover_and_contact() {
        let (f, contact) = pen_flags_for(PointerPhase::Down, false);
        assert!(contact);
        assert_eq!(
            f,
            POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT
        );
        assert_eq!(
            pen_flags_for(PointerPhase::Move, true),
            (
                POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
                true
            )
        );
        // 未接触时 Move 即悬停：不能带 INCONTACT。
        assert_eq!(
            pen_flags_for(PointerPhase::Move, false),
            (POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE, false)
        );
        assert_eq!(
            pen_flags_for(PointerPhase::Hover, true),
            (POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE, false)
        );
        assert_eq!(
            pen_flags_for(PointerPhase::HoverEnd, false),
            (POINTER_FLAG_UPDATE, false)
        );
        assert_eq!(
            pen_flags_for(PointerPhase::Up, true),
            (POINTER_FLAG_UP, false)
        );
        assert_eq!(
            pen_flags_for(PointerPhase::Cancel, true),
            (POINTER_FLAG_UP | POINTER_FLAG_CANCELED, false)
        );
    }

    #[test]
    fn should_attach_input_desktop_gates_winlogon_to_system() {
        assert!(should_attach_input_desktop("Default", false));
        assert!(should_attach_input_desktop("default", true));
        assert!(!should_attach_input_desktop("Winlogon", false));
        assert!(should_attach_input_desktop("Winlogon", true));
        assert!(should_attach_input_desktop("winlogon", true));
        assert!(!should_attach_input_desktop("Screen-saver", true));
    }

    /// 回归测试：确保 `reattach_thread_on_input_desktop` 申请的桌面权限包含 `SendInput`
    /// 所需权限（曾因 `0x0181` 缺 `DESKTOP_JOURNALPLAYBACK` 导致每次输入都返回 0）。
    #[test]
    fn reattach_desktop_allows_noop_sendinput() {
        let on_default = crate::win::dxgi::input_desktop_name()
            .map(|n| n.eq_ignore_ascii_case("default"))
            .unwrap_or(false);
        if !on_default {
            return; // Session 0 或锁屏/无头环境下跳过
        }
        let res = std::thread::spawn(|| -> Result<u32, String> {
            let a = api().ok_or_else(|| "user32 unavailable".to_string())?;
            if !reattach_thread_on_input_desktop(a) {
                return Ok(1); // 非交互测试上下文无法 SetThreadDesktop 时不误报
            }
            let noop = WinInput {
                r#type: INPUT_MOUSE,
                u: InputUnion {
                    mi: MouseInput {
                        dx: 0,
                        dy: 0,
                        mouse_data: 0,
                        dw_flags: MOUSEEVENTF_MOVE,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            };
            let sent = unsafe { (a.send_input)(1, &noop, std::mem::size_of::<WinInput>() as i32) };
            if sent == 0 {
                let err = unsafe { windows::Win32::Foundation::GetLastError() }.0;
                return Err(format!("SendInput(0,0) failed after reattach: err={err}"));
            }
            Ok(sent)
        })
        .join()
        .expect("probe thread panicked");
        assert_eq!(res.unwrap(), 1);
    }
}
