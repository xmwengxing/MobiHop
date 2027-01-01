//! Windows 原生远程桌面查看器（Win32 DPI 感知窗口 + MF H.264 硬解 + D3D11/DXGI SwapChain）。
//!
//! 直接消费 `PeerChannel` 的压缩视频帧与控制/音频通道，不经本地 HTTP/WebSocket 与浏览器合成器；
//! 保留只读模式守卫、失焦自动 `ReleaseAll`、窗口缩放/跨屏 DPI 坐标映射、设备丢失重建与退出清理。

use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::Sender;
use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, COLORREF, HANDLE, HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
    ID3D11RenderTargetView, ID3D11ShaderResourceView, ID3D11Texture2D, ID3D11VideoContext,
    ID3D11VideoContext1, ID3D11VideoDevice, ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
    D3D11_BIND_SHADER_RESOURCE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_RENDER_TARGET_VIEW_DESC,
    D3D11_RENDER_TARGET_VIEW_DESC_0, D3D11_RTV_DIMENSION_TEXTURE2D, D3D11_SDK_VERSION,
    D3D11_SHADER_RESOURCE_VIEW_DESC, D3D11_SHADER_RESOURCE_VIEW_DESC_0, D3D11_TEX2D_RTV,
    D3D11_TEX2D_SRV, D3D11_TEX2D_VPIV, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
    D3D11_VIDEO_COLOR, D3D11_VIDEO_COLOR_0, D3D11_VIDEO_COLOR_RGBA,
    D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0,
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_STREAM,
    D3D11_VIDEO_USAGE_PLAYBACK_NORMAL, D3D11_VIEWPORT, D3D11_VPIV_DIMENSION_TEXTURE2D,
    D3D11_VPOV_DIMENSION_TEXTURE2D,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020, DXGI_FORMAT_B8G8R8A8_UNORM,
    DXGI_FORMAT_R10G10B10A2_UNORM, DXGI_FORMAT_R16G16_UNORM, DXGI_FORMAT_R16_UNORM,
    DXGI_FORMAT_UNKNOWN, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIFactory2, IDXGIFactory5, IDXGISwapChain1, IDXGISwapChain2,
    DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_FEATURE_PRESENT_ALLOW_TEARING,
    DXGI_HDR_METADATA_HDR10, DXGI_PRESENT, DXGI_PRESENT_ALLOW_TEARING, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
    DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT, DXGI_SWAP_EFFECT_FLIP_DISCARD,
    DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateBitmap, CreateDIBSection, CreatePen, CreateSolidBrush, DeleteObject,
    DrawTextW, EndPaint, FillRect, GetDC, GetMonitorInfoW, GetStockObject, MonitorFromWindow,
    ReleaseDC, RoundRect, ScreenToClient, SelectObject, SetBkMode, SetTextColor, BITMAPV5HEADER,
    BI_BITFIELDS, DEFAULT_GUI_FONT, DIB_RGB_COLORS, DT_CENTER, DT_SINGLELINE, DT_VCENTER, HBRUSH,
    HDC, HGDIOBJ, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::WaitForSingleObjectEx;
use windows::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OPENFILENAMEW};
use windows::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_HOTLIGHT, ODS_SELECTED,
};
use windows::Win32::UI::HiDpi::{
    GetDpiForWindow, SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, ReleaseCapture, SetCapture, SetFocus, TrackMouseEvent, TME_LEAVE,
    TRACKMOUSEEVENT,
};
use windows::Win32::UI::Input::{
    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE,
    RAWINPUTDEVICE_FLAGS, RAWINPUTHEADER, RIDEV_REMOVE, RID_INPUT, RIM_TYPEMOUSE,
};
use windows::Win32::UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, ClipCursor, CreateIconIndirect, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos, GetDlgCtrlID,
    GetForegroundWindow, GetParent, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, IsChild,
    IsIconic, IsZoomed, KillTimer, LoadCursorW, MessageBoxW, PeekMessageW, PostMessageW,
    PostQuitMessage, RegisterClassW, SendMessageW, SetCursor, SetLayeredWindowAttributes, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, SetWindowsHookExW, ShowWindow,
    TranslateMessage, UnhookWindowsHookEx, BS_OWNERDRAW, CW_USEDEFAULT, GWLP_USERDATA, GWL_STYLE,
    HCURSOR, HICON, HMENU, HWND_TOP, HWND_TOPMOST, ICONINFO, IDC_ARROW, KBDLLHOOKSTRUCT, LWA_ALPHA,
    MB_YESNO, MINMAXINFO, MSG, PM_NOREMOVE, PM_REMOVE, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOOWNERZORDER, SWP_NOZORDER, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOW,
    WH_KEYBOARD_LL, WM_ACTIVATE, WM_APP, WM_CAPTURECHANGED, WM_CHAR, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DISPLAYCHANGE, WM_DPICHANGED, WM_DRAWITEM, WM_DROPFILES,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_HSCROLL, WM_INPUT, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEACTIVATE, WM_MOUSEHWHEEL,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_MOVE, WM_NCHITTEST, WM_PAINT, WM_RBUTTONDOWN, WM_RBUTTONUP,
    WM_SETCURSOR, WM_SETFOCUS, WM_SIZE, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_TIMER, WM_XBUTTONDOWN,
    WM_XBUTTONUP, WNDCLASSW, WS_CHILD, WS_CLIPCHILDREN, WS_EX_APPWINDOW, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};

use crate::input::{InputEvent, MouseButton};
use crate::session::ControlMsg;
use crate::transport::WireVideoFrame;
use crate::win::mf_dec::{DecodedSurface, MfH264Decoder};
use crate::win::viewer_ui::{
    apply_dark_dwm_main_window, apply_popup_dwm_chrome, layout_menu_items, layout_toolbar_buttons,
    slider_value_from_x, D2dSurface, D2dUiEngine, LaidOutMenuItem, MenuGroup, MenuItem,
    ToolbarAction, MENU_WIDTH_DIP, TOOLBAR_HEIGHT_DIP,
};

/// WM_MOUSELEAVE（0x02A3）在 windows 0.101 的 WindowsAndMessaging 模块未导出常量，手边定义。
const WM_MOUSELEAVE: u32 = 0x02A3;
/// Win32 输入法组合中占位虚拟键码（中文输入法拼写阶段 WM_KEYDOWN 会报告该值）。
const VK_PROCESSKEY: u16 = 0xE5;

/// 按当前输入法策略与相对鼠标状态计算是否应将按键直接透传给被控端输入法。
/// 相对鼠标（游戏模式）下自动暂停本地 IME，避免移动/按键误触发候选框。
fn effective_remote_ime(setting_remote_ime: bool, mouse_rel: bool) -> bool {
    setting_remote_ime || mouse_rel
}

type ImmAssociateContextFn = unsafe extern "system" fn(HWND, isize) -> isize;

/// 按需加载 `imm32.dll::ImmAssociateContext`，避免在 Session 0 服务态引入静态 GUI/IMM 依赖。
fn imm_associate_context_fn() -> Option<ImmAssociateContextFn> {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    static FN: std::sync::OnceLock<Option<ImmAssociateContextFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let lib = LoadLibraryW(w!("imm32.dll")).ok()?;
        let proc = GetProcAddress(lib, windows::core::s!("ImmAssociateContext"))?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            ImmAssociateContextFn,
        >(proc))
    })
}

/// 从 `WM_CHAR` 的 UTF-16 码元中提取需走 `InputEvent::Text` 转发的非 ASCII/IME 字符（含代理对重组）。
/// ASCII 字符（`< 0x80`）仍由 `WM_KEYDOWN`/`WM_KEYUP` 路径处理，避免双输入或破坏组合键。
fn decode_ime_utf16_unit(unit: u16, high_surrogate: &mut Option<u16>) -> Option<String> {
    if (0xD800..=0xDBFF).contains(&unit) {
        *high_surrogate = Some(unit);
        return None;
    }
    if (0xDC00..=0xDFFF).contains(&unit) {
        let hi = high_surrogate.take()?;
        return String::from_utf16(&[hi, unit]).ok();
    }
    *high_surrogate = None;
    if unit >= 0x80 {
        String::from_utf16(&[unit]).ok()
    } else {
        None
    }
}
/// Wave 4：RAWMOUSE.usFlags 的 MOUSE_MOVE_ABSOLUTE 位（远程桌面/数位板等绝对坐标设备会置位）。
const MOUSE_MOVE_ABSOLUTE_BIT: u16 = 0x0001;
const WM_APP_FRAME: u32 = WM_APP + 1;
const WM_APP_STOP: u32 = WM_APP + 2;
const WM_APP_VIDEO_SIZE: u32 = WM_APP + 3;
const WM_APP_CURSOR: u32 = WM_APP + 4;
const WM_APP_HOOK_KEY: u32 = WM_APP + 5;
/// 覆盖层（工具栏 / 全屏胶囊 / 下拉菜单）异步派发到主窗口消息泵执行命令，
/// 彻底消除 `overlay_wnd_proc` 持有 `&mut *state_ptr` 期间同步重入主窗口 `WndProc` 的 UB 闪退。
const WM_APP_OVERLAY_CMD: u32 = WM_APP + 25;
const WM_APP_OVERLAY_TOOLBAR: u32 = WM_APP + 26;
const TIMER_WATCHDOG_ID: usize = 1;

/// 低级键盘钩子（WH_KEYBOARD_LL）采用进程级单钩子 + HWND 槽位表：
/// 独立钩子线程只安装一次，各查看器窗口通过 RAII 守卫登记/注销自己的槽位，
/// 仅在对应窗口位于前台且开启「快捷键锁定：被控端」时拦截系统组合键。
const MAX_HOOK_VIEWERS: usize = 16;
static HOOK_SLOT_HWND: [std::sync::atomic::AtomicIsize; MAX_HOOK_VIEWERS] =
    [const { std::sync::atomic::AtomicIsize::new(0) }; MAX_HOOK_VIEWERS];
static HOOK_SLOT_CAPTURE: [AtomicBool; MAX_HOOK_VIEWERS] =
    [const { AtomicBool::new(false) }; MAX_HOOK_VIEWERS];
static HOOK_SLOT_WIN_HELD: [AtomicBool; MAX_HOOK_VIEWERS] =
    [const { AtomicBool::new(false) }; MAX_HOOK_VIEWERS];

struct HookRuntime {
    thread_id: u32,
    join: Option<std::thread::JoinHandle<()>>,
}
static HOOK_RUNTIME: std::sync::Mutex<Option<HookRuntime>> = std::sync::Mutex::new(None);

struct KeyboardHookGuard {
    slot: usize,
}

impl KeyboardHookGuard {
    fn register(hwnd: HWND, capture: bool) -> Option<Self> {
        let mut rt = HOOK_RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = None;
        for (i, slot_hwnd) in HOOK_SLOT_HWND.iter().enumerate() {
            if slot_hwnd
                .compare_exchange(0, hwnd.0 as isize, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                found = Some(i);
                break;
            }
        }
        let slot = found?;
        HOOK_SLOT_CAPTURE[slot].store(capture, Ordering::SeqCst);
        HOOK_SLOT_WIN_HELD[slot].store(false, Ordering::SeqCst);
        if rt.is_none() {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<u32, String>>(1);
            let spawn = std::thread::Builder::new()
                .name("mrd-kbd-hook".into())
                .spawn(move || hook_thread_main(tx));
            let res = spawn.ok().and_then(|join| {
                rx.recv_timeout(Duration::from_secs(2))
                    .ok()
                    .and_then(|r| r.ok())
                    .map(|tid| (tid, join))
            });
            match res {
                Some((thread_id, join)) => {
                    *rt = Some(HookRuntime {
                        thread_id,
                        join: Some(join),
                    });
                }
                None => {
                    HOOK_SLOT_HWND[slot].store(0, Ordering::SeqCst);
                    return None;
                }
            }
        }
        Some(Self { slot })
    }

    fn set_capture(&self, capture: bool) {
        HOOK_SLOT_CAPTURE[self.slot].store(capture, Ordering::SeqCst);
        if !capture {
            HOOK_SLOT_WIN_HELD[self.slot].store(false, Ordering::SeqCst);
        }
    }
}

impl Drop for KeyboardHookGuard {
    fn drop(&mut self) {
        let mut rt = HOOK_RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
        HOOK_SLOT_HWND[self.slot].store(0, Ordering::SeqCst);
        HOOK_SLOT_CAPTURE[self.slot].store(false, Ordering::SeqCst);
        HOOK_SLOT_WIN_HELD[self.slot].store(false, Ordering::SeqCst);
        let any = (0..MAX_HOOK_VIEWERS).any(|i| HOOK_SLOT_HWND[i].load(Ordering::SeqCst) != 0);
        if !any {
            if let Some(mut r) = rt.take() {
                unsafe {
                    let _ = windows::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                        r.thread_id,
                        windows::Win32::UI::WindowsAndMessaging::WM_QUIT,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
                if let Some(join) = r.join.take() {
                    let _ = join.join();
                }
            }
        }
    }
}

fn hook_thread_main(ready: std::sync::mpsc::SyncSender<Result<u32, String>>) {
    // Wave 4：先创建线程消息队列再安装钩子/上报线程 ID。否则 ready 发出后若立即 Drop
    // `PostThreadMessageW(WM_QUIT)`，队列尚未建立会失败，消息循环将永远收不到退出消息。
    let mut msg = MSG::default();
    unsafe {
        let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE);
    }
    let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0) };
    match hook {
        Ok(h) => {
            let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
            let _ = ready.send(Ok(tid));
            unsafe {
                // GetMessageW 返回 -1（错误）或 0（WM_QUIT）都必须退出循环并卸载钩子。
                while windows::Win32::UI::WindowsAndMessaging::GetMessageW(&mut msg, None, 0, 0).0
                    > 0
                {}
                let _ = UnhookWindowsHookEx(h);
            }
        }
        Err(e) => {
            let _ = ready.send(Err(format!("SetWindowsHookExW failed: {e}")));
        }
    }
}

unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == 0 {
        let fg = GetForegroundWindow();
        let mut matched: Option<(usize, HWND)> = None;
        for i in 0..MAX_HOOK_VIEWERS {
            let raw = HOOK_SLOT_HWND[i].load(Ordering::Relaxed);
            if raw == 0 {
                continue;
            }
            let viewer_hwnd = HWND(raw as *mut core::ffi::c_void);
            if fg == viewer_hwnd || IsChild(viewer_hwnd, fg).as_bool() {
                matched = Some((i, viewer_hwnd));
                break;
            } else if HOOK_SLOT_WIN_HELD[i].load(Ordering::Relaxed) {
                // Wave 5：先无锁读取再按需 swap，避免每个按键对全部槽位无条件写入。
                HOOK_SLOT_WIN_HELD[i].swap(false, Ordering::Relaxed);
            }
        }
        if let Some((slot, viewer_hwnd)) = matched {
            if HOOK_SLOT_CAPTURE[slot].load(Ordering::Relaxed) {
                let kb = *(lparam.0 as *const KBDLLHOOKSTRUCT);
                let injected = (kb.flags.0 & 0x10) != 0;
                if !injected {
                    let msg = wparam.0 as u32;
                    let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
                    let vk = kb.vkCode as u16;
                    let scan = (kb.scanCode & 0xFF) as u16;
                    let extended = (kb.flags.0 & 0x01) != 0;
                    let alt_down = (kb.flags.0 & 0x20) != 0;
                    let ctrl_down = GetAsyncKeyState(0x11) < 0;
                    let shift_down = GetAsyncKeyState(0x10) < 0;

                    // 保留本地全屏热键 F11 与切屏热键 Ctrl+Alt+→，绝不吞掉。
                    let local_reserved = vk == 0x7A || (vk == 0x27 && ctrl_down && alt_down);
                    if !local_reserved {
                        let is_win_key = vk == 0x5B || vk == 0x5C;
                        let win_held = if is_win_key {
                            if HOOK_SLOT_WIN_HELD[slot].load(Ordering::Relaxed) != down {
                                HOOK_SLOT_WIN_HELD[slot].store(down, Ordering::Relaxed);
                            }
                            true
                        } else {
                            HOOK_SLOT_WIN_HELD[slot].load(Ordering::Relaxed)
                        };
                        let is_sys_combo = is_win_key
                            || win_held
                            || vk == 0x5D // VK_APPS
                            || (alt_down && matches!(vk, 0x09 | 0x1B | 0x20 | 0x73)) // Alt+Tab/Esc/Space/F4
                            || (ctrl_down && vk == 0x1B) // Ctrl+Esc / Ctrl+Shift+Esc
                            || (ctrl_down && shift_down && vk == 0x1B);
                        if is_sys_combo {
                            let wp = WPARAM((vk as usize) | ((scan as usize) << 16));
                            let lp = LPARAM(
                                (if down { 1isize } else { 0 })
                                    | (if extended { 2isize } else { 0 }),
                            );
                            let _ = PostMessageW(Some(viewer_hwnd), WM_APP_HOOK_KEY, wp, lp);
                            return LRESULT(1);
                        }
                    }
                }
            }
        }
    }
    CallNextHookEx(None, code, wparam, lparam)
}
const MAX_INFLIGHT_FRAMES: usize = 16;
const VIEWER_CLASS_NAME: PCWSTR = w!("MobiHopNativeViewerClass");
/// 顶层弹出窗类（全屏边缘条/悬浮钮/HUD）：与视频子窗口同属 DWM 但 z-order 独立，
/// 不会被 SwapChain 呈现面盖住（同级子窗口在真机上仍被盖住过，改顶层窗根治）。
const OVERLAY_CLASS_NAME: PCWSTR = w!("MobiHopNativeOverlayClass");
const OVERLAY_KIND_FSBAR: isize = 1;
const OVERLAY_KIND_HUD: isize = 3;
const OVERLAY_KIND_TOAST: isize = 4;
/// 窗口态顶部 D2D 柔和工具栏子窗。
const OVERLAY_KIND_TOOLBAR: isize = 6;
/// D2D 柔和下拉菜单弹出窗（替代旧 7 页签 GDI 控制中心）。
const OVERLAY_KIND_MENU: isize = 7;
/// 全屏顶栏自动隐藏延迟定时器（与网页版 450ms 同义）。
const TIMER_FS_HIDE_ID: usize = 2;
/// 全屏顶栏/下拉菜单基于屏幕坐标的 100ms 悬停保活定时器（取代脆弱的 WM_MOUSELEAVE）。
const TIMER_FS_HOVER_ID: usize = 3;
/// 控制中心卡片面板：HUD 显示开关（面板与顶栏共用）。
const ID_MENU_HUD: usize = 9014;
const ID_PANEL_CLOSE: usize = 9015;
const ID_TAB0: usize = 9020;
const ID_PANEL_FOLLOW_LOCAL: usize = 9030;
const ID_PANEL_FOLLOW_REMOTE: usize = 9031;
const ID_SCALE0: usize = 9032;
const ID_ZOOMQ0: usize = 9041;
const ID_ENC0: usize = 9047;
const ID_SLIDER_ZOOM: usize = 9050;
const ID_SLIDER_BITRATE: usize = 9051;
const ID_SLIDER_VOL: usize = 9052;
const ID_SLIDER_OPACITY: usize = 9053;
const ID_FPS0: usize = 9060;
const ID_ABR: usize = 9066;
const ID_CHROMA444: usize = 9067;
const ID_HDR10: usize = 9068;
const ID_BRQ0: usize = 9070;
const ID_MM_ABS: usize = 9080;
const ID_MM_REL: usize = 9081;
const ID_COMBO0: usize = 9082;
const ID_CUSTOM_COMBO0: usize = 9090;
const ID_REC_COMBO: usize = 9096;
const ID_PRIV0: usize = 9097;
const ID_LOCK_INPUT: usize = 9101;
const ID_POWER0: usize = 9102;
const ID_PANEL_PRESET0: usize = 9200;
const ID_AUDIO_EN: usize = 9220;
const ID_LOCAL_MUTE: usize = 9221;
const ID_HOST_MUTE: usize = 9222;
const ID_KEYMAP0: usize = 9225;
const ID_TOUCHBAR: usize = 9228;
const ID_CAPTURE_HOTKEYS: usize = 9229;
const ID_SCREENSHOT: usize = 9230;
const ID_COMBOS_TOGGLE: usize = 9231;
const ID_CLIP_PULL: usize = 9232;
const ID_CLIP_PUSH: usize = 9233;
const ID_FILE_UPLOAD: usize = 9234;
const ID_FILE_LIST: usize = 9235;
const ID_FILE_DOWNLOAD: usize = 9236;
const ID_HUD_POS0: usize = 9238;
const ID_FS_AUTOHIDE: usize = 9242;
const ID_HUD_DETAIL: usize = 9243;
const ID_MIC_TOGGLE: usize = 9244;
const ID_RES0: usize = 9245;
const ID_IME_MODE: usize = 9249;
const ID_TOUCH0: usize = 9250;
/// D2D 工具菜单：刷新受控共享目录 / 下载列表项（避免与 9250..9261 触控键冲突）。
const ID_SHARED_REFRESH: usize = 9261;
const ID_SHARED_FILE0: usize = 9262;
const MAX_SHARED_MENU_FILES: usize = 12;
/// 画质菜单分辨率档位（与帧率上限 6 档正交组合，覆盖 720p/1080p/2K/4K 全档位）。
const PANEL_RESOLUTIONS: [(&str, &str, u32, u32); 4] = [
    ("720p", "1280×720", 1280, 720),
    ("1080p", "1920×1080", 1920, 1080),
    ("2k", "2560×1440", 2560, 1440),
    ("4k", "3840×2160", 3840, 2160),
];
/// 控制中心面板画质预设全表（与 abr::parse_preset 同名，与网页版网格一致）。
const PANEL_PRESETS: [&str; 18] = [
    "720p30", "720p60", "720p90", "720p120", "720p144", "1080p30", "1080p60", "1080p90",
    "1080p120", "1080p144", "2k30", "2k60", "2k90", "2k120", "2k144", "4k30", "4k60", "4k90",
];
/// 画质页帧率上限按钮值（与网页版 fps-btns 一致）。
const PANEL_FPS_VALUES: [u32; 6] = [15, 30, 60, 90, 120, 144];
/// 码率快捷档（kbps，与网页版一致）。
const PANEL_BITRATE_QUICK: [u32; 5] = [6000, 15000, 30000, 50000, 80000];
/// 缩放快捷档（%）。
const PANEL_ZOOM_QUICK: [u32; 5] = [100, 125, 150, 175, 200];
/// 系统组合键（与网页版 builtin-combos 一致：按钮文案 + DOM code 序列）。
const BUILTIN_COMBOS: [(&str, &[&str]); 6] = [
    ("Win + D", &["MetaLeft", "KeyD"]),
    ("Alt + Tab", &["AltLeft", "Tab"]),
    ("任务管理器", &["ControlLeft", "ShiftLeft", "Escape"]),
    ("资源管理器", &["MetaLeft", "KeyE"]),
    ("运行 Win+R", &["MetaLeft", "KeyR"]),
    ("Alt + F4", &["AltLeft", "F4"]),
];
/// 移动端虚拟快捷条键序（与网页版 touch-bar 一致：前 4 为粘滞修饰键）。
const TOUCH_BAR_KEYS: [(&str, &str, bool); 11] = [
    ("Ctrl", "ControlLeft", true),
    ("Alt", "AltLeft", true),
    ("Shift", "ShiftLeft", true),
    ("Win", "MetaLeft", true),
    ("Esc", "Escape", false),
    ("Tab", "Tab", false),
    ("Del", "Delete", false),
    ("←", "ArrowLeft", false),
    ("↑", "ArrowUp", false),
    ("↓", "ArrowDown", false),
    ("→", "ArrowRight", false),
];
/// 视频子窗口类：SwapChain 绑定的必须是它，而不是父窗口——FLIP_DISCARD 翻转模式
/// 呈现会盖住同一 HWND 的全部子控件（真机症状：标题栏全黑、按钮不可见、全屏
/// 边缘按钮触不到）。父窗口只承载标题栏/浮钮等同级子控件（z-order 在视频子窗之上）。
const VIDEO_CLASS_NAME: PCWSTR = w!("MobiHopNativeVideoClass");
/// 父窗口标题栏区背景画刷（深色，与按钮自绘底色同系）。进程级单例，只创建一次。
static TITLE_BG_BRUSH: Once = Once::new();
static TITLE_BRUSH_VAL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn title_bg_brush() -> HBRUSH {
    TITLE_BG_BRUSH.call_once(|| {
        // RGB(13,17,28) = 0x001C110D
        let b = unsafe { CreateSolidBrush(COLORREF(0x001C_110D)) };
        TITLE_BRUSH_VAL.store(b.0 as usize, Ordering::SeqCst);
    });
    HBRUSH(TITLE_BRUSH_VAL.load(Ordering::SeqCst) as *mut core::ffi::c_void)
}
const ID_BTN_EXIT_FS: usize = 9001;
const ID_BTN_CLOSE_FS: usize = 9002;
const ID_BTN_FLOAT_FS: usize = 9003;
const ID_BTN_TOP_CC: usize = 9004;
const ID_BTN_TOP_FS: usize = 9005;
const ID_BTN_TOP_DISCONNECT: usize = 9006;
const ID_BTN_PANEL_KEYFRAME: usize = 9007;
const ID_BTN_PANEL_RELEASE: usize = 9008;
const ID_BTN_PANEL_DISPLAY0: usize = 9009;
const ID_BTN_WIN_MIN: usize = 9109;
const ID_BTN_WIN_MAX: usize = 9110;
const ID_BTN_WIN_CLOSE: usize = 9111;
/// 全屏顶部边缘条上的「控制中心」开关（展开行以覆盖层形式显示在视频上方）。
const ID_BTN_FS_CC: usize = 9013;
const MAX_PANEL_DISPLAYS: usize = 4;
/// 窗口化时窗口内顶部控制栏高度（像素，物理）：状态 + 控制中心/全屏/断开按钮。
const TOP_BAR_H: i32 = 40;
const FS_EDGE_REVEAL_Y: i32 = 8;
const FS_EDGE_HIDE_Y: i32 = 44;

// 窗口样式位（u32 口径，便于纯逻辑单测；与 WinUser.h 一致）。
const WS_OVERLAPPEDWINDOW_BITS: u32 = 0x00CF_0000;
const WS_CLIPCHILDREN_BITS: u32 = 0x0200_0000;
const WS_VISIBLE_BITS: u32 = 0x1000_0000;

/// 窗口态采用 Win10/11 原生深色系统标题栏（`WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE`）
/// 配合 `DWMWA_USE_IMMERSIVE_DARK_MODE` + `DWMWA_CAPTION_COLOR=#0A101E` + `DWMWCP_ROUND`：
/// 原生最小化/最大化/关闭、四边流畅缩放、Aero Snap、高 DPI 适配与零光标阻力；
/// 全屏态再临时切换为 `WS_POPUP` 铺满整屏。
pub fn windowed_style() -> u32 {
    WS_OVERLAPPEDWINDOW_BITS | WS_CLIPCHILDREN_BITS | WS_VISIBLE_BITS
}

/// 客户区命中分区（纯逻辑）：边框缩放区优先，其次是标题栏拖动区，其余为客户区。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitZone {
    Client,
    Caption,
    Left,
    Right,
    Top,
    Bottom,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

/// 由客户区坐标 `(x, y)` 求命中分区。`border` 为缩放边框宽度（像素），
/// `caption_h` 为标题栏高度（像素）；最大化时调用方传 `border = 0` 禁用缩放区。
pub fn hit_zone(
    client_w: i32,
    client_h: i32,
    x: i32,
    y: i32,
    border: i32,
    caption_h: i32,
) -> HitZone {
    if client_w <= 0 || client_h <= 0 || x < 0 || y < 0 || x >= client_w || y >= client_h {
        return HitZone::Client;
    }
    let b = border.max(0);
    let on_left = b > 0 && x < b;
    let on_right = b > 0 && x >= client_w - b;
    let on_top = b > 0 && y < b;
    let on_bottom = b > 0 && y >= client_h - b;
    match (on_left, on_top, on_right, on_bottom) {
        (true, true, _, _) => return HitZone::TopLeft,
        (_, true, true, _) => return HitZone::TopRight,
        (true, _, _, true) => return HitZone::BottomLeft,
        (_, _, true, true) => return HitZone::BottomRight,
        (true, _, _, _) => return HitZone::Left,
        (_, _, true, _) => return HitZone::Right,
        (_, true, _, _) => return HitZone::Top,
        (_, _, _, true) => return HitZone::Bottom,
        _ => {}
    }
    if y < caption_h.max(0) {
        HitZone::Caption
    } else {
        HitZone::Client
    }
}

/// 原生窗口全屏顶部边缘自动隐藏控制栏状态机（纯逻辑，便于单测）。
///
/// - 窗口模式（非全屏）：永不悬浮显示按钮（全部由原生系统标题栏承担，不遮挡画面）；
/// - 全屏模式：默认隐藏；鼠标触碰屏幕顶部边缘（`y <= 8`）时滑出显示，离开顶部区（`y > 44`）自动隐藏。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FullscreenEdgeBarState {
    fullscreen: bool,
    visible: bool,
}

impl FullscreenEdgeBarState {
    fn set_fullscreen(&mut self, fullscreen: bool) -> bool {
        self.fullscreen = fullscreen;
        if !fullscreen {
            self.visible = false;
        }
        self.visible
    }

    fn on_mouse_y(&mut self, y: i32) -> bool {
        if !self.fullscreen {
            self.visible = false;
            return false;
        }
        if y <= FS_EDGE_REVEAL_Y {
            self.visible = true;
        } else if y > FS_EDGE_HIDE_Y {
            self.visible = false;
        }
        self.visible
    }
}

/// 客户区内保持远端画面纵横比的居中视口矩形（物理像素）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportRect {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

impl ViewportRect {
    /// 按远端视频尺寸 `(video_w, video_h)` 在客户区 `(client_w, client_h)` 内居中适配（等比黑边）。
    pub fn fit(client_w: u32, client_h: u32, video_w: u32, video_h: u32) -> Self {
        let cw = client_w.max(1) as i64;
        let ch = client_h.max(1) as i64;
        let vw = video_w.max(1) as i64;
        let vh = video_h.max(1) as i64;

        let (w, h) = if cw * vh > ch * vw {
            // 客户区偏宽，左右留黑边
            let h = ch;
            let w = ((ch * vw) / vh).max(1).min(cw);
            (w, h)
        } else {
            // 客户区偏高，上下留黑边
            let w = cw;
            let h = ((cw * vh) / vw).max(1).min(ch);
            (w, h)
        };
        let left = (cw - w) / 2;
        let top = (ch - h) / 2;
        Self {
            left: left as i32,
            top: top as i32,
            width: w as i32,
            height: h as i32,
        }
    }

    /// 在客户区顶部预留 `top_offset` 像素给窗口内控制栏后居中适配。
    /// 保留供纯逻辑测试使用；生产路径改由视频子窗口承载画面（见 `video_area`）。
    pub fn fit_with_top_offset(
        client_w: u32,
        client_h: u32,
        video_w: u32,
        video_h: u32,
        top_offset: i32,
    ) -> Self {
        let avail_h = (client_h as i32 - top_offset).max(1) as u32;
        let mut vp = Self::fit(client_w, avail_h, video_w, video_h);
        vp.top += top_offset.max(0);
        vp
    }

    /// 把窗口客户区物理像素 `(px, py)` 映射为远端归一化坐标 `[0.0, 1.0]`。
    pub fn map_client_point(&self, px: i32, py: i32) -> Option<(f64, f64)> {
        if self.width <= 0 || self.height <= 0 {
            return None;
        }
        let nx = ((px - self.left) as f64 / self.width as f64).clamp(0.0, 1.0);
        let ny = ((py - self.top) as f64 / self.height as f64).clamp(0.0, 1.0);
        Some((nx, ny))
    }

    /// 视频子窗口的客户区尺寸 `(宽, 高)`：父客户区扣掉顶部预留（标题栏/展开行）
    /// 后的剩余区域。全屏时 `top_offset=0`，视频占满。
    pub fn video_area(client_w: u32, client_h: u32, top_offset: i32) -> (u32, u32) {
        (
            client_w.max(1),
            (client_h as i32 - top_offset.max(0)).max(1) as u32,
        )
    }

    fn to_rect(self) -> RECT {
        RECT {
            left: self.left,
            top: self.top,
            right: self.left + self.width,
            bottom: self.top + self.height,
        }
    }
}

/// 一帧画面的呈现计划：目标矩形（接收端客户区）+ 源矩形（视频帧内像素）。
/// 比例模式/缩放/裁剪统一由 `plan_viewport` 产出，呈现与鼠标映射共用这一份，
/// 杜绝两处各算一份在尺寸切换瞬间分歧（光标错位的结构性防线）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportPlan {
    pub dst: ViewportRect,
    pub src_l: i32,
    pub src_t: i32,
    pub src_w: i32,
    pub src_h: i32,
}

impl ViewportPlan {
    /// 视频区客户区坐标 → 远端归一化坐标（裁剪时按源子矩形比例还原）。
    pub fn map_point(&self, px: i32, py: i32, video_w: u32, video_h: u32) -> Option<(f64, f64)> {
        if self.dst.width <= 0 || self.dst.height <= 0 || video_w == 0 || video_h == 0 {
            return None;
        }
        let fx = ((px - self.dst.left) as f64 / self.dst.width as f64).clamp(0.0, 1.0);
        let fy = ((py - self.dst.top) as f64 / self.dst.height as f64).clamp(0.0, 1.0);
        let nx = ((self.src_l as f64 + fx * self.src_w as f64) / video_w as f64).clamp(0.0, 1.0);
        let ny = ((self.src_t as f64 + fy * self.src_h as f64) / video_h as f64).clamp(0.0, 1.0);
        Some((nx, ny))
    }
}

/// 由视频区尺寸 + 视频尺寸 + 比例模式 + 缩放百分比产出呈现计划（与网页版语义对齐）。
/// mode: 0=自适应(contain) 1=等比居中(center,96%) 2=1:1原尺寸(pixel) 3=铺满拉伸(fill)。
/// zoom>100 时在所选模式基础上等比放大（居中，溢出部分裁剪源矩形）。
pub fn plan_viewport(
    area_w: u32,
    area_h: u32,
    video_w: u32,
    video_h: u32,
    mode: u8,
    zoom_percent: u32,
) -> ViewportPlan {
    let aw = area_w.max(1) as i64;
    let ah = area_h.max(1) as i64;
    let vw = video_w.max(1) as i64;
    let vh = video_h.max(1) as i64;
    let contain = ViewportRect::fit(area_w, area_h, video_w, video_h);
    let (mut dw, mut dh) = match mode {
        1 => (
            (contain.width as i64 * 96 / 100).max(1),
            (contain.height as i64 * 96 / 100).max(1),
        ),
        2 => (vw, vh),
        3 => (aw, ah),
        _ => (contain.width as i64, contain.height as i64),
    };
    let zoom = zoom_percent.clamp(100, 200);
    if zoom > 100 {
        dw = (dw * zoom as i64 / 100).max(1);
        dh = (dh * zoom as i64 / 100).max(1);
    }
    let full_left = (aw - dw) / 2;
    let full_top = (ah - dh) / 2;
    // 与视频区求交集得实际呈现矩形；交集外部分按比例折回源矩形裁剪。
    let vis_l = full_left.max(0);
    let vis_t = full_top.max(0);
    let vis_r = (full_left + dw).min(aw);
    let vis_b = (full_top + dh).min(ah);
    let vis_w = (vis_r - vis_l).max(1);
    let vis_h = (vis_b - vis_t).max(1);
    let src_l = ((vis_l - full_left) * vw / dw.max(1)).clamp(0, vw);
    let src_t = ((vis_t - full_top) * vh / dh.max(1)).clamp(0, vh);
    let src_r = ((vis_r - full_left) * vw / dw.max(1)).clamp(src_l, vw);
    let src_b = ((vis_b - full_top) * vh / dh.max(1)).clamp(src_t, vh);
    ViewportPlan {
        dst: ViewportRect {
            left: vis_l as i32,
            top: vis_t as i32,
            width: vis_w as i32,
            height: vis_h as i32,
        },
        src_l: src_l as i32,
        src_t: src_t as i32,
        src_w: (src_r - src_l).max(1) as i32,
        src_h: (src_b - src_t).max(1) as i32,
    }
}

/// 原生查看器本地设置（网页版 localStorage 的原生对应物）：HUD/比例/缩放/键位映射/自定义组合键。
/// 持久化到 `%LOCALAPPDATA%\MobiHop\remote-desktop\native-viewer.json`，容错读取（坏文件回默认）。
#[derive(Clone, Debug)]
pub struct ViewerSettings {
    pub hud_visible: bool,
    pub hud_opacity: u32,
    /// 0=左上 1=右上 2=左下 3=右下
    pub hud_pos: u8,
    pub fs_autohide: bool,
    pub scale_mode: u8,
    pub zoom_percent: u32,
    /// 0=原样 1=Mac→Win 2=Win→Mac
    pub keymap: u8,
    pub audio_vol: u32,
    pub hud_detailed: bool,
    /// true = 快捷键锁定在被控端（拦截 Win/Alt+Tab/组合键直发被控端，全屏不切回桌面）；
    /// false = 快捷键锁定在主控端（本地优先，不向被控端重复发送 Win/系统组合键）。
    pub capture_hotkeys: bool,
    /// true = 被控端输入法（临时摘除本地窗口 IME 上下文，直接透传原始键码）；
    /// false = 主控端输入法（默认：本地 IME 拼词后转发 `InputEvent::Text`）。
    pub remote_ime: bool,
    pub custom_combos: Vec<(String, Vec<String>)>,
}

impl Default for ViewerSettings {
    fn default() -> Self {
        Self {
            hud_visible: true,
            hud_opacity: 72,
            hud_pos: 0,
            fs_autohide: true,
            scale_mode: 0,
            zoom_percent: 100,
            keymap: 0,
            audio_vol: 100,
            hud_detailed: false,
            capture_hotkeys: true,
            remote_ime: false,
            custom_combos: Vec::new(),
        }
    }
}

fn viewer_settings_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(std::path::PathBuf::from))?;
    Some(
        base.join("MobiHop")
            .join("remote-desktop")
            .join("native-viewer.json"),
    )
}

fn parse_viewer_settings(text: &str) -> ViewerSettings {
    let mut s = ViewerSettings::default();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return s;
    };
    let get_bool = |k: &str, d: bool| v.get(k).and_then(|x| x.as_bool()).unwrap_or(d);
    let get_u64 = |k: &str, d: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(d);
    s.hud_visible = get_bool("hudVisible", s.hud_visible);
    s.hud_opacity = (get_u64("hudOpacity", 72) as u32).clamp(20, 100);
    s.hud_pos = (get_u64("hudPos", 0) as u8).min(3);
    s.fs_autohide = get_bool("fsAutohide", s.fs_autohide);
    s.scale_mode = (get_u64("scaleMode", 0) as u8).min(3);
    s.zoom_percent = (get_u64("zoomPercent", 100) as u32).clamp(100, 200);
    s.keymap = (get_u64("keymap", 0) as u8).min(2);
    s.audio_vol = (get_u64("audioVol", 100) as u32).clamp(0, 100);
    s.hud_detailed = get_bool("hudDetailed", false);
    s.capture_hotkeys = get_bool("captureHotkeys", true);
    s.remote_ime = get_bool("remoteIme", false);
    if let Some(arr) = v.get("customCombos").and_then(|x| x.as_array()) {
        for item in arr {
            let label = item.get("label").and_then(|x| x.as_str()).unwrap_or("");
            let codes: Vec<String> = item
                .get("codes")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if !label.is_empty() && !codes.is_empty() {
                s.custom_combos.push((label.to_string(), codes));
            }
        }
    }
    s
}

pub fn load_viewer_settings() -> ViewerSettings {
    let Some(path) = viewer_settings_path() else {
        return ViewerSettings::default();
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return ViewerSettings::default();
    };
    parse_viewer_settings(&text)
}

pub fn save_viewer_settings(s: &ViewerSettings) {
    let Some(path) = viewer_settings_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let v = serde_json::json!({
        "hudVisible": s.hud_visible,
        "hudOpacity": s.hud_opacity,
        "hudPos": s.hud_pos,
        "fsAutohide": s.fs_autohide,
        "scaleMode": s.scale_mode,
        "zoomPercent": s.zoom_percent,
        "keymap": s.keymap,
        "audioVol": s.audio_vol,
        "hudDetailed": s.hud_detailed,
        "captureHotkeys": s.capture_hotkeys,
        "remoteIme": s.remote_ime,
        "customCombos": s.custom_combos.iter().map(|(label, codes)| {
            serde_json::json!({"label": label, "codes": codes})
        }).collect::<Vec<_>>(),
    });
    if let Ok(text) = serde_json::to_string(&v) {
        let _ = std::fs::write(&path, text);
    }
}

/// 将 Win32 `WM_KEY*` 的虚拟键码、扫描码和扩展键标志映射为 DOM `KeyboardEvent.code`，
/// 与被控端 `crate::input::dom_code_to_vk` 保持严格一致。
pub fn win_key_to_dom_code(vk: u16, scan_code: u16, extended: bool) -> Option<&'static str> {
    let code = match vk {
        0x41 => "KeyA",
        0x42 => "KeyB",
        0x43 => "KeyC",
        0x44 => "KeyD",
        0x45 => "KeyE",
        0x46 => "KeyF",
        0x47 => "KeyG",
        0x48 => "KeyH",
        0x49 => "KeyI",
        0x4A => "KeyJ",
        0x4B => "KeyK",
        0x4C => "KeyL",
        0x4D => "KeyM",
        0x4E => "KeyN",
        0x4F => "KeyO",
        0x50 => "KeyP",
        0x51 => "KeyQ",
        0x52 => "KeyR",
        0x53 => "KeyS",
        0x54 => "KeyT",
        0x55 => "KeyU",
        0x56 => "KeyV",
        0x57 => "KeyW",
        0x58 => "KeyX",
        0x59 => "KeyY",
        0x5A => "KeyZ",
        0x30 => "Digit0",
        0x31 => "Digit1",
        0x32 => "Digit2",
        0x33 => "Digit3",
        0x34 => "Digit4",
        0x35 => "Digit5",
        0x36 => "Digit6",
        0x37 => "Digit7",
        0x38 => "Digit8",
        0x39 => "Digit9",
        0x70 => "F1",
        0x71 => "F2",
        0x72 => "F3",
        0x73 => "F4",
        0x74 => "F5",
        0x75 => "F6",
        0x76 => "F7",
        0x77 => "F8",
        0x78 => "F9",
        0x79 => "F10",
        0x7A => "F11",
        0x7B => "F12",
        0x7C => "F13",
        0x7D => "F14",
        0x7E => "F15",
        0x7F => "F16",
        0x80 => "F17",
        0x81 => "F18",
        0x82 => "F19",
        0x83 => "F20",
        0x84 => "F21",
        0x85 => "F22",
        0x86 => "F23",
        0x87 => "F24",
        0x08 => "Backspace",
        0x09 => "Tab",
        0x0D => {
            if extended {
                "NumpadEnter"
            } else {
                "Enter"
            }
        }
        0x1B => "Escape",
        0x20 => "Space",
        0x21 => "PageUp",
        0x22 => "PageDown",
        0x23 => "End",
        0x24 => "Home",
        0x25 => "ArrowLeft",
        0x26 => "ArrowUp",
        0x27 => "ArrowRight",
        0x28 => "ArrowDown",
        0x2C => "PrintScreen",
        0x2D => "Insert",
        0x2E => "Delete",
        // Shift: WM_KEYDOWN 传 VK_SHIFT (0x10)，用扫描码 0x36 区分右 Shift
        0x10 => {
            if scan_code == 0x36 {
                "ShiftRight"
            } else {
                "ShiftLeft"
            }
        }
        0xA0 => "ShiftLeft",
        0xA1 => "ShiftRight",
        // Control: 用 extended 区分左右
        0x11 => {
            if extended {
                "ControlRight"
            } else {
                "ControlLeft"
            }
        }
        0xA2 => "ControlLeft",
        0xA3 => "ControlRight",
        // Alt: 用 extended 区分左右
        0x12 => {
            if extended {
                "AltRight"
            } else {
                "AltLeft"
            }
        }
        0xA4 => "AltLeft",
        0xA5 => "AltRight",
        0x5B => "MetaLeft",
        0x5C => "MetaRight",
        0x5D => "ContextMenu",
        0x14 => "CapsLock",
        0x90 => "NumLock",
        0x91 => "ScrollLock",
        0xBA => "Semicolon",
        0xBB => "Equal",
        0xBC => "Comma",
        0xBD => "Minus",
        0xBE => "Period",
        0xBF => "Slash",
        0xC0 => "Backquote",
        0xDB => "BracketLeft",
        0xDC => "Backslash",
        0xDD => "BracketRight",
        0xDE => "Quote",
        0x60 => "Numpad0",
        0x61 => "Numpad1",
        0x62 => "Numpad2",
        0x63 => "Numpad3",
        0x64 => "Numpad4",
        0x65 => "Numpad5",
        0x66 => "Numpad6",
        0x67 => "Numpad7",
        0x68 => "Numpad8",
        0x69 => "Numpad9",
        0x6A => "NumpadMultiply",
        0x6B => "NumpadAdd",
        0x6D => "NumpadSubtract",
        0x6E => "NumpadDecimal",
        0x6F => "NumpadDivide",
        _ => return None,
    };
    Some(code)
}

struct QueueInner {
    frames: VecDeque<WireVideoFrame>,
    awaiting_keyframe: bool,
    reset_seq: u64,
    closed: bool,
}

/// 有界压缩帧队列：严格保护 H.264 参考链完整性——绝不在丢弃旧 P 帧后继续喂后续断链 P 帧。
/// 极端背压满队时整段清空、递增 `reset_seq` 通知解码器复位，并阻断后续 P 帧直至新关键帧到达。
pub struct BoundedFrameQueue {
    cap: usize,
    inner: Mutex<QueueInner>,
    cv: Condvar,
}

impl BoundedFrameQueue {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(QueueInner {
                frames: VecDeque::with_capacity(cap.max(1)),
                awaiting_keyframe: false,
                reset_seq: 0,
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    /// 入队一帧；返回 `(当前队列深度, 丢弃帧数, 是否需要请求关键帧)`。
    pub fn push(&self, frame: WireVideoFrame) -> (u32, u64, bool) {
        let mut q = self.inner.lock().unwrap();
        if q.awaiting_keyframe {
            if !frame.keyframe {
                return (q.frames.len() as u32, 1, false);
            }
            q.awaiting_keyframe = false;
        }
        let mut dropped = 0u64;
        if frame.keyframe {
            if q.frames.len() >= self.cap {
                dropped += q.frames.len() as u64;
                q.frames.clear();
            }
            q.frames.push_back(frame);
            let len = q.frames.len() as u32;
            self.cv.notify_one();
            return (len, dropped, false);
        }
        if q.frames.len() >= self.cap {
            // 极端背压：清空残缺 GOP + 复位解码器 + 阻断后续孤立 P 帧，彻底杜绝 DXVA 错误隐藏残影。
            dropped += q.frames.len() as u64 + 1;
            q.frames.clear();
            q.awaiting_keyframe = true;
            q.reset_seq = q.reset_seq.saturating_add(1);
            self.cv.notify_one();
            return (0, dropped, true);
        }
        q.frames.push_back(frame);
        let len = q.frames.len() as u32;
        self.cv.notify_one();
        (len, dropped, false)
    }

    pub fn pop(&self) -> Option<(WireVideoFrame, u32)> {
        let mut q = self.inner.lock().unwrap();
        let frame = q.frames.pop_front()?;
        Some((frame, q.frames.len() as u32))
    }

    /// 供独立渲染线程阻塞等待并批量排空压缩帧队列，返回 `(批次帧, reset_seq, closed)`。
    pub fn pop_batch_wait(&self, timeout: Duration) -> (Vec<WireVideoFrame>, u64, bool) {
        let mut q = self.inner.lock().unwrap();
        if q.frames.is_empty() && !q.closed {
            let (guard, _) = self.cv.wait_timeout(q, timeout).unwrap();
            q = guard;
        }
        let batch: Vec<WireVideoFrame> = q.frames.drain(..).collect();
        (batch, q.reset_seq, q.closed)
    }

    pub fn reset_seq(&self) -> u64 {
        self.inner.lock().unwrap().reset_seq
    }

    pub fn close(&self) {
        let mut q = self.inner.lock().unwrap();
        q.closed = true;
        self.cv.notify_all();
    }

    pub fn len(&self) -> u32 {
        self.inner.lock().unwrap().frames.len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().frames.is_empty()
    }
}

/// UI 线程与独立渲染线程 `mrd-native-render` 之间共享的轻量呈现状态。
struct RenderShared {
    area_w: AtomicU32,
    area_h: AtomicU32,
    video_w: AtomicU32,
    video_h: AtomicU32,
    plan: Mutex<ViewportPlan>,
    screenshot_requested: AtomicBool,
    decoded_total: AtomicU64,
    keyframes_total: AtomicU64,
    ui_hwnd_raw: AtomicU64,
    /// Wave 5：仅在启动、WM_MOVE、WM_DISPLAYCHANGE 由后台线程刷新；
    /// 渲染线程/呈现器只读快照，不再每次呈现或每秒枚举 DXGI。
    local_hdr: Mutex<crate::video::HdrDisplayInfo>,
}

/// 固定容量耗时滑动窗口（用于计算 decode / Present 等待 P95）。
struct LatencyWindow {
    samples: VecDeque<f64>,
    cap: usize,
}

impl LatencyWindow {
    fn new(cap: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(cap),
            cap: cap.max(1),
        }
    }

    fn record_ms(&mut self, ms: f64) {
        if self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(ms);
    }

    fn p95_ms(&self) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<f64> = self.samples.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
        let idx = idx.saturating_sub(1).min(sorted.len() - 1);
        Some(sorted[idx])
    }
}

/// 原生查看器向 `ViewerHandle` 汇报的实时统计共享结构（复用跨平台定义）。
pub use crate::native_viewer_shared::{FileListState, NativeViewerMetrics};

/// 启动原生查看器所需的上下文。
pub struct NativeViewerLaunch {
    pub title: String,
    pub codec: crate::video::VideoCodec,
    pub width: u32,
    pub height: u32,
    pub ctrl_tx: Sender<ControlMsg>,
    pub stop: Arc<AtomicBool>,
    pub host_dead: Arc<AtomicBool>,
    pub metrics: Arc<NativeViewerMetrics>,
    /// Phase 1：Welcome / 首份配置回报中的真实流格式，用于首帧前选择解码与呈现路径。
    pub pixel_format: String,
    pub color_space: String,
    pub hdr_active: bool,
    /// Wave 4：Host 在 Welcome 能力里声明支持 Opus 音频（决定麦克风上行编码方式）。
    pub host_opus_audio: bool,
    /// 启动前在异步上下文预探测好的解码能力，严禁 UI 线程在 WndProc 里同步建 D3D11/MF 设备。
    pub yuv444_decode_supported: bool,
    pub p010_decode_supported: bool,
}

/// 原生查看器句柄：供 `viewer.rs` 泵任务直接投递压缩帧与光标形状更新。
pub struct NativeViewerHandle {
    queue: Arc<BoundedFrameQueue>,
    cursor_slot: Arc<Mutex<Option<crate::video::CursorShapeUpdate>>>,
    hwnd_raw: AtomicU64,
    metrics: Arc<NativeViewerMetrics>,
    ctrl_tx: Sender<ControlMsg>,
    _thread: std::thread::JoinHandle<()>,
}

impl NativeViewerHandle {
    /// 投递一帧压缩视频并由 Condvar 直接唤醒独立渲染线程（不再向 Win32 UI 泵洪泛 WM_APP_FRAME）。
    pub fn push_frame(&self, frame: WireVideoFrame) {
        let (depth, dropped, need_keyframe) = self.queue.push(frame);
        *self.metrics.decode_queue.lock().unwrap() = Some(depth);
        if dropped > 0 {
            self.metrics
                .dropped_by_backpressure
                .fetch_add(dropped, Ordering::Relaxed);
        }
        if need_keyframe {
            let _ = self.ctrl_tx.try_send(ControlMsg::RequestKeyframe);
        }
    }

    /// 投递被控端光标形状/显隐更新并唤醒 UI 线程切换原生 HCURSOR（<5ms 本地硬件光标）。
    pub fn push_cursor_shape(&self, update: crate::video::CursorShapeUpdate) {
        *self.cursor_slot.lock().unwrap() = Some(update);
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            let hwnd = HWND(raw as *mut std::ffi::c_void);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_APP_CURSOR, WPARAM(0), LPARAM(0));
            }
        }
    }

    /// 通知原生窗口退出（例如 Host 断开或 `ViewerHandle::stop()`）。
    pub fn notify_stop(&self) {
        self.queue.close();
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            let hwnd = HWND(raw as *mut std::ffi::c_void);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_APP_STOP, WPARAM(0), LPARAM(0));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HdrOutputMode {
    Pq,
    Hlg,
}

const P010_PRESENT_SHADER: &str = r#"
cbuffer P : register(b0) {
    float4 dst_ndc;   // x0,y0,x1,y1
    float4 src_norm;  // l,t,w,h normalized to the actual texture allocation
    float4 params;    // x=mode(0 SDR BGRA8, 1 HDR RGB10), y=sdr_white_nits, z=peak_nits, w=hlg(0 PQ,1 HLG)
};
Texture2D<float> y_tex : register(t0);
Texture2D<float2> uv_tex : register(t1);
SamplerState lin_sampler : register(s0);

struct VsOut { float4 pos : SV_Position; float2 uv : TEXCOORD0; };

VsOut vs_main(uint id : SV_VertexID) {
    float2 t = float2((id << 1u) & 2u, id & 2u);
    VsOut o;
    o.pos = float4(lerp(dst_ndc.x, dst_ndc.z, t.x), lerp(dst_ndc.y, dst_ndc.w, t.y), 0.0, 1.0);
    o.uv = t;
    return o;
}

float3 yuv_to_rgb(float3 ycc) {
    float y = ycc.x, cb = ycc.y, cr = ycc.z;
    return float3(y + 1.4746 * cr, y - 0.5714 * cr - 0.1646 * cb, y + 1.8814 * cb);
}
float pq_eotf(float e) {
    e = clamp(e, 0.0, 1.0);
    float m1 = 0.1593017578125, m2 = 78.84375;
    float c1 = 0.8359375, c2 = 18.8515625, c3 = 18.6875;
    float p = pow(e, 1.0 / m2);
    return pow(max(p - c1, 0.0) / max(c2 - c3 * p, 1e-6), 1.0 / m1);
}
float hlg_inverse(float e) {
    e = max(e, 0.0);
    if (e <= 0.5) return e * e / 3.0;
    return (exp((e - 0.55991073) / 0.17883277) + 0.28466892) / 12.0;
}
float pq_oetf(float x) {
    x = clamp(x, 0.0, 1.0);
    float m1 = 0.1593017578125, m2 = 78.84375;
    float c1 = 0.8359375, c2 = 18.8515625, c3 = 18.6875;
    float l = pow(x, m1);
    return pow((c1 + c2 * l) / (1.0 + c3 * l), m2);
}
float tonemap_shoulder(float x) {
    const float knee = 0.8;
    if (x <= knee) return x;
    return knee + (1.0 - knee) * tanh((x - knee) / (1.0 - knee) * 0.8);
}

float4 ps_main(VsOut i) : SV_Target {
    float2 uv = src_norm.xy + i.uv * src_norm.zw;
    float yv = y_tex.Sample(lin_sampler, uv);
    float2 uvv = uv_tex.Sample(lin_sampler, uv);
    float3 ycc = float3((yv * 1023.984375 - 64.0) / 876.0,
                        (uvv.x * 1023.984375 - 512.0) / 896.0,
                        (uvv.y * 1023.984375 - 512.0) / 896.0);
    float3 enc = saturate(yuv_to_rgb(ycc));
    bool hlg = params.w > 0.5;
    if (params.x > 0.5 && !hlg) return float4(enc, 1.0);
    float3 lin = float3(hlg ? hlg_inverse(enc.r) : pq_eotf(enc.r),
                        hlg ? hlg_inverse(enc.g) : pq_eotf(enc.g),
                        hlg ? hlg_inverse(enc.b) : pq_eotf(enc.b));
    if (params.x > 0.5) {
        // HLG 输入写 PQ 交换链：解码到显示线性光后重新按 PQ/10000nits 编码。
        float3 nits = pow(max(lin, 0.0), 1.2) * max(params.z, 80.0);
        return float4(pq_oetf(nits.r / 10000.0), pq_oetf(nits.g / 10000.0),
                      pq_oetf(nits.b / 10000.0), 1.0);
    }
    float3 nits = hlg ? pow(max(lin, 0.0), 1.2) * max(params.z, 80.0) : lin * 10000.0;
    float3 x = max(nits, 0.0) / max(params.y, 80.0);
    x = float3(tonemap_shoulder(x.r), tonemap_shoulder(x.g), tonemap_shoulder(x.b));
    // BT.2020 -> BT.709 线性光（保持 SDR 白点后按 2.2 gamma 输出到 BGRA8）。
    float3 l709 = float3(dot(x, float3(1.6605, -0.5876, -0.0728)),
                         dot(x, float3(-0.1246, 1.1329, -0.0083)),
                         dot(x, float3(-0.0182, -0.1006, 1.1187)));
    l709 = saturate(l709);
    return float4(pow(l709, 1.0 / 2.2), 1.0);
}
"#;

/// Phase 1：P010 10 位平面（解码器输出）→ SwapChain 的 GPU 着色器呈现器。
///
/// HDR 交换链（R10G10B10A2）直接输出 BT.2020 PQ/HLG 编码信号；SDR 交换链（BGRA8）在
/// 同一着色器内完成 PQ/HLG 解码与 BT.2020→BT.709 连续保色肩部色调映射。
struct P010Blitter {
    vs: windows::Win32::Graphics::Direct3D11::ID3D11VertexShader,
    ps: windows::Win32::Graphics::Direct3D11::ID3D11PixelShader,
    cb: windows::Win32::Graphics::Direct3D11::ID3D11Buffer,
    raster: windows::Win32::Graphics::Direct3D11::ID3D11RasterizerState,
    sampler: windows::Win32::Graphics::Direct3D11::ID3D11SamplerState,
}

impl P010Blitter {
    fn new(device: &ID3D11Device) -> Result<Self, String> {
        use windows::Win32::Graphics::Direct3D11::*;
        static VS_CACHE: crate::win::gpu::ShaderCache = OnceLock::new();
        static PS_CACHE: crate::win::gpu::ShaderCache = OnceLock::new();
        let vs_bytes = crate::win::gpu::compile_hlsl_cached(
            &VS_CACHE,
            P010_PRESENT_SHADER,
            "vs_main",
            "vs_5_0",
        )?;
        let ps_bytes = crate::win::gpu::compile_hlsl_cached(
            &PS_CACHE,
            P010_PRESENT_SHADER,
            "ps_main",
            "ps_5_0",
        )?;
        let mut vs = None;
        unsafe { device.CreateVertexShader(vs_bytes, None, Some(&mut vs)) }
            .map_err(|e| format!("CreateVertexShader(present): {e}"))?;
        let vs = vs.ok_or_else(|| "CreateVertexShader returned null".to_string())?;
        let mut ps = None;
        unsafe { device.CreatePixelShader(ps_bytes, None, Some(&mut ps)) }
            .map_err(|e| format!("CreatePixelShader(present): {e}"))?;
        let ps = ps.ok_or_else(|| "CreatePixelShader returned null".to_string())?;
        let mut cb = None;
        unsafe {
            device.CreateBuffer(
                &D3D11_BUFFER_DESC {
                    ByteWidth: 48,
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                    CPUAccessFlags: 0,
                    MiscFlags: 0,
                    StructureByteStride: 0,
                },
                None,
                Some(&mut cb),
            )
        }
        .map_err(|e| format!("CreateBuffer(present cb): {e}"))?;
        let cb = cb.ok_or_else(|| "CreateBuffer returned null".to_string())?;
        let mut raster = None;
        unsafe {
            device.CreateRasterizerState(
                &D3D11_RASTERIZER_DESC {
                    FillMode: D3D11_FILL_SOLID,
                    CullMode: D3D11_CULL_NONE,
                    ScissorEnable: true.into(),
                    ..Default::default()
                },
                Some(&mut raster),
            )
        }
        .map_err(|e| format!("CreateRasterizerState(present): {e}"))?;
        let raster = raster.ok_or_else(|| "CreateRasterizerState returned null".to_string())?;
        let sd = D3D11_SAMPLER_DESC {
            Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
            AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
            ComparisonFunc: D3D11_COMPARISON_NEVER,
            ..Default::default()
        };
        let mut sampler = None;
        unsafe { device.CreateSamplerState(&sd, Some(&mut sampler)) }
            .map_err(|e| format!("CreateSamplerState(present): {e}"))?;
        let sampler = sampler.ok_or_else(|| "CreateSamplerState returned null".to_string())?;
        Ok(Self {
            vs,
            ps,
            cb,
            raster,
            sampler,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn draw(
        &self,
        context: &ID3D11DeviceContext,
        ysrv: &ID3D11ShaderResourceView,
        uvsrv: &ID3D11ShaderResourceView,
        rtv: &ID3D11RenderTargetView,
        out_w: u32,
        out_h: u32,
        tex_w: u32,
        tex_h: u32,
        src: RECT,
        dst: RECT,
        hdr: bool,
        hlg: bool,
        white_nits: f32,
        peak_nits: f32,
    ) {
        let ow = out_w.max(1) as f32;
        let oh = out_h.max(1) as f32;
        let tw = tex_w.max(1) as f32;
        let th = tex_h.max(1) as f32;
        let params: [f32; 12] = [
            -1.0 + 2.0 * dst.left as f32 / ow,
            1.0 - 2.0 * dst.top as f32 / oh,
            -1.0 + 2.0 * dst.right as f32 / ow,
            1.0 - 2.0 * dst.bottom as f32 / oh,
            src.left as f32 / tw,
            src.top as f32 / th,
            (src.right - src.left) as f32 / tw,
            (src.bottom - src.top) as f32 / th,
            if hdr { 1.0 } else { 0.0 },
            white_nits.max(80.0),
            peak_nits.max(80.0),
            if hlg { 1.0 } else { 0.0 },
        ];
        unsafe {
            context.UpdateSubresource(&self.cb, 0, None, params.as_ptr().cast(), 0, 0);
            context.ClearRenderTargetView(rtv, &[0.0, 0.0, 0.0, 1.0]);
            context.RSSetState(&self.raster);
            context.IASetPrimitiveTopology(
                windows::Win32::Graphics::Direct3D::D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST,
            );
            context.VSSetShader(&self.vs, None);
            context.PSSetShader(&self.ps, None);
            context.VSSetConstantBuffers(0, Some(&[Some(self.cb.clone())]));
            context.PSSetConstantBuffers(0, Some(&[Some(self.cb.clone())]));
            context.PSSetShaderResources(0, Some(&[Some(ysrv.clone()), Some(uvsrv.clone())]));
            context.PSSetSamplers(0, Some(&[Some(self.sampler.clone())]));
            context.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None);
            context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: ow,
                Height: oh,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            }]));
            let scissor = RECT {
                left: dst.left.clamp(0, out_w as i32),
                top: dst.top.clamp(0, out_h as i32),
                right: dst.right.clamp(0, out_w as i32),
                bottom: dst.bottom.clamp(0, out_h as i32),
            };
            context.RSSetScissorRects(Some(&[scissor]));
            context.Draw(3, 0);
            context.OMSetRenderTargets(None, None);
            let nulls: [Option<ID3D11ShaderResourceView>; 2] = [None, None];
            context.PSSetShaderResources(0, Some(&nulls));
        }
    }
}

#[derive(Debug)]
enum PresentError {
    DeviceLost,
    Other,
}

struct D3dPresenter {
    device: ID3D11Device,
    _context: ID3D11DeviceContext,
    video_device: ID3D11VideoDevice,
    video_context: ID3D11VideoContext,
    swap_chain: IDXGISwapChain1,
    waitable: HANDLE,
    swap_flags: u32,
    allow_tearing: bool,
    tearing_enabled: bool,
    swap_w: u32,
    swap_h: u32,
    vp_key: (u32, u32, u32, u32),
    enumerator: Option<ID3D11VideoProcessorEnumerator>,
    processor: Option<ID3D11VideoProcessor>,
    hdr_mode: Option<HdrOutputMode>,
    blitter: Option<P010Blitter>,
    p010_copy: Option<(u32, u32, ID3D11Texture2D)>,
    /// 当前 P010 码流是否为 HLG（由 Host StreamConfigApplied 提供，而不是由本地交换链模式推断）。
    source_hlg: bool,
    /// 后台线程最近一次探测到的本地显示器 HDR 能力。
    local_hdr: crate::video::HdrDisplayInfo,
}

impl D3dPresenter {
    fn create(hwnd: HWND, client_w: u32, client_h: u32) -> Result<Self, String> {
        Self::create_inner(hwnd, client_w, client_h, None)
    }

    fn create_hdr(
        hwnd: HWND,
        client_w: u32,
        client_h: u32,
        mode: HdrOutputMode,
    ) -> Result<Self, String> {
        Self::create_inner(hwnd, client_w, client_h, Some(mode))
    }

    fn create_inner(
        hwnd: HWND,
        client_w: u32,
        client_h: u32,
        hdr_mode: Option<HdrOutputMode>,
    ) -> Result<Self, String> {
        let w = client_w.max(1);
        let h = client_h.max(1);
        let mut device = None;
        let mut context = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
        let device = device.ok_or_else(|| "D3D11CreateDevice returned null".to_string())?;
        let context = context.ok_or_else(|| "D3D11CreateDevice context null".to_string())?;
        if let Ok(mt) = context.cast::<ID3D11Multithread>() {
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }

        let video_device: ID3D11VideoDevice = device
            .cast()
            .map_err(|e| format!("cast ID3D11VideoDevice: {e}"))?;
        let video_context: ID3D11VideoContext = context
            .cast()
            .map_err(|e| format!("cast ID3D11VideoContext: {e}"))?;

        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("cast IDXGIDevice: {e}"))?;
        let adapter = unsafe { dxgi_device.GetAdapter() }
            .map_err(|e| format!("IDXGIDevice::GetAdapter: {e}"))?;
        let adapter_desc = unsafe { adapter.GetDesc() }.ok();
        let adapter_info = adapter_desc
            .as_ref()
            .map(|d| {
                let end = d
                    .Description
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(d.Description.len());
                let name = String::from_utf16_lossy(&d.Description[..end]);
                format!("{name} (vid=0x{:04x} did=0x{:04x})", d.VendorId, d.DeviceId)
            })
            .unwrap_or_else(|| "unknown".into());
        let factory: IDXGIFactory2 = unsafe { adapter.GetParent() }
            .map_err(|e| format!("IDXGIAdapter::GetParent(IDXGIFactory2): {e}"))?;

        let allow_tearing = factory
            .cast::<IDXGIFactory5>()
            .ok()
            .map(|f5| {
                let mut val = 0u32;
                let ok = unsafe {
                    f5.CheckFeatureSupport(
                        DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                        (&mut val as *mut u32).cast(),
                        std::mem::size_of::<u32>() as u32,
                    )
                }
                .is_ok();
                ok && val != 0
            })
            .unwrap_or(false);

        // 默认启用 ALLOW_TEARING 消除 VSync 帧等待延迟（设 MRD_NATIVE_VSYNC=1 可显式开启垂直同步）。
        let tearing_enabled = allow_tearing && std::env::var_os("MRD_NATIVE_VSYNC").is_none();
        crate::log_diag(&format!(
            "[rd-viewer] d3d11 presenter init adapter={adapter_info} swap={w}x{h} hdr={hdr_mode:?} allow_tearing={allow_tearing} tearing={tearing_enabled}"
        ));

        let mut swap_flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT.0 as u32;
        if allow_tearing {
            swap_flags |= DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32;
        }

        let desc = DXGI_SWAP_CHAIN_DESC1 {
            Width: w,
            Height: h,
            Format: if hdr_mode.is_some() {
                DXGI_FORMAT_R10G10B10A2_UNORM
            } else {
                DXGI_FORMAT_B8G8R8A8_UNORM
            },
            Stereo: false.into(),
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            Scaling: DXGI_SCALING_STRETCH,
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
            Flags: swap_flags,
        };

        let swap_chain =
            unsafe { factory.CreateSwapChainForHwnd(&device, hwnd, &desc, None, None) }
                .map_err(|e| format!("CreateSwapChainForHwnd: {e}"))?;

        let sc2: IDXGISwapChain2 = swap_chain
            .cast()
            .map_err(|e| format!("cast IDXGISwapChain2: {e}"))?;
        unsafe { sc2.SetMaximumFrameLatency(1) }
            .map_err(|e| format!("SetMaximumFrameLatency(1): {e}"))?;
        let waitable = unsafe { sc2.GetFrameLatencyWaitableObject() };

        // Phase 1：真 HDR10 交换链 —— 声明 PQ/HLG 色彩空间并写入 BT.2020 静态元数据。
        if let Some(mode) = hdr_mode {
            let sc3: windows::Win32::Graphics::Dxgi::IDXGISwapChain3 = swap_chain
                .cast()
                .map_err(|e| format!("cast IDXGISwapChain3: {e}"))?;
            let cs = DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020;
            let _ = mode;
            unsafe { sc3.SetColorSpace1(cs) }.map_err(|e| format!("SetColorSpace1(HDR): {e}"))?;
            let meta = DXGI_HDR_METADATA_HDR10 {
                RedPrimary: [35400, 14600],
                GreenPrimary: [8500, 39850],
                BluePrimary: [6550, 2300],
                WhitePoint: [15635, 16450],
                MaxMasteringLuminance: 1000 * 10000,
                MinMasteringLuminance: 50,
                MaxContentLightLevel: 1000,
                MaxFrameAverageLightLevel: 400,
            };
            if let Ok(sc4) = swap_chain.cast::<windows::Win32::Graphics::Dxgi::IDXGISwapChain4>() {
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&meta as *const DXGI_HDR_METADATA_HDR10).cast::<u8>(),
                        std::mem::size_of::<DXGI_HDR_METADATA_HDR10>(),
                    )
                };
                let _ = unsafe {
                    sc4.SetHDRMetaData(
                        windows::Win32::Graphics::Dxgi::DXGI_HDR_METADATA_TYPE_HDR10,
                        Some(bytes),
                    )
                };
            }
        }

        Ok(Self {
            device,
            _context: context,
            video_device,
            video_context,
            swap_chain,
            waitable,
            swap_flags,
            allow_tearing,
            tearing_enabled,
            swap_w: w,
            swap_h: h,
            vp_key: (0, 0, 0, 0),
            enumerator: None,
            processor: None,
            hdr_mode,
            blitter: None,
            p010_copy: None,
            source_hlg: false,
            local_hdr: crate::video::HdrDisplayInfo::sdr(),
        })
    }

    fn device(&self) -> &ID3D11Device {
        &self.device
    }

    fn ensure_size(&mut self, w: u32, h: u32) -> Result<(), PresentError> {
        let w = w.max(1);
        let h = h.max(1);
        if w == self.swap_w && h == self.swap_h {
            return Ok(());
        }
        self.processor = None;
        self.enumerator = None;
        self.vp_key = (0, 0, 0, 0);
        let res = unsafe {
            self.swap_chain.ResizeBuffers(
                0,
                w,
                h,
                DXGI_FORMAT_UNKNOWN,
                windows::Win32::Graphics::Dxgi::DXGI_SWAP_CHAIN_FLAG(self.swap_flags as i32),
            )
        };
        match res {
            Ok(()) => {
                self.swap_w = w;
                self.swap_h = h;
                Ok(())
            }
            Err(e)
                if e.code() == DXGI_ERROR_DEVICE_REMOVED || e.code() == DXGI_ERROR_DEVICE_RESET =>
            {
                Err(PresentError::DeviceLost)
            }
            Err(_) => Err(PresentError::Other),
        }
    }

    fn ensure_video_processor(
        &mut self,
        src_w: u32,
        src_h: u32,
        src_fmt: crate::video::PixelFormat,
    ) -> Result<(), PresentError> {
        let mode_code = match self.hdr_mode {
            None => 0,
            Some(HdrOutputMode::Pq) => 1,
            Some(HdrOutputMode::Hlg) => 2,
        };
        let key = (src_w, src_h, src_fmt.code(), mode_code);
        if self.vp_key == key && self.processor.is_some() && self.enumerator.is_some() {
            return Ok(());
        }
        let rate = DXGI_RATIONAL {
            Numerator: 60,
            Denominator: 1,
        };
        let content = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
            InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            InputFrameRate: rate,
            InputWidth: src_w.max(1),
            InputHeight: src_h.max(1),
            OutputFrameRate: rate,
            OutputWidth: self.swap_w.max(1),
            OutputHeight: self.swap_h.max(1),
            Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
        };
        let enumerator = unsafe { self.video_device.CreateVideoProcessorEnumerator(&content) }
            .map_err(|_| PresentError::Other)?;
        let processor = unsafe { self.video_device.CreateVideoProcessor(&enumerator, 0) }
            .map_err(|_| PresentError::Other)?;
        unsafe {
            self.video_context
                .VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            let bg = D3D11_VIDEO_COLOR {
                Anonymous: D3D11_VIDEO_COLOR_0 {
                    RGBA: D3D11_VIDEO_COLOR_RGBA {
                        R: 0.0,
                        G: 0.0,
                        B: 0.0,
                        A: 1.0,
                    },
                },
            };
            self.video_context
                .VideoProcessorSetOutputBackgroundColor(&processor, false, &bg);
            // SDR：BT.709 Limited NV12/P010 → Full sRGB BGRA；
            // HDR：BT.2020 PQ/HLG P010 → Full PQ R10G10B10A2（交给 HDR10 交换链直出）。
            if let Ok(vc1) = self.video_context.cast::<ID3D11VideoContext1>() {
                let (stream_cs, output_cs) = match (self.hdr_mode, src_fmt) {
                    (
                        Some(HdrOutputMode::Pq),
                        crate::video::PixelFormat::P010,
                    ) => (
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_YCBCR_STUDIO_G2084_LEFT_P2020,
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020,
                    ),
                    (
                        Some(HdrOutputMode::Hlg),
                        crate::video::PixelFormat::P010,
                    ) => (
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_YCBCR_STUDIO_GHLG_TOPLEFT_P2020,
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020,
                    ),
                    _ => (
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                        windows::Win32::Graphics::Dxgi::Common::DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                    ),
                };
                vc1.VideoProcessorSetStreamColorSpace1(&processor, 0, stream_cs);
                vc1.VideoProcessorSetOutputColorSpace1(&processor, output_cs);
            }
        }
        self.enumerator = Some(enumerator);
        self.processor = Some(processor);
        self.vp_key = key;
        Ok(())
    }

    /// 将解码后的 D3D11 NV12 表面经 GPU 视频处理器直接缩放色转到 SwapChain 后台缓冲并 Present，
    /// 返回本次帧延迟等待 + Present 总耗时（毫秒）。
    fn present_surface(
        &mut self,
        surface: &DecodedSurface,
        client_w: u32,
        client_h: u32,
        plan: ViewportPlan,
    ) -> Result<f64, PresentError> {
        // HDR10/HLG 10 位流由硬件 VideoProcessor 直接输出到 R10G10B10A2 HDR10 交换链；
        // 本地 SDR 显示器仍走自定义着色器做 PQ/HLG→BT.709 色调映射。
        if surface.pixel_format == crate::video::PixelFormat::P010 && self.hdr_mode.is_none() {
            return self.present_p010(surface, client_w, client_h, plan);
        }
        if surface.pixel_format != crate::video::PixelFormat::P010 && self.hdr_mode.is_some() {
            return Err(PresentError::Other);
        }
        self.ensure_size(client_w, client_h)?;
        self.ensure_video_processor(surface.width, surface.height, surface.pixel_format)?;

        let wait_start = Instant::now();
        if !self.waitable.is_invalid() {
            unsafe {
                // 至多等 4ms：Present(1) 的 vsync 节奏已足够定位帧时序；
                // 在消息泵线程上长等（旧 50ms）会把鼠标/键盘消息饿死，
                // 真机症状：光标「慢放」式迟滞。超时直接继续渲染本帧。
                let _ = WaitForSingleObjectEx(self.waitable, 4, false);
            }
        }

        let backbuffer: ID3D11Texture2D =
            unsafe { self.swap_chain.GetBuffer(0) }.map_err(|_| PresentError::Other)?;

        let enumerator = self.enumerator.as_ref().unwrap();
        let processor = self.processor.as_ref().unwrap();

        let in_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPIV {
                    MipSlice: 0,
                    ArraySlice: surface.subresource,
                },
            },
        };
        let mut input_view = None;
        unsafe {
            self.video_device.CreateVideoProcessorInputView(
                &surface.texture,
                enumerator,
                &in_desc,
                Some(&mut input_view),
            )
        }
        .map_err(|_| PresentError::Other)?;

        let out_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            ..Default::default()
        };
        let mut output_view = None;
        unsafe {
            self.video_device.CreateVideoProcessorOutputView(
                &backbuffer,
                enumerator,
                &out_desc,
                Some(&mut output_view),
            )
        }
        .map_err(|_| PresentError::Other)?;

        // 源/目标矩形都由调用方的同一份 plan 给出（呈现与鼠标映射共用），
        // 裁剪场景下源矩形是视频帧的子区（见 plan_viewport）。
        // 切换画质/分辨率瞬间 plan 可能还停留在旧尺寸：必须严格钳制在当前 surface 范围内，
        // 否则 VideoProcessorBlt 返回 E_INVALIDARG 导致画面直接闪退！
        let sw_i = surface.width.max(1) as i32;
        let sh_i = surface.height.max(1) as i32;
        let src_rect = if plan.src_l >= 0
            && plan.src_t >= 0
            && plan.src_w > 0
            && plan.src_h > 0
            && plan.src_l + plan.src_w <= sw_i
            && plan.src_t + plan.src_h <= sh_i
        {
            RECT {
                left: plan.src_l,
                top: plan.src_t,
                right: plan.src_l + plan.src_w,
                bottom: plan.src_t + plan.src_h,
            }
        } else {
            RECT {
                left: 0,
                top: 0,
                right: sw_i,
                bottom: sh_i,
            }
        };
        let dst_rect = plan.dst.to_rect();

        unsafe {
            self.video_context.VideoProcessorSetStreamSourceRect(
                processor,
                0,
                true,
                Some(&src_rect),
            );
            self.video_context
                .VideoProcessorSetStreamDestRect(processor, 0, true, Some(&dst_rect));
        }

        let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
            Enable: true.into(),
            pInputSurface: ManuallyDrop::new(input_view),
            ..Default::default()
        };
        let blt_res = unsafe {
            self.video_context.VideoProcessorBlt(
                processor,
                output_view.as_ref().unwrap(),
                0,
                std::slice::from_ref(&stream),
            )
        };
        unsafe {
            ManuallyDrop::drop(&mut stream.pInputSurface);
        }
        blt_res.map_err(|e| {
            if e.code() == DXGI_ERROR_DEVICE_REMOVED || e.code() == DXGI_ERROR_DEVICE_RESET {
                PresentError::DeviceLost
            } else {
                PresentError::Other
            }
        })?;

        let (sync_interval, present_flags) = if self.tearing_enabled && self.allow_tearing {
            (0u32, DXGI_PRESENT_ALLOW_TEARING)
        } else {
            (1u32, DXGI_PRESENT(0))
        };
        let present_res = unsafe { self.swap_chain.Present(sync_interval, present_flags) };
        let present_ms = wait_start.elapsed().as_secs_f64() * 1000.0;
        match present_res.ok() {
            Ok(()) => Ok(present_ms),
            Err(e)
                if e.code() == DXGI_ERROR_DEVICE_REMOVED || e.code() == DXGI_ERROR_DEVICE_RESET =>
            {
                Err(PresentError::DeviceLost)
            }
            Err(_) => Err(PresentError::Other),
        }
    }
}

impl D3dPresenter {
    fn make_p010_views(
        device: &ID3D11Device,
        texture: &ID3D11Texture2D,
        subresource: u32,
    ) -> Result<(ID3D11ShaderResourceView, ID3D11ShaderResourceView), String> {
        let mut td = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut td) };
        let srv = |fmt: windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT| {
            let desc = if td.ArraySize > 1 {
                D3D11_SHADER_RESOURCE_VIEW_DESC {
                    Format: fmt,
                    ViewDimension:
                        windows::Win32::Graphics::Direct3D::D3D_SRV_DIMENSION_TEXTURE2DARRAY,
                    Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                        Texture2DArray:
                            windows::Win32::Graphics::Direct3D11::D3D11_TEX2D_ARRAY_SRV {
                                MostDetailedMip: 0,
                                MipLevels: 1,
                                FirstArraySlice: subresource.min(td.ArraySize.saturating_sub(1)),
                                ArraySize: 1,
                            },
                    },
                }
            } else {
                D3D11_SHADER_RESOURCE_VIEW_DESC {
                    Format: fmt,
                    ViewDimension: windows::Win32::Graphics::Direct3D::D3D_SRV_DIMENSION_TEXTURE2D,
                    Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                        Texture2D: D3D11_TEX2D_SRV {
                            MostDetailedMip: 0,
                            MipLevels: 1,
                        },
                    },
                }
            };
            let mut view = None;
            unsafe { device.CreateShaderResourceView(texture, Some(&desc), Some(&mut view)) }
                .map_err(|e| format!("CreateSRV(P010 plane {fmt:?}): {e}"))?;
            view.ok_or_else(|| format!("CreateSRV(P010 plane {fmt:?}) returned null"))
        };
        Ok((srv(DXGI_FORMAT_R16_UNORM)?, srv(DXGI_FORMAT_R16G16_UNORM)?))
    }

    /// Phase 1：P010 解码表面经 GPU 着色器呈现。HDR 交换链直接输出 PQ/HLG 信号；
    /// SDR 交换链（本地非 HDR 显示器或流已回落）输出 BT.709 色调映射结果。
    fn present_p010(
        &mut self,
        surface: &DecodedSurface,
        client_w: u32,
        client_h: u32,
        plan: ViewportPlan,
    ) -> Result<f64, PresentError> {
        self.ensure_size(client_w, client_h)?;
        if self.blitter.is_none() {
            self.blitter = Some(P010Blitter::new(&self.device).map_err(|e| {
                crate::log_diag(&format!("[rd-viewer] P010 blitter init failed: {e}"));
                PresentError::Other
            })?);
        }
        let wait_start = Instant::now();
        if !self.waitable.is_invalid() {
            unsafe {
                let _ = WaitForSingleObjectEx(self.waitable, 4, false);
            }
        }

        // 解码器表面未必带 SHADER_RESOURCE 绑定；失败时先拷贝到自己的 P010 纹理再建 SRV。
        let (ysrv, uvsrv) =
            match Self::make_p010_views(&self.device, &surface.texture, surface.subresource) {
                Ok(v) => v,
                Err(first_err) => {
                    let mut td = D3D11_TEXTURE2D_DESC::default();
                    unsafe { surface.texture.GetDesc(&mut td) };
                    let need_new = self
                        .p010_copy
                        .as_ref()
                        .is_none_or(|(w, h, _)| *w != td.Width || *h != td.Height);
                    if need_new {
                        td.ArraySize = 1;
                        td.MipLevels = 1;
                        td.BindFlags = D3D11_BIND_SHADER_RESOURCE.0 as u32;
                        td.Usage = D3D11_USAGE_DEFAULT;
                        td.CPUAccessFlags = 0;
                        td.MiscFlags = 0;
                        let mut copy = None;
                        unsafe { self.device.CreateTexture2D(&td, None, Some(&mut copy)) }
                            .map_err(|_| PresentError::Other)?;
                        self.p010_copy = Some((td.Width, td.Height, copy.unwrap()));
                    }
                    let (_, _, copy) = self.p010_copy.as_ref().unwrap();
                    unsafe {
                        self._context.CopySubresourceRegion(
                            copy,
                            0,
                            0,
                            0,
                            0,
                            &surface.texture,
                            surface.subresource,
                            None,
                        );
                    }
                    Self::make_p010_views(&self.device, copy, 0).map_err(|e| {
                        crate::log_diag(&format!(
                            "[rd-viewer] P010 SRV failed ({first_err}); copy fallback failed: {e}"
                        ));
                        PresentError::Other
                    })?
                }
            };

        let backbuffer: ID3D11Texture2D =
            unsafe { self.swap_chain.GetBuffer(0) }.map_err(|_| PresentError::Other)?;
        let rtv_desc = D3D11_RENDER_TARGET_VIEW_DESC {
            Format: if self.hdr_mode.is_some() {
                DXGI_FORMAT_R10G10B10A2_UNORM
            } else {
                DXGI_FORMAT_B8G8R8A8_UNORM
            },
            ViewDimension: D3D11_RTV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_RENDER_TARGET_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_RTV { MipSlice: 0 },
            },
        };
        let mut rtv = None;
        unsafe {
            self.device
                .CreateRenderTargetView(&backbuffer, Some(&rtv_desc), Some(&mut rtv))
        }
        .map_err(|_| PresentError::Other)?;
        let rtv = rtv.ok_or(PresentError::Other)?;

        let mut td = D3D11_TEXTURE2D_DESC::default();
        unsafe { surface.texture.GetDesc(&mut td) };

        let sw_i = surface.width.max(1) as i32;
        let sh_i = surface.height.max(1) as i32;
        let src_rect = if plan.src_l >= 0
            && plan.src_t >= 0
            && plan.src_w > 0
            && plan.src_h > 0
            && plan.src_l + plan.src_w <= sw_i
            && plan.src_t + plan.src_h <= sh_i
        {
            RECT {
                left: plan.src_l,
                top: plan.src_t,
                right: plan.src_l + plan.src_w,
                bottom: plan.src_t + plan.src_h,
            }
        } else {
            RECT {
                left: 0,
                top: 0,
                right: sw_i,
                bottom: sh_i,
            }
        };
        let dst_rect = plan.dst.to_rect();
        let (hdr, hlg) = match self.hdr_mode {
            Some(HdrOutputMode::Pq) => (true, self.source_hlg),
            Some(HdrOutputMode::Hlg) => (true, self.source_hlg),
            None => (false, self.source_hlg),
        };
        let local_hdr = self.local_hdr;
        self.blitter.as_ref().unwrap().draw(
            &self._context,
            &ysrv,
            &uvsrv,
            &rtv,
            self.swap_w,
            self.swap_h,
            td.Width,
            td.Height,
            src_rect,
            dst_rect,
            hdr,
            hlg,
            local_hdr.sdr_white_nits.clamp(80.0, 1000.0),
            local_hdr.effective_peak_nits(),
        );

        let (sync_interval, present_flags) = if self.tearing_enabled && self.allow_tearing {
            (0u32, DXGI_PRESENT_ALLOW_TEARING)
        } else {
            (1u32, DXGI_PRESENT(0))
        };
        let present_res = unsafe { self.swap_chain.Present(sync_interval, present_flags) };
        let present_ms = wait_start.elapsed().as_secs_f64() * 1000.0;
        match present_res.ok() {
            Ok(()) => Ok(present_ms),
            Err(e)
                if e.code() == DXGI_ERROR_DEVICE_REMOVED || e.code() == DXGI_ERROR_DEVICE_RESET =>
            {
                Err(PresentError::DeviceLost)
            }
            Err(_) => Err(PresentError::Other),
        }
    }

    /// 把已解码 NV12 表面回读到 CPU 并转码为 PNG 字节（面板「本地截屏」用，零上传）。
    fn capture_png(&self, surface: &DecodedSurface) -> Result<Vec<u8>, String> {
        use windows::Win32::Graphics::Direct3D11::{
            D3D11_CPU_ACCESS_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_USAGE_STAGING,
        };
        let mut desc = windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC::default();
        unsafe { surface.texture.GetDesc(&mut desc) };
        desc.BindFlags = 0;
        desc.Usage = D3D11_USAGE_STAGING;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.MiscFlags = 0;
        // 解码表面常为 Texture2DArray，仅复制单个解码 slice，避免分配整组纹理数组。
        desc.ArraySize = 1;
        desc.MipLevels = 1;
        let mut staging = None;
        unsafe {
            self.device
                .CreateTexture2D(&desc, None, Some(&mut staging))
                .map_err(|e| format!("CreateTexture2D(staging): {e}"))?;
            let staging = staging.ok_or_else(|| "staging texture null".to_string())?;
            self._context.CopySubresourceRegion(
                &staging,
                0,
                0,
                0,
                0,
                &surface.texture,
                surface.subresource,
                None,
            );
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self._context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("Map(staging): {e}"))?;
            let w = surface.width as usize;
            let h = surface.height as usize;
            let pitch = mapped.RowPitch as usize;
            let base = mapped.pData as *const u8;
            let mut rgb = vec![0u8; w * h * 3];
            if surface.pixel_format == crate::video::PixelFormat::Yuv444 {
                // D3D11 AYUV 内存布局为 V/U/Y/A；按 BT.709 limited 转 RGB，与编码端一致。
                for y in 0..h {
                    let row = std::slice::from_raw_parts(base.add(y * pitch), pitch);
                    for x in 0..w {
                        let o = x * 4;
                        let v = row[o] as f64 - 128.0;
                        let u = row[o + 1] as f64 - 128.0;
                        let yy = (row[o + 2] as f64 - 16.0).max(0.0) * 1.164;
                        let rgb_o = (y * w + x) * 3;
                        rgb[rgb_o] = (yy + 1.793 * v).round().clamp(0.0, 255.0) as u8;
                        rgb[rgb_o + 1] =
                            (yy - 0.213 * u - 0.533 * v).round().clamp(0.0, 255.0) as u8;
                        rgb[rgb_o + 2] = (yy + 2.112 * u).round().clamp(0.0, 255.0) as u8;
                    }
                }
            } else if surface.pixel_format == crate::video::PixelFormat::P010 {
                // P010：每分量 16 位容器高 10 位有效；与着色器一致区分 PQ / HLG 后按本机 SDR 白电平归一化。
                let rd16 = |row: &[u8], off: usize| -> f64 {
                    let v = u16::from_le_bytes([row[off], row[off + 1]]);
                    ((v >> 6) & 0x3FF) as f64
                };
                let pq_eotf = |e: f64| -> f64 {
                    let e = e.clamp(0.0, 1.0);
                    let m1 = 0.1593017578125_f64;
                    let m2 = 78.84375_f64;
                    let c1 = 0.8359375_f64;
                    let c2 = 18.8515625_f64;
                    let c3 = 18.6875_f64;
                    let p = e.powf(1.0 / m2);
                    (((p - c1).max(0.0)) / (c2 - c3 * p).max(1e-6)).powf(1.0 / m1)
                };
                let hlg_inverse = |e: f64| -> f64 {
                    let e = e.max(0.0);
                    if e <= 0.5 {
                        e * e / 3.0
                    } else {
                        (((e - 0.55991073) / 0.17883277).exp() + 0.28466892) / 12.0
                    }
                };
                let is_hlg = self.source_hlg;
                let sdr_white_nits = self.local_hdr.sdr_white_nits.clamp(80.0, 1000.0) as f64;
                let peak_nits = self.local_hdr.effective_peak_nits().max(80.0) as f64;
                let uv_base = pitch * desc.Height as usize;
                for y in 0..h {
                    let yrow = std::slice::from_raw_parts(base.add(y * pitch), pitch);
                    let uv_row =
                        std::slice::from_raw_parts(base.add(uv_base + (y / 2) * pitch), pitch);
                    for x in 0..w {
                        let yn = (rd16(yrow, x * 2) - 64.0) / 876.0;
                        let u = (rd16(uv_row, (x / 2) * 4) - 512.0) / 896.0;
                        let v = (rd16(uv_row, (x / 2) * 4 + 2) - 512.0) / 896.0;
                        let r2020 = (yn + 1.4746 * v).clamp(0.0, 1.0);
                        let g2020 =
                            (yn - 0.16455312684366 * u - 0.57135312684366 * v).clamp(0.0, 1.0);
                        let b2020 = (yn + 1.8814 * u).clamp(0.0, 1.0);
                        let lin = if is_hlg {
                            [
                                hlg_inverse(r2020).max(0.0).powf(1.2) * peak_nits,
                                hlg_inverse(g2020).max(0.0).powf(1.2) * peak_nits,
                                hlg_inverse(b2020).max(0.0).powf(1.2) * peak_nits,
                            ]
                        } else {
                            [
                                pq_eotf(r2020) * 10000.0,
                                pq_eotf(g2020) * 10000.0,
                                pq_eotf(b2020) * 10000.0,
                            ]
                        };
                        // BT.2020 -> BT.709 + 按本机 SDR 白电平简单肩部映射。
                        let l709 = [
                            (1.6605 * lin[0] - 0.5876 * lin[1] - 0.0728 * lin[2]) / sdr_white_nits,
                            (-0.1246 * lin[0] + 1.1329 * lin[1] - 0.0083 * lin[2]) / sdr_white_nits,
                            (-0.0182 * lin[0] - 0.1006 * lin[1] + 1.1187 * lin[2]) / sdr_white_nits,
                        ];
                        let o = (y * w + x) * 3;
                        for (c, val) in l709.iter().enumerate() {
                            let v = val.max(0.0);
                            let tm = if v <= 0.9 {
                                v
                            } else {
                                0.9 + 0.1 * ((v - 0.9) / 0.1 / (1.0 + (v - 0.9) / 0.1))
                            };
                            rgb[o + c] = (tm.clamp(0.0, 1.0).powf(1.0 / 2.2) * 255.0 + 0.5) as u8;
                        }
                    }
                }
            } else {
                // BT.601 limited-range NV12→RGB（与网页版 VideoFrame 显示近似一致即可）。
                for y in 0..h {
                    let yrow = std::slice::from_raw_parts(base.add(y * pitch), pitch);
                    let uv_row = std::slice::from_raw_parts(
                        base.add(pitch * desc.Height as usize + (y / 2) * pitch),
                        pitch,
                    );
                    for x in 0..w {
                        let yv = (yrow[x] as i32 - 16).max(0) as f64 * 1.164;
                        let u = uv_row[(x / 2) * 2] as f64 - 128.0;
                        let v = uv_row[(x / 2) * 2 + 1] as f64 - 128.0;
                        let o = (y * w + x) * 3;
                        rgb[o] = (yv + 1.596 * v).round().clamp(0.0, 255.0) as u8;
                        rgb[o + 1] = (yv - 0.813 * v - 0.391 * u).round().clamp(0.0, 255.0) as u8;
                        rgb[o + 2] = (yv + 2.018 * u).round().clamp(0.0, 255.0) as u8;
                    }
                }
            }
            self._context.Unmap(&staging, 0);
            Ok(png_encode_rgb(w as u32, h as u32, &rgb))
        }
    }
}

fn png_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn png_adler32(data: &[u8]) -> u32 {
    let (mut a, mut b): (u32, u32) = (1, 0);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// 最小 PNG 编码器（RGB8、zlib stored blocks）——只供截屏使用，不引入图片依赖。
fn png_encode_rgb(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let mut crc_data = Vec::with_capacity(4 + data.len());
        crc_data.extend_from_slice(typ);
        crc_data.extend_from_slice(data);
        out.extend_from_slice(&png_crc32(&crc_data).to_be_bytes());
    }
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0u8); // filter: none
        raw.extend_from_slice(&rgb[y * w as usize * 3..(y + 1) * w as usize * 3]);
    }
    // zlib 流：头 0x7801 + stored blocks（每块 ≤65535）+ Adler32 BE。
    let mut zlib: Vec<u8> = vec![0x78, 0x01];
    let mut pos = 0usize;
    loop {
        let end = (pos + 65535).min(raw.len());
        let last = end == raw.len();
        zlib.push(if last { 1 } else { 0 });
        let len = (end - pos) as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..end]);
        pos = end;
        if last {
            break;
        }
    }
    zlib.extend_from_slice(&png_adler32(&raw).to_be_bytes());

    let mut out: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8bit RGB, deflate, std filter, no interlace
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib);
    chunk(&mut out, b"IEND", &[]);
    out
}

impl Drop for D3dPresenter {
    fn drop(&mut self) {
        if !self.waitable.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.waitable);
            }
            self.waitable = HANDLE::default();
        }
    }
}

/// 本地 OS 硬件光标缓存（按 shape_hash LRU 缓存最多 32 个 HCURSOR，Drop 时全部释放防句柄泄漏）。
struct LocalCursorCache {
    has_remote_cursor: bool,
    visible: bool,
    active: Option<HCURSOR>,
    cache: std::collections::HashMap<u64, HCURSOR>,
    order: VecDeque<u64>,
}

impl LocalCursorCache {
    fn new() -> Self {
        Self {
            has_remote_cursor: false,
            visible: true,
            active: None,
            cache: std::collections::HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn apply_update(&mut self, update: &crate::video::CursorShapeUpdate) {
        self.has_remote_cursor = true;
        self.visible = update.visible;
        if let Some(rgba) = &update.rgba {
            if update.width > 0 && update.height > 0 && !self.cache.contains_key(&update.shape_hash)
            {
                if let Some(hc) = create_hcursor_from_rgba(
                    rgba,
                    update.width,
                    update.height,
                    update.hotspot_x,
                    update.hotspot_y,
                ) {
                    if self.cache.len() >= 32 {
                        if let Some(old_hash) = self.order.pop_front() {
                            if let Some(old_hc) = self.cache.remove(&old_hash) {
                                unsafe {
                                    let _ = DestroyIcon(HICON(old_hc.0));
                                }
                            }
                        }
                    }
                    self.cache.insert(update.shape_hash, hc);
                    self.order.push_back(update.shape_hash);
                }
            }
        }
        if update.shape_hash != 0 {
            self.active = self.cache.get(&update.shape_hash).copied();
        }
    }
}

impl Drop for LocalCursorCache {
    fn drop(&mut self) {
        for (_, hc) in self.cache.drain() {
            unsafe {
                let _ = DestroyIcon(HICON(hc.0));
            }
        }
    }
}

/// 将标准 RGBA8 像素转为带完整 32-bit Alpha 的 Win32 `HCURSOR`。
fn create_hcursor_from_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    hotspot_x: i32,
    hotspot_y: i32,
) -> Option<HCURSOR> {
    if width == 0 || height == 0 || width > 256 || height > 256 {
        return None;
    }
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if rgba.len() != expected {
        return None;
    }
    unsafe {
        let mut bi = BITMAPV5HEADER {
            bV5Size: std::mem::size_of::<BITMAPV5HEADER>() as u32,
            bV5Width: width as i32,
            bV5Height: -(height as i32), // top-down DIB
            bV5Planes: 1,
            bV5BitCount: 32,
            bV5Compression: BI_BITFIELDS,
            bV5RedMask: 0x00FF_0000,
            bV5GreenMask: 0x0000_FF00,
            bV5BlueMask: 0x0000_00FF,
            bV5AlphaMask: 0xFF00_0000,
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let hdc = GetDC(None);
        let color_bmp = CreateDIBSection(
            Some(hdc),
            (&mut bi as *mut BITMAPV5HEADER).cast(),
            DIB_RGB_COLORS,
            &mut bits,
            None,
            0,
        );
        let _ = ReleaseDC(None, hdc);
        let color_bmp = match color_bmp {
            Ok(b) if !b.is_invalid() && !bits.is_null() => b,
            _ => return None,
        };
        let dst = std::slice::from_raw_parts_mut(bits.cast::<u8>(), expected);
        for (src_px, dst_px) in rgba
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0.iter_mut())
        {
            dst_px[0] = src_px[2]; // B
            dst_px[1] = src_px[1]; // G
            dst_px[2] = src_px[0]; // R
            dst_px[3] = src_px[3]; // A
        }
        let mask_bmp = CreateBitmap(width as i32, height as i32, 1, 1, None);
        if mask_bmp.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(color_bmp.0));
            return None;
        }
        let info = ICONINFO {
            fIcon: false.into(),
            xHotspot: hotspot_x.clamp(0, (width - 1) as i32) as u32,
            yHotspot: hotspot_y.clamp(0, (height - 1) as i32) as u32,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let icon = CreateIconIndirect(&info).ok();
        let _ = DeleteObject(HGDIOBJ(color_bmp.0));
        let _ = DeleteObject(HGDIOBJ(mask_bmp.0));
        icon.map(|h| HCURSOR(h.0))
    }
}

#[allow(dead_code)]
struct WindowState {
    base_title: String,
    codec: crate::video::VideoCodec,
    /// Wave 4：对端 Host 支持 Opus 音频（麦克风上行直编 Opus，否则兼容 IMA-ADPCM）。
    host_opus_audio: bool,
    client_w: u32,
    client_h: u32,
    video_w: u32,
    video_h: u32,
    /// 呈现计划（dst+src），呈现与鼠标映射共用；只由 update_viewport 写入。
    plan: ViewportPlan,
    /// 本地设置（HUD/比例/缩放/键位映射/组合键），变更即落盘。
    settings: ViewerSettings,
    ctrl_tx: Sender<ControlMsg>,
    stop: Arc<AtomicBool>,
    host_dead: Arc<AtomicBool>,
    metrics: Arc<NativeViewerMetrics>,
    held_any_input: bool,
    closed_sent: bool,
    edge_bar: FullscreenEdgeBarState,
    saved_rect: RECT,
    /// 本窗口句柄（弹出窗定位用屏幕坐标换算）。
    hwnd: HWND,
    /// 自定义标题栏：左侧状态标签 + 控制中心/全屏/断开 + 最小化/最大化/关闭。
    lbl_status: Option<HWND>,
    btn_top_cc: Option<HWND>,
    btn_top_fs: Option<HWND>,
    btn_top_disconnect: Option<HWND>,
    btn_win_min: Option<HWND>,
    btn_win_max: Option<HWND>,
    btn_win_close: Option<HWND>,
    /// 视频子窗口（SwapChain 绑定目标）：位于标题栏下方，z-order 在最底层。
    video_hwnd: Option<HWND>,
    /// 顶层弹出窗：全屏边缘条（内含控制中心/退出全屏/断开按钮）、
    /// 右下角悬浮钮、左上角 HUD。顶层窗不受 SwapChain 呈现面影响。
    fsbar_hwnd: Option<HWND>,
    float_hwnd: Option<HWND>,
    hud_hwnd: Option<HWND>,
    toast_hwnd: Option<HWND>,
    toast_text: String,
    toast_last_seen: String,
    toast_hide_at: Option<Instant>,
    hud_visible: bool,
    /// 已应用到 HUD 分层窗口的透明度值（避免每次同步重复设置）。
    hud_alpha_applied: u32,
    /// 鼠标移动合并暂存：视频子窗 WM_MOUSEMOVE 只记最新点，泵循环排空后
    /// 发一次（高回报率鼠标下避免逐条打满通道并饿死其它消息）。
    pending_move: Option<(i32, i32)>,
    /// 窗口打开时间，用于在首帧到达前分层展示连接/加载进度提示。
    opened_at: Instant,
    /// 最近一次在 video_hwnd 渲染等待文字的时间（防止 250ms 定时器过于频繁重绘）。
    last_wait_paint_sec: u64,
    diag_left: u32,
    /// 控制中心卡片面板（顶层弹出窗）与页签状态。
    panel_hwnd: Option<HWND>,
    panel_open: bool,
    panel_tab: u32,
    /// (控件, 所属页签) 列表切页时批量显隐；页签按钮/标题不在此列（常驻）。
    panel_controls: Vec<(HWND, u32)>,
    panel_scale: f32,
    tab_btns: Vec<HWND>,
    display_btns: Vec<HWND>,
    preset_btns: Vec<HWND>,
    combo_btns: Vec<HWND>,
    scale_btns: Vec<HWND>,
    zoom_quick_btns: Vec<HWND>,
    fps_btns: Vec<HWND>,
    bitrate_quick_btns: Vec<HWND>,
    enc_btns: Vec<HWND>,
    priv_btns: Vec<HWND>,
    hud_pos_btns: Vec<HWND>,
    keymap_btns: Vec<HWND>,
    // 需按状态刷新文案的单控件
    lbl_fs_status: Option<HWND>,
    lbl_perm: Option<HWND>,
    lbl_zoom_val: Option<HWND>,
    lbl_bitrate_val: Option<HWND>,
    lbl_vol_val: Option<HWND>,
    lbl_opacity_val: Option<HWND>,
    lbl_audio_state: Option<HWND>,
    lbl_mic_state: Option<HWND>,
    lbl_action_hint: Option<HWND>,
    lbl_stats1: Option<HWND>,
    lbl_stats2: Option<HWND>,
    lbl_stats3: Option<HWND>,
    lbl_inbox_dir: Option<HWND>,
    btn_abr: Option<HWND>,
    btn_chroma: Option<HWND>,
    btn_hdr: Option<HWND>,
    btn_mm_abs: Option<HWND>,
    btn_mm_rel: Option<HWND>,
    btn_lock_input: Option<HWND>,
    btn_audio_en: Option<HWND>,
    btn_local_mute: Option<HWND>,
    btn_host_mute: Option<HWND>,
    btn_hud_toggle: Option<HWND>,
    btn_autohide: Option<HWND>,
    btn_touchbar: Option<HWND>,
    btn_rec_combo: Option<HWND>,
    slider_zoom: Option<HWND>,
    slider_bitrate: Option<HWND>,
    slider_vol: Option<HWND>,
    slider_opacity: Option<HWND>,
    clip_edit: Option<HWND>,
    clip_ver_seen: u64,
    file_listbox: Option<HWND>,
    file_ver_seen: u64,
    /// 运行态（不落盘）
    mouse_rel: bool,
    /// IME UTF-16 代理对高代理暂存（如中文输入法上屏 emoji 拆成两条 WM_CHAR）。
    ime_high_surrogate: Option<u16>,
    /// 已从查看器窗口临时摘除的本地 `HIMC`（切换回主控端输入法或关闭窗口时恢复）。
    saved_himc: Option<isize>,
    ime_detached: bool,
    /// Wave 4：Esc 退出相对鼠标时吞掉配对的 WM_KEYUP，避免把 Esc 抬起泄漏到远端。
    suppress_escape_up: bool,
    recording_combo: bool,
    privacy_mode: u8,
    lock_input: bool,
    abr_enabled: bool,
    encoder_pref: String,
    chroma444: bool,
    hdr10: bool,
    yuv444_decode_supported: bool,
    p010_decode_supported: bool,
    audio_en: bool,
    host_mute: bool,
    local_mute: bool,
    mic_en: bool,
    mic_stop: Option<Arc<AtomicBool>>,
    touchbar_on: bool,
    touchbar_hwnd: Option<HWND>,
    touch_latched: Vec<String>,
    render_shared: Arc<RenderShared>,
    /// Wave 5：HDR 探测后台线程的合并请求通道（仅 WM_MOVE / WM_DISPLAYCHANGE 触发）。
    hdr_probe_tx: Option<std::sync::mpsc::SyncSender<()>>,
    hook_guard: Option<KeyboardHookGuard>,
    cursor_cache: LocalCursorCache,
    /// Phase 3：Direct2D/DirectWrite 现代 UI 引擎与渲染表面（替代旧 GDI 标题栏与 7 页签表单）。
    d2d: Option<D2dUiEngine>,
    tb_surface: D2dSurface,
    fs_surface: D2dSurface,
    menu_surface: D2dSurface,
    hud_surface: D2dSurface,
    toast_surface: D2dSurface,
    toolbar_hwnd: Option<HWND>,
    menu_hwnd: Option<HWND>,
    open_menu: Option<MenuGroup>,
    combos_expanded: bool,
    menu_anchor_x: i32,
    menu_anchor_y: i32,
    menu_items: Vec<MenuItem>,
    menu_rows: Vec<LaidOutMenuItem>,
    menu_hover: Option<usize>,
    menu_drag_slider: Option<(usize, u32, i32, i32)>,
    tb_hover: Option<ToolbarAction>,
    fs_hover: Option<ToolbarAction>,
    toolbar_h_px: i32,
    saved_zoomed: bool,
    fs_leave_ticks: u8,
    raw_mouse_paused: bool,
    last_mouse_y: i32,
    /// 鼠标是否正悬停在全屏顶栏弹出窗上（顶栏过程维护，收起定时器据此保活）。
    fsbar_hover: bool,
    /// 自定义组合键按钮槽位原点 y（重建按钮时用）。
    combo_origin_y: i32,
}

#[allow(dead_code)]
impl WindowState {
    fn can_control(&self) -> bool {
        self.metrics.allow_control.load(Ordering::Relaxed)
    }

    fn effective_remote_ime(&self) -> bool {
        effective_remote_ime(self.settings.remote_ime, self.mouse_rel)
    }

    /// 同步查看器窗口的本地 IME 绑定状态：被控端输入法或相对鼠标模式下摘除 `HIMC`，
    /// 切回主控端输入法时恢复原 `HIMC`。
    unsafe fn sync_ime_mode(&mut self, hwnd: HWND) {
        let want_remote = self.effective_remote_ime();
        let imm_fn = imm_associate_context_fn();
        if want_remote && !self.ime_detached {
            self.ime_high_surrogate = None;
            let prev = imm_fn.map(|f| f(hwnd, 0)).unwrap_or(0);
            self.saved_himc = Some(prev);
            self.ime_detached = true;
            crate::log_diag(&format!(
                "[rd-viewer] ime mode=remote pref={} mouse_rel={} imm_ok={} prev_himc={prev}",
                self.settings.remote_ime,
                self.mouse_rel,
                imm_fn.is_some()
            ));
        } else if !want_remote && self.ime_detached {
            let restore = self.saved_himc.take().unwrap_or(0);
            if let Some(f) = imm_fn {
                let _ = f(hwnd, restore);
            }
            self.ime_detached = false;
            crate::log_diag(&format!(
                "[rd-viewer] ime mode=local pref={} mouse_rel={} imm_ok={} restored_himc={restore}",
                self.settings.remote_ime,
                self.mouse_rel,
                imm_fn.is_some()
            ));
        }
    }

    unsafe fn restore_ime(&mut self, hwnd: HWND) {
        if self.ime_detached {
            let restore = self.saved_himc.take().unwrap_or(0);
            if let Some(f) = imm_associate_context_fn() {
                let _ = f(hwnd, restore);
            }
            self.ime_detached = false;
        }
    }

    fn send_input(&mut self, event: InputEvent) {
        if !self.can_control() {
            return;
        }
        let droppable_move = matches!(&event, InputEvent::MouseMove { .. });
        match &event {
            InputEvent::Key { down: true, .. } | InputEvent::MouseButton { down: true, .. } => {
                self.held_any_input = true;
            }
            _ => {}
        }
        let msg = ControlMsg::Input {
            events: vec![event],
        };
        match self.ctrl_tx.try_send(msg) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) if !droppable_move => {
                // 通道被高频鼠标移动占满时，点击/按键/滚轮/相对移动绝不能静默丢弃：
                // 短暂背压等待发送任务排空（绝对移动可丢，下一帧会覆盖位置）。
                let _ = self.ctrl_tx.blocking_send(msg);
            }
            Err(_) => {}
        }
    }

    fn release_all(&mut self) {
        if self.held_any_input || self.can_control() {
            self.held_any_input = false;
            match self.ctrl_tx.try_send(ControlMsg::ReleaseAll) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) => {
                    // 释放按键是安全不变量，通道满时也必须排队送达（通道关闭时立即返回）。
                    let _ = self.ctrl_tx.blocking_send(msg);
                }
                Err(_) => {}
            }
        }
    }

    /// 失焦/关闭时明确停麦并把状态同步回 Host 与 UI，避免采集线程被杀但 `mic_en`
    /// 仍为 true（假开启态）或 Host 仍认为远端在收音。
    fn stop_mic_and_notify(&mut self) {
        if let Some(st) = self.mic_stop.take() {
            st.store(true, Ordering::SeqCst);
            self.mic_en = false;
            let _ = self.ctrl_tx.try_send(ControlMsg::MicControl {
                enabled: false,
                output_device: None,
            });
        }
    }

    /// 画面顶部预留高度：窗口化时给自定义标题栏，
    /// 全屏时为 0（标题栏隐藏、画面占满）。鼠标映射与帧呈现共用此值。
    fn top_offset(&self) -> i32 {
        if self.edge_bar.fullscreen {
            0
        } else {
            self.toolbar_h_px.max(TOP_BAR_H)
        }
    }

    /// 视频区尺寸（视频子窗口客户区）：父客户区扣掉顶部预留。
    fn video_dims(&self) -> (u32, u32) {
        ViewportRect::video_area(self.client_w, self.client_h, self.top_offset())
    }

    fn update_viewport(&mut self) {
        let (aw, ah) = self.video_dims();
        self.plan = plan_viewport(
            aw,
            ah,
            self.video_w,
            self.video_h,
            self.settings.scale_mode,
            self.settings.zoom_percent,
        );
        self.render_shared.area_w.store(aw, Ordering::Relaxed);
        self.render_shared.area_h.store(ah, Ordering::Relaxed);
        *self.render_shared.plan.lock().unwrap() = self.plan;
    }

    /// 把视频子窗口摆到标题栏下方（全屏时占满）；尺寸变化时 SwapChain 在
    /// 下一帧 Present 时 ResizeBuffers 跟随。
    unsafe fn sync_video_area(&self) {
        if let Some(v) = self.video_hwnd {
            let (aw, ah) = self.video_dims();
            let _ = SetWindowPos(
                v,
                None,
                0,
                self.top_offset().max(0),
                aw as i32,
                ah as i32,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    /// 视频子窗口客户区坐标 → 远端归一化坐标并发 MouseMove（按钮按下前先同步位置，
    /// 避免快速点击时按钮事件落在上一次移动的远端光标位置上）。
    fn send_move_at(&mut self, x: i32, y: i32) {
        if let Some((nx, ny)) = self.plan.map_point(x, y, self.video_w, self.video_h) {
            if self.diag_left > 0 {
                self.diag_left -= 1;
                let (aw, ah) = self.video_dims();
                eprintln!(
                    "[rd-viewer] move video_client=({x},{y}) video_area={aw}x{ah} dst={:?} src=({},{},{}x{}) -> norm=({nx:.4},{ny:.4}) video={}x{} scale={} zoom={}",
                    self.plan.dst, self.plan.src_l, self.plan.src_t, self.plan.src_w, self.plan.src_h,
                    self.video_w, self.video_h, self.settings.scale_mode, self.settings.zoom_percent
                );
            }
            self.send_input(InputEvent::MouseMove { x: nx, y: ny });
        }
    }

    unsafe fn place(&self, hwnd: Option<HWND>, x: i32, y: i32, w: i32, h: i32, show: bool) {
        if let Some(hwnd) = hwnd {
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOP),
                x.max(0),
                y.max(0),
                w.max(1),
                h.max(1),
                SWP_NOACTIVATE,
            );
            let _ = ShowWindow(hwnd, if show { SW_SHOW } else { SW_HIDE });
        }
    }

    fn status_summary(&self) -> String {
        let perm = if self.can_control() {
            "控制中"
        } else {
            "仅查看"
        };
        let fps = self.metrics.rendered_fps.lock().unwrap().unwrap_or(0);
        let rtt = self
            .metrics
            .rtt_ms
            .lock()
            .unwrap()
            .map(|r| format!(" · {r} ms"))
            .unwrap_or_default();
        format!("{perm} · {fps} FPS{rtt}")
    }

    fn build_hud_text(&self) -> String {
        let fps = self.metrics.rendered_fps.lock().unwrap().unwrap_or(0);
        let tfps = self
            .metrics
            .target_fps
            .lock()
            .unwrap()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".into());
        let rtt = self
            .metrics
            .rtt_ms
            .lock()
            .unwrap()
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "—".into());
        let bps = self.metrics.bitrate_bps.lock().unwrap().unwrap_or(0);
        let rate = if bps >= 1_000_000 {
            format!("{:.1}M", bps as f64 / 1_000_000.0)
        } else {
            format!("{}K", bps / 1000)
        };
        let fmt = self
            .metrics
            .pixel_format
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "nv12".into())
            .to_ascii_uppercase();
        let hdr_badge = if self.metrics.hdr_presenting.load(Ordering::Relaxed) {
            " · HDR10"
        } else if self.metrics.stream_hdr_active.load(Ordering::Relaxed) && fmt == "P010" {
            " · HDR→SDR"
        } else {
            ""
        };
        let fmt = format!("{fmt}{hdr_badge}");
        let proto = self
            .metrics
            .transport
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "QUIC".into())
            .to_ascii_uppercase();
        let line1 = format!(
            "{fps}/{tfps} FPS · {rtt} · {rate} · {}×{} · {} {fmt} · {proto}",
            self.video_w,
            self.video_h,
            self.codec.display_label()
        );
        if !self.settings.hud_detailed {
            return line1;
        }
        let dec_p95 = self
            .metrics
            .decode_p95_ms
            .lock()
            .unwrap()
            .map(|v| format!("{v:.1}ms"))
            .unwrap_or_else(|| "—".into());
        let pres_p95 = self
            .metrics
            .present_wait_p95_ms
            .lock()
            .unwrap()
            .map(|v| format!("{v:.1}ms"))
            .unwrap_or_else(|| "—".into());
        let queue = self.metrics.decode_queue.lock().unwrap().unwrap_or(0);
        let drops = self.metrics.dropped_by_backpressure.load(Ordering::Relaxed);
        let perm = if self.can_control() {
            "控制中"
        } else {
            "仅查看"
        };
        format!("{line1}\n解码 P95 {dec_p95} · 呈现 P95 {pres_p95} · 队列 {queue} · 丢帧 {drops} · {perm}")
    }

    fn build_menu_items(&self, group: MenuGroup) -> Vec<MenuItem> {
        let ctrl = self.can_control();
        match group {
            MenuGroup::Display => {
                let mut items = vec![MenuItem::Section("显示器切换".into())];
                let displays = self.metrics.displays.lock().unwrap().clone();
                let active = *self.metrics.active_display.lock().unwrap();
                if displays.is_empty() {
                    items.push(MenuItem::Info("单显示器（自动）".into()));
                } else {
                    for (i, (idx, w, h)) in displays.iter().take(MAX_PANEL_DISPLAYS).enumerate() {
                        items.push(MenuItem::Action {
                            cmd_id: (ID_BTN_PANEL_DISPLAY0 + i) as u32,
                            label: format!("显示器 {}", i + 1),
                            hint: format!("{w}×{h}"),
                            checked: active == Some(*idx),
                            danger: false,
                            disabled: false,
                        });
                    }
                }
                items.push(MenuItem::Separator);
                items.push(MenuItem::Section("画面比例与缩放".into()));
                for (i, name) in ["自适应", "等比居中", "1:1 原尺寸", "铺满拉伸"]
                    .iter()
                    .enumerate()
                {
                    items.push(MenuItem::Action {
                        cmd_id: (ID_SCALE0 + i) as u32,
                        label: (*name).into(),
                        hint: String::new(),
                        checked: self.settings.scale_mode == i as u8,
                        danger: false,
                        disabled: false,
                    });
                }
                items.push(MenuItem::Slider {
                    cmd_id: ID_SLIDER_ZOOM as u32,
                    label: "画面缩放".into(),
                    value: self.settings.zoom_percent as i32,
                    min: 100,
                    max: 200,
                    unit: "%".into(),
                });
                items.push(MenuItem::Separator);
                let res_mode = self.metrics.resolution_mode.lock().unwrap().clone();
                items.push(MenuItem::Action {
                    cmd_id: ID_PANEL_FOLLOW_LOCAL as u32,
                    label: "分辨率跟随本机屏幕".into(),
                    hint: "按本窗口所在显示器物理分辨率推流".into(),
                    checked: res_mode.as_deref() == Some("local"),
                    danger: false,
                    disabled: false,
                });
                items.push(MenuItem::Action {
                    cmd_id: ID_PANEL_FOLLOW_REMOTE as u32,
                    label: "分辨率跟随被控端".into(),
                    hint: "按被控端当前显示器实际分辨率推流".into(),
                    checked: res_mode.as_deref() == Some("remote"),
                    danger: false,
                    disabled: false,
                });
                items
            }
            MenuGroup::Quality => {
                let mut items = vec![MenuItem::Section("分辨率".into())];
                let fixed_res_mode = self.metrics.resolution_mode.lock().unwrap().is_none();
                let cur_preset = self.metrics.preset.lock().unwrap().clone();
                let cur_fps = self.metrics.target_fps.lock().unwrap().unwrap_or(60);
                let cur_res_key = cur_preset
                    .as_deref()
                    .and_then(|p| {
                        if p.starts_with("4k") {
                            Some("4k")
                        } else if p.starts_with("2k") {
                            Some("2k")
                        } else if p.starts_with("1080p") {
                            Some("1080p")
                        } else if p.starts_with("720p") {
                            Some("720p")
                        } else {
                            None
                        }
                    })
                    .unwrap_or(if self.video_h > 1440 {
                        "4k"
                    } else if self.video_h > 1080 {
                        "2k"
                    } else if self.video_h > 720 {
                        "1080p"
                    } else {
                        "720p"
                    });
                let active_disp_dims = {
                    let ad = self.metrics.active_display.lock().unwrap().unwrap_or(0);
                    let list = self.metrics.displays.lock().unwrap();
                    list.iter()
                        .find(|(idx, _, _)| *idx == ad)
                        .or_else(|| list.first())
                        .map(|&(_, w, h)| (w, h))
                };
                for (i, &(key, dim, mw, mh)) in PANEL_RESOLUTIONS.iter().enumerate() {
                    let hint = match active_disp_dims {
                        Some((sw, sh)) if mw > sw && mh > sh => format!("上限 {sw}×{sh}"),
                        _ => dim.into(),
                    };
                    items.push(MenuItem::Action {
                        cmd_id: (ID_RES0 + i) as u32,
                        label: key.to_ascii_uppercase(),
                        hint,
                        checked: fixed_res_mode && cur_res_key == key,
                        danger: false,
                        disabled: false,
                    });
                }
                items.push(MenuItem::Separator);
                items.push(MenuItem::Section("帧率上限".into()));
                let is_4k = cur_res_key == "4k";
                for (i, &fps_v) in PANEL_FPS_VALUES.iter().enumerate() {
                    let unsupported_4k = is_4k && fps_v > 90;
                    items.push(MenuItem::Action {
                        cmd_id: (ID_FPS0 + i) as u32,
                        label: format!("{fps_v} FPS"),
                        hint: if unsupported_4k {
                            "4K 上限 90".into()
                        } else {
                            String::new()
                        },
                        checked: cur_fps == fps_v,
                        danger: false,
                        disabled: unsupported_4k,
                    });
                }
                let cur_mbps = (self
                    .metrics
                    .bitrate_bps
                    .lock()
                    .unwrap()
                    .unwrap_or(20_000_000)
                    / 1_000_000)
                    .clamp(1, 100) as i32;
                items.push(MenuItem::Separator);
                items.push(MenuItem::Slider {
                    cmd_id: ID_SLIDER_BITRATE as u32,
                    label: "目标码率".into(),
                    value: cur_mbps,
                    min: 2,
                    max: 80,
                    unit: " Mbps".into(),
                });
                items.push(MenuItem::Toggle {
                    cmd_id: ID_ABR as u32,
                    label: "ABR 自适应码率".into(),
                    hint: String::new(),
                    on: self.abr_enabled,
                    disabled: false,
                });
                let is_hevc = self.codec == crate::video::VideoCodec::Hevc;
                let yuv444_supported = self.yuv444_decode_supported;
                let yuv444_disabled = !is_hevc || !yuv444_supported;
                let yuv444_active = self
                    .metrics
                    .pixel_format
                    .lock()
                    .unwrap()
                    .as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case("yuv444"));
                let yuv444_hint = if !is_hevc {
                    "需 HEVC"
                } else if !yuv444_supported {
                    "解码不支持"
                } else if yuv444_active {
                    "4:4:4"
                } else {
                    ""
                };
                items.push(MenuItem::Toggle {
                    cmd_id: ID_CHROMA444 as u32,
                    label: "清晰文字 4:4:4".into(),
                    hint: yuv444_hint.into(),
                    on: yuv444_active,
                    disabled: yuv444_disabled,
                });
                let win_hdr = self.render_shared.local_hdr.lock().unwrap().is_hdr;
                let p010_supported = self.p010_decode_supported;
                let stream_hdr_on = self.metrics.stream_hdr_active.load(Ordering::Acquire);
                let remote_hdr =
                    self.metrics.remote_display_hdr.load(Ordering::Acquire) || stream_hdr_on;
                let hdr_disabled = !is_hevc || !win_hdr || !p010_supported || !remote_hdr;
                let hdr_hint = if !is_hevc {
                    "需 HEVC"
                } else if !win_hdr {
                    "本机未开 HDR"
                } else if !p010_supported {
                    "缺 10 位硬解"
                } else if !remote_hdr {
                    "被控端非 HDR"
                } else if stream_hdr_on {
                    "P010"
                } else {
                    ""
                };
                items.push(MenuItem::Toggle {
                    cmd_id: ID_HDR10 as u32,
                    label: "HDR10 透传".into(),
                    hint: hdr_hint.into(),
                    on: stream_hdr_on,
                    disabled: hdr_disabled,
                });
                items.push(MenuItem::Separator);
                items.push(MenuItem::Action {
                    cmd_id: ID_BTN_PANEL_KEYFRAME as u32,
                    label: "立即刷新关键帧".into(),
                    hint: "IDR".into(),
                    checked: false,
                    danger: false,
                    disabled: false,
                });
                items
            }
            MenuGroup::Actions => {
                let mut items = vec![
                    MenuItem::Section("鼠标与输入".into()),
                    MenuItem::Action {
                        cmd_id: ID_MM_ABS as u32,
                        label: "绝对鼠标（本地零延迟）".into(),
                        hint: String::new(),
                        checked: !self.mouse_rel,
                        danger: false,
                        disabled: !ctrl,
                    },
                    MenuItem::Action {
                        cmd_id: ID_MM_REL as u32,
                        label: "相对鼠标（游戏模式）".into(),
                        hint: "Esc 退出".into(),
                        checked: self.mouse_rel,
                        danger: false,
                        disabled: !ctrl,
                    },
                    MenuItem::Toggle {
                        cmd_id: ID_CAPTURE_HOTKEYS as u32,
                        label: if self.settings.capture_hotkeys {
                            "快捷键锁定：被控端".into()
                        } else {
                            "快捷键锁定：主控端".into()
                        },
                        hint: String::new(),
                        on: self.settings.capture_hotkeys,
                        disabled: !ctrl,
                    },
                    MenuItem::Toggle {
                        cmd_id: ID_IME_MODE as u32,
                        label: if self.mouse_rel {
                            "输入法：被控端（相对鼠标）".into()
                        } else if self.settings.remote_ime {
                            "输入法：被控端".into()
                        } else {
                            "输入法：主控端".into()
                        },
                        hint: String::new(),
                        on: self.effective_remote_ime(),
                        disabled: !ctrl,
                    },
                    MenuItem::Action {
                        cmd_id: ID_BTN_PANEL_RELEASE as u32,
                        label: "释放全部键鼠".into(),
                        hint: String::new(),
                        checked: false,
                        danger: false,
                        disabled: !ctrl,
                    },
                    MenuItem::Separator,
                    MenuItem::Action {
                        cmd_id: ID_COMBOS_TOGGLE as u32,
                        label: "常用组合键".into(),
                        hint: if self.combos_expanded {
                            "▾ 收起".into()
                        } else {
                            "▸ 展开".into()
                        },
                        checked: false,
                        danger: false,
                        disabled: !ctrl,
                    },
                ];
                if self.combos_expanded {
                    for (i, (label, _)) in BUILTIN_COMBOS.iter().enumerate() {
                        items.push(MenuItem::Action {
                            cmd_id: (ID_COMBO0 + i) as u32,
                            label: format!("  {label}"),
                            hint: String::new(),
                            checked: false,
                            danger: false,
                            disabled: !ctrl,
                        });
                    }
                }
                items.push(MenuItem::Separator);
                items.push(MenuItem::Section("隐私与系统电源".into()));
                for (i, label) in ["隐私屏：关闭", "隐私屏：关闭显示", "隐私屏：防窥遮罩"]
                    .iter()
                    .enumerate()
                {
                    items.push(MenuItem::Action {
                        cmd_id: (ID_PRIV0 + i) as u32,
                        label: (*label).into(),
                        hint: String::new(),
                        checked: self.privacy_mode == i as u8,
                        danger: false,
                        disabled: !ctrl,
                    });
                }
                items.push(MenuItem::Toggle {
                    cmd_id: ID_LOCK_INPUT as u32,
                    label: "锁定被控端键鼠".into(),
                    hint: String::new(),
                    on: self.lock_input,
                    disabled: !ctrl,
                });
                items.push(MenuItem::Action {
                    cmd_id: ID_POWER0 as u32,
                    label: "锁定被控端屏幕".into(),
                    hint: "需确认".into(),
                    checked: false,
                    danger: true,
                    disabled: !ctrl,
                });
                items
            }
            MenuGroup::Audio => {
                let st = self.metrics.audio_state_text.lock().unwrap().clone();
                let mut items = vec![
                    MenuItem::Section("远端音频".into()),
                    MenuItem::Toggle {
                        cmd_id: ID_AUDIO_EN as u32,
                        label: "接收被控端声音".into(),
                        hint: String::new(),
                        on: self.audio_en,
                        disabled: false,
                    },
                    MenuItem::Slider {
                        cmd_id: ID_SLIDER_VOL as u32,
                        label: "本地音量".into(),
                        value: self.settings.audio_vol as i32,
                        min: 0,
                        max: 100,
                        unit: "%".into(),
                    },
                    MenuItem::Toggle {
                        cmd_id: ID_LOCAL_MUTE as u32,
                        label: "本地静音".into(),
                        hint: String::new(),
                        on: self.local_mute,
                        disabled: false,
                    },
                    MenuItem::Toggle {
                        cmd_id: ID_HOST_MUTE as u32,
                        label: "被控端静音".into(),
                        hint: String::new(),
                        on: self.host_mute,
                        disabled: !ctrl,
                    },
                    MenuItem::Separator,
                    MenuItem::Toggle {
                        cmd_id: ID_MIC_TOGGLE as u32,
                        label: "远程麦克风输入".into(),
                        hint: String::new(),
                        on: self.mic_en,
                        disabled: !ctrl,
                    },
                ];
                if !st.is_empty() {
                    items.push(MenuItem::Separator);
                    items.push(MenuItem::Info(st));
                }
                items
            }
            MenuGroup::Tools => {
                let mut items = vec![
                    MenuItem::Section("截屏与剪贴板".into()),
                    MenuItem::Action {
                        cmd_id: ID_SCREENSHOT as u32,
                        label: "本地截屏保存 PNG".into(),
                        hint: "下载\\MobiHop".into(),
                        checked: false,
                        danger: false,
                        disabled: false,
                    },
                    MenuItem::Action {
                        cmd_id: ID_CLIP_PULL as u32,
                        label: "拉取被控端剪贴板".into(),
                        hint: String::new(),
                        checked: false,
                        danger: false,
                        disabled: false,
                    },
                    MenuItem::Action {
                        cmd_id: ID_FILE_UPLOAD as u32,
                        label: "上传文件到被控端…".into(),
                        hint: "支持拖入窗口".into(),
                        checked: false,
                        danger: false,
                        disabled: !ctrl,
                    },
                    MenuItem::Separator,
                    MenuItem::Section("受控共享目录".into()),
                    MenuItem::Action {
                        cmd_id: ID_SHARED_REFRESH as u32,
                        label: "刷新受控共享目录".into(),
                        hint: String::new(),
                        checked: false,
                        danger: false,
                        disabled: false,
                    },
                ];
                // Phase 3：把被控端下发的共享目录文件直接暴露在 D2D 菜单里（最多 12 项），
                // 点击后走 SharedDirDownloadRequest → SharedDirChunk 真实落盘 + SHA-256 校验。
                {
                    let dirs = self.metrics.shared_dirs.lock().unwrap();
                    let mut total = 0usize;
                    for d in dirs.iter() {
                        for e in d.entries.iter().filter(|e| !e.is_dir) {
                            if total < MAX_SHARED_MENU_FILES {
                                items.push(MenuItem::Action {
                                    cmd_id: (ID_SHARED_FILE0 + total) as u32,
                                    label: format!("{} / {}", d.name, e.rel_path),
                                    hint: format!("{} B", e.size),
                                    checked: false,
                                    danger: false,
                                    disabled: false,
                                });
                            }
                            total += 1;
                        }
                    }
                    if total == 0 {
                        items.push(MenuItem::Info("未加载共享目录（点击刷新）".into()));
                    } else if total > MAX_SHARED_MENU_FILES {
                        items.push(MenuItem::Info(format!(
                            "仅显示前 {MAX_SHARED_MENU_FILES} 项，共 {total} 个文件"
                        )));
                    }
                }
                items.push(MenuItem::Separator);
                items.push(MenuItem::Section("键位映射".into()));
                for (i, label) in ["原样直通", "Mac → Windows", "Windows → Mac"]
                    .iter()
                    .enumerate()
                {
                    items.push(MenuItem::Action {
                        cmd_id: (ID_KEYMAP0 + i) as u32,
                        label: (*label).into(),
                        hint: String::new(),
                        checked: self.settings.keymap == i as u8,
                        danger: false,
                        disabled: false,
                    });
                }
                let hint = self.metrics.action_hint.lock().unwrap().clone();
                if !hint.is_empty() {
                    items.push(MenuItem::Separator);
                    items.push(MenuItem::Info(hint));
                }
                items
            }
            MenuGroup::More => {
                let mut items = vec![
                    MenuItem::Section("性能监控 HUD".into()),
                    MenuItem::Toggle {
                        cmd_id: ID_MENU_HUD as u32,
                        label: "显示性能 HUD".into(),
                        hint: String::new(),
                        on: self.settings.hud_visible,
                        disabled: false,
                    },
                    MenuItem::Toggle {
                        cmd_id: ID_HUD_DETAIL as u32,
                        label: "详细诊断模式（双行）".into(),
                        hint: String::new(),
                        on: self.settings.hud_detailed,
                        disabled: false,
                    },
                    MenuItem::Slider {
                        cmd_id: ID_SLIDER_OPACITY as u32,
                        label: "HUD 透明度".into(),
                        value: self.settings.hud_opacity as i32,
                        min: 20,
                        max: 100,
                        unit: "%".into(),
                    },
                    MenuItem::Separator,
                    MenuItem::Section("HUD 位置".into()),
                ];
                for (i, pos_label) in ["左上角", "右上角", "左下角", "右下角"].iter().enumerate()
                {
                    items.push(MenuItem::Action {
                        cmd_id: (ID_HUD_POS0 + i) as u32,
                        label: (*pos_label).into(),
                        hint: String::new(),
                        checked: self.settings.hud_pos == i as u8,
                        danger: false,
                        disabled: false,
                    });
                }
                items.push(MenuItem::Separator);
                items.push(MenuItem::Toggle {
                    cmd_id: ID_FS_AUTOHIDE as u32,
                    label: "全屏顶栏自动隐藏".into(),
                    hint: String::new(),
                    on: self.settings.fs_autohide,
                    disabled: false,
                });
                items.push(MenuItem::Separator);
                items.push(MenuItem::Action {
                    cmd_id: ID_BTN_TOP_DISCONNECT as u32,
                    label: "断开远程连接".into(),
                    hint: String::new(),
                    checked: false,
                    danger: true,
                    disabled: false,
                });
                items
            }
        }
    }

    unsafe fn pause_raw_mouse_if_needed(&mut self, pause: bool) {
        if !self.mouse_rel {
            self.raw_mouse_paused = false;
            return;
        }
        if pause && !self.raw_mouse_paused {
            self.raw_mouse_paused = true;
            let dev = RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02,
                dwFlags: RIDEV_REMOVE,
                hwndTarget: HWND::default(),
            };
            let _ = RegisterRawInputDevices(&[dev], std::mem::size_of::<RAWINPUTDEVICE>() as u32);
            let _ = ClipCursor(None);
        } else if !pause && self.raw_mouse_paused {
            self.raw_mouse_paused = false;
            let dev = RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02,
                // P1-12：RIDEV_CAPTUREMOUSE 必须与 RIDEV_NOLEGACY 搭配否则 RegisterRawInputDevices
                // 直接失败（ERROR_INVALID_PARAMETER）；这里只用标准 RawInput，光标裁剪交给 ClipCursor。
                dwFlags: RAWINPUTDEVICE_FLAGS(0),
                hwndTarget: self.hwnd,
            };
            if RegisterRawInputDevices(&[dev], std::mem::size_of::<RAWINPUTDEVICE>() as u32)
                .is_err()
            {
                self.mouse_rel = false;
                let _ = ClipCursor(None);
            } else {
                // Wave 4：恢复 RawInput 后重新把光标限制在客户区（原实现调用 ClipCursor(None)
                // 彻底解除裁剪，光标可被甩出窗口/跨屏）。
                clip_cursor_to_client(self.hwnd);
            }
        }
    }

    unsafe fn open_dropdown(&mut self, group: MenuGroup, anchor_x: i32, anchor_y: i32) {
        if self.open_menu == Some(group) {
            self.close_dropdown();
            return;
        }
        self.open_menu = Some(group);
        self.menu_anchor_x = anchor_x;
        self.menu_anchor_y = anchor_y;
        self.menu_hover = None;
        self.menu_drag_slider = None;
        self.panel_open = true;
        self.pause_raw_mouse_if_needed(true);
        self.sync_dropdown_window();
        self.invalidate_chrome();
    }

    unsafe fn close_dropdown(&mut self) {
        if self.open_menu.is_none() {
            return;
        }
        self.open_menu = None;
        self.panel_open = false;
        self.menu_hover = None;
        self.menu_drag_slider = None;
        if let Some(m) = self.menu_hwnd {
            let _ = ShowWindow(m, SW_HIDE);
        }
        if !self.edge_bar.fullscreen || !self.edge_bar.visible {
            self.pause_raw_mouse_if_needed(false);
        }
        self.invalidate_chrome();
    }

    unsafe fn sync_dropdown_window(&mut self) {
        let Some(group) = self.open_menu else {
            return;
        };
        let Some(menu_hwnd) = self.menu_hwnd else {
            return;
        };
        self.menu_items = self.build_menu_items(group);
        let (h_dip, rows) = layout_menu_items(&self.menu_items);
        self.menu_rows = rows;
        let scale = self.panel_scale.max(1.0);
        let w_px = (MENU_WIDTH_DIP * scale).round() as i32;
        let h_px = (h_dip * scale).round() as i32;
        let mon = MonitorFromWindow(self.hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let (mon_l, mon_t, mon_r, mon_b) = if GetMonitorInfoW(mon, &mut mi).as_bool() {
            (
                mi.rcMonitor.left,
                mi.rcMonitor.top,
                mi.rcMonitor.right,
                mi.rcMonitor.bottom,
            )
        } else {
            (0, 0, 1920, 1080)
        };
        let x = self.menu_anchor_x.min(mon_r - w_px - 8).max(mon_l + 8);
        let y = self.menu_anchor_y.min(mon_b - h_px - 8).max(mon_t + 8);
        let _ = SetWindowPos(
            menu_hwnd,
            Some(HWND_TOPMOST),
            x,
            y,
            w_px,
            h_px,
            SWP_NOACTIVATE,
        );
        let _ = ShowWindow(menu_hwnd, SW_SHOW);
        let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(menu_hwnd), None, false);
    }

    unsafe fn apply_slider_value(&mut self, cmd_id: u32, val: i32) {
        match cmd_id as usize {
            ID_SLIDER_ZOOM => {
                self.settings.zoom_percent = val.clamp(100, 200) as u32;
                self.update_viewport();
                save_viewer_settings(&self.settings);
            }
            ID_SLIDER_BITRATE => {
                let mbps = val.clamp(2, 80) as u32;
                *self.metrics.bitrate_bps.lock().unwrap() = Some(mbps * 1_000_000);
                let _ = self.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                    preset: None,
                    max_width: None,
                    max_height: None,
                    max_fps: None,
                    bitrate_bps: Some(mbps * 1_000_000),
                    abr_enabled: None,
                    encoder_preference: None,
                    pixel_format: None,
                });
            }
            ID_SLIDER_VOL => {
                self.settings.audio_vol = val.clamp(0, 100) as u32;
                self.metrics
                    .audio_control
                    .set_volume(self.settings.audio_vol);
                save_viewer_settings(&self.settings);
            }
            ID_SLIDER_OPACITY => {
                self.settings.hud_opacity = val.clamp(20, 100) as u32;
                self.sync_overlays();
                save_viewer_settings(&self.settings);
            }
            _ => {}
        }
        if let Some(group) = self.open_menu {
            self.menu_items = self.build_menu_items(group);
            if let Some(m) = self.menu_hwnd {
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(m), None, false);
            }
        }
    }

    unsafe fn invalidate_chrome(&self) {
        if let Some(tb) = self.toolbar_hwnd {
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(tb), None, false);
        }
        if let Some(fs) = self.fsbar_hwnd {
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(fs), None, false);
        }
        if let Some(hud) = self.hud_hwnd {
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(hud), None, false);
        }
    }

    /// 同步窗口态顶部 D2D 柔和工具栏（全屏时隐藏，由 y=0 悬浮胶囊替代）。
    unsafe fn sync_title_bar(&self) {
        let windowed = !self.edge_bar.fullscreen;
        if let Some(tb) = self.toolbar_hwnd {
            let _ = SetWindowPos(
                tb,
                Some(HWND_TOP),
                0,
                0,
                (self.client_w as i32).max(1),
                self.toolbar_h_px.max(TOP_BAR_H),
                SWP_NOACTIVATE,
            );
            let _ = ShowWindow(tb, if windowed { SW_SHOW } else { SW_HIDE });
            if windowed {
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(tb), None, false);
            }
        }
    }

    /// 判断当前前台焦点是否仍属于原生查看器主窗或其任意浮层/子窗。
    unsafe fn is_viewer_foreground(&self) -> bool {
        let fg = GetForegroundWindow();
        if fg.0.is_null() {
            return false;
        }
        fg == self.hwnd
            || IsChild(self.hwnd, fg).as_bool()
            || self.fsbar_hwnd == Some(fg)
            || self.menu_hwnd == Some(fg)
            || self.hud_hwnd == Some(fg)
    }

    /// 同步顶层覆盖窗（全屏 y=0 零缝隙胶囊、自适应零截断 D2D HUD、柔和下拉菜单）。
    unsafe fn sync_overlays(&mut self) {
        let mut wr = RECT::default();
        let _ = GetWindowRect(self.hwnd, &mut wr);
        let iconic = IsIconic(self.hwnd).as_bool();
        let active_fg = self.is_viewer_foreground();
        let scale = self.panel_scale.max(1.0);

        // 1) 全屏悬浮胶囊：贴顶 y = wr.top（0px 缝隙！彻底消灭 6px 缝隙光标沉底 Bug），居中呈现。
        if let Some(popup) = self.fsbar_hwnd {
            let show = self.edge_bar.fullscreen && self.edge_bar.visible && !iconic && active_fg;
            if show {
                let win_w = (wr.right - wr.left).max(400);
                let bw = ((740.0 * scale).round() as i32).min(win_w - 24).max(360);
                let bh = self.toolbar_h_px.max(TOP_BAR_H);
                let bx = wr.left + (win_w - bw) / 2;
                let _ = SetWindowPos(
                    popup,
                    Some(HWND_TOPMOST),
                    bx,
                    wr.top,
                    bw,
                    bh,
                    SWP_NOACTIVATE,
                );
                let _ = ShowWindow(popup, SW_SHOW);
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(popup), None, false);
                self.fs_leave_ticks = 0;
                self.pause_raw_mouse_if_needed(true);
                let _ = SetTimer(Some(self.hwnd), TIMER_FS_HOVER_ID, 100, None);
            } else {
                let _ = ShowWindow(popup, SW_HIDE);
                let _ = KillTimer(Some(self.hwnd), TIMER_FS_HOVER_ID);
                if self.open_menu.is_none() {
                    self.pause_raw_mouse_if_needed(false);
                }
            }
        }

        // 2) 自适应零截断 D2D HUD：仅在查看器处于前台且未最小化时置顶显示，切到其他窗口时立即隐藏。
        if let Some(popup) = self.hud_hwnd {
            let show = self.settings.hud_visible && !iconic && active_fg;
            if show {
                let text = self.build_hud_text();
                let mut cr = RECT::default();
                let _ = GetClientRect(self.hwnd, &mut cr);
                let mut tl = POINT { x: 0, y: 0 };
                let _ = windows::Win32::Graphics::Gdi::ClientToScreen(self.hwnd, &mut tl);
                let client_w_px = (cr.right - cr.left).max(200);
                let client_h_px = (cr.bottom - cr.top).max(120);
                let max_w_dip = ((client_w_px - 24).max(180) as f32) / scale;
                let (w_dip, h_dip) = self
                    .d2d
                    .as_ref()
                    .map(|d| d.measure_hud_dip(&text, max_w_dip))
                    .unwrap_or((max_w_dip.min(460.0), 30.0));
                let hw = (w_dip * scale).round() as i32;
                let hh = (h_dip * scale).round() as i32;
                let top_pad = if self.edge_bar.fullscreen {
                    if self.edge_bar.visible {
                        self.toolbar_h_px + 8
                    } else {
                        10
                    }
                } else {
                    self.toolbar_h_px + 10
                };
                let (hx, hy) = match self.settings.hud_pos {
                    1 => (tl.x + client_w_px - hw - 12, tl.y + top_pad),
                    2 => (tl.x + 12, tl.y + client_h_px - hh - 12),
                    3 => (tl.x + client_w_px - hw - 12, tl.y + client_h_px - hh - 12),
                    _ => (tl.x + 12, tl.y + top_pad),
                };
                let _ = SetWindowPos(
                    popup,
                    Some(HWND_TOPMOST),
                    hx,
                    hy,
                    hw.max(120),
                    hh.max(24),
                    SWP_NOACTIVATE,
                );
                let _ = ShowWindow(popup, SW_SHOW);
                let want_alpha =
                    (self.settings.hud_opacity.clamp(20, 100) as u64 * 255 / 100) as u32;
                if self.hud_alpha_applied != want_alpha {
                    self.hud_alpha_applied = want_alpha;
                    let _ =
                        SetLayeredWindowAttributes(popup, COLORREF(0), want_alpha as u8, LWA_ALPHA);
                }
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(popup), None, false);
            } else {
                let _ = ShowWindow(popup, SW_HIDE);
            }
        }

        // 2.5) 底部居中操作/剪贴板浮动提示条（Toast）：可见展示剪贴板就绪/传输进度/错误，无需点开菜单。
        if let Some(popup) = self.toast_hwnd {
            let show = !self.toast_text.is_empty()
                && !iconic
                && active_fg
                && self.toast_hide_at.is_none_or(|t| Instant::now() < t);
            if show {
                let mut cr = RECT::default();
                let _ = GetClientRect(self.hwnd, &mut cr);
                let mut tl = POINT { x: 0, y: 0 };
                let _ = windows::Win32::Graphics::Gdi::ClientToScreen(self.hwnd, &mut tl);
                let client_w_px = (cr.right - cr.left).max(200);
                let client_h_px = (cr.bottom - cr.top).max(120);
                let max_w_dip = ((client_w_px - 48).max(220) as f32) / scale;
                let (w_dip, h_dip) = self
                    .d2d
                    .as_ref()
                    .map(|d| d.measure_hud_dip(&self.toast_text, max_w_dip))
                    .unwrap_or((max_w_dip.min(480.0), 32.0));
                let tw = (w_dip * scale).round() as i32;
                let th = (h_dip * scale).round() as i32;
                let tx = tl.x + (client_w_px - tw) / 2;
                let ty = tl.y + client_h_px - th - 28;
                let _ = SetWindowPos(
                    popup,
                    Some(HWND_TOPMOST),
                    tx,
                    ty,
                    tw.max(160),
                    th.max(26),
                    SWP_NOACTIVATE,
                );
                let _ = ShowWindow(popup, SW_SHOW);
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(popup), None, false);
            } else {
                let _ = ShowWindow(popup, SW_HIDE);
            }
        }

        // 3) 若窗口最小化则同步收起下拉菜单
        if iconic && self.open_menu.is_some() {
            self.close_dropdown();
        }
    }

    fn sync_panel_visibility(&self) {}

    /// 刷新已展开的 D2D 下拉菜单与顶部工具栏（取代旧 7 页签 GDI 表单刷新）。
    unsafe fn refresh_panel(&mut self, _set_sliders: bool) {
        if self.open_menu.is_some() {
            self.sync_dropdown_window();
        }
        self.invalidate_chrome();
    }

    unsafe fn rebuild_combo_btns(&mut self, _hwnd: HWND) {
        self.refresh_panel(false);
    }

    unsafe fn toggle_fullscreen(&mut self, hwnd: HWND) {
        self.close_dropdown();
        if !self.edge_bar.fullscreen {
            self.saved_zoomed = IsZoomed(hwnd).as_bool();
            if self.saved_zoomed {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let mut r = RECT::default();
            let _ = GetWindowRect(hwnd, &mut r);
            self.saved_rect = r;

            let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(mon, &mut mi).as_bool() {
                let mr = mi.rcMonitor;
                let fs_style = WS_POPUP.0 | WS_CLIPCHILDREN.0 | WS_VISIBLE.0;
                SetWindowLongPtrW(hwnd, GWL_STYLE, fs_style as isize);
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOP),
                    mr.left,
                    mr.top,
                    mr.right - mr.left,
                    mr.bottom - mr.top,
                    SWP_FRAMECHANGED | SWP_NOOWNERZORDER,
                );
                self.edge_bar.set_fullscreen(true);
                let mut cr = RECT::default();
                let _ = GetClientRect(hwnd, &mut cr);
                self.client_w = (cr.right - cr.left).max(1) as u32;
                self.client_h = (cr.bottom - cr.top).max(1) as u32;
                self.update_viewport();
                self.sync_video_area();
                self.sync_title_bar();
                self.sync_overlays();
            }
        } else {
            self.edge_bar.set_fullscreen(false);
            SetWindowLongPtrW(hwnd, GWL_STYLE, windowed_style() as isize);
            apply_dark_dwm_main_window(hwnd);
            let r = self.saved_rect;
            let w = (r.right - r.left).max(640);
            let h = (r.bottom - r.top).max(400);
            let _ = SetWindowPos(
                hwnd,
                None,
                r.left,
                r.top,
                w,
                h,
                SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOOWNERZORDER,
            );
            if self.saved_zoomed {
                let _ = ShowWindow(hwnd, SW_MAXIMIZE);
            }
            let mut cr = RECT::default();
            let _ = GetClientRect(hwnd, &mut cr);
            self.client_w = (cr.right - cr.left).max(1) as u32;
            self.client_h = (cr.bottom - cr.top).max(1) as u32;
            self.update_viewport();
            self.sync_video_area();
            self.sync_title_bar();
            self.sync_overlays();
        }
    }
}

/// 启动 Windows 原生查看器窗口与 D3D11/MF 硬解渲染线程。
///
/// 同步等待窗口、D3D11 SwapChain 与 MF H.264 硬件解码器全部初始化完成才返回 `Ok`，
/// 任一步骤失败均返回明确原因，供上层显式回退至浏览器 WebCodecs 查看器。
pub fn launch_native_viewer(launch: NativeViewerLaunch) -> Result<NativeViewerHandle, String> {
    let queue = Arc::new(BoundedFrameQueue::new(MAX_INFLIGHT_FRAMES));
    let cursor_slot = Arc::new(Mutex::new(None));
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<u64, String>>(1);

    let queue_t = queue.clone();
    let cursor_t = cursor_slot.clone();
    let metrics_t = launch.metrics.clone();
    let ctrl_tx_handle = launch.ctrl_tx.clone();
    let thread = std::thread::Builder::new()
        .name("mrd-native-viewer".into())
        .spawn(move || {
            run_viewer_thread(launch, queue_t, cursor_t, ready_tx);
        })
        .map_err(|e| format!("spawn_native_viewer_thread: {e}"))?;

    let hwnd_raw = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| {
            "native_viewer_init_timeout: window thread did not report ready".to_string()
        })??;

    Ok(NativeViewerHandle {
        queue,
        cursor_slot,
        hwnd_raw: AtomicU64::new(hwnd_raw),
        metrics: metrics_t,
        ctrl_tx: ctrl_tx_handle,
        _thread: thread,
    })
}

fn ensure_window_class(hinstance: HINSTANCE) -> Result<(), String> {
    static REGISTER: Once = Once::new();
    let mut err: Option<String> = None;
    REGISTER.call_once(|| unsafe {
        // 父窗口：自定义标题栏区底色由类画刷给（深色），按钮/标签在其上自绘。
        let wc = WNDCLASSW {
            lpfnWndProc: Some(viewer_wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: title_bg_brush(),
            lpszClassName: VIEWER_CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            err = Some("RegisterClassW failed".into());
        }
        // 视频子窗口：类光标为系统箭头（本地光标必须可见可逃逸）、
        // 黑色类背景（首帧前及缩放瞬间不露白）。
        let vc = WNDCLASSW {
            lpfnWndProc: Some(video_wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: CreateSolidBrush(COLORREF(0)),
            lpszClassName: VIDEO_CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassW(&vc) == 0 && err.is_none() {
            err = Some("RegisterClassW(video) failed".into());
        }
        // 顶层弹出窗（全屏边缘条/悬浮钮/HUD）：无系统光标干扰，WmPaint 自绘。
        let oc = WNDCLASSW {
            lpfnWndProc: Some(overlay_wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: title_bg_brush(),
            lpszClassName: OVERLAY_CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassW(&oc) == 0 && err.is_none() {
            err = Some("RegisterClassW(overlay) failed".into());
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    Ok(())
}

/// 创建子控件（按钮/静态文本）：失败返回 `None`（调用方按无按钮降级，不整窗失败）。
/// 参数与 `CreateWindowExW` 一一对应，故不打包结构体。
#[allow(clippy::too_many_arguments)]
unsafe fn make_child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    id: Option<usize>,
    extra_style: u32,
    visible: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    hinstance: HINSTANCE,
) -> Option<HWND> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut style = WS_CHILD.0 | extra_style;
    // BUTTON 一律自绘（深色主题）：系统经典按钮配深色底会黑字看不见，
    // 且父窗口无视觉样式时默认按钮是浅灰，与标题栏割裂。
    let is_button = {
        // "BUTTON\0" 的 UTF-16 码元逐个比（字面量指针不保证同一地址）。
        const BUTTON: [u16; 7] = [0x42, 0x55, 0x54, 0x54, 0x4F, 0x4E, 0];
        (0..7).all(|i| unsafe { *class.0.add(i) } == BUTTON[i])
    };
    if is_button {
        style |= BS_OWNERDRAW as u32;
    }
    if visible {
        style |= WS_VISIBLE.0;
    }
    CreateWindowExW(
        Default::default(),
        class,
        PCWSTR(wide.as_ptr()),
        windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(style),
        x,
        y,
        w,
        h,
        Some(parent),
        id.map(|i| HMENU(i as *mut core::ffi::c_void)),
        Some(hinstance),
        None,
    )
    .ok()
}

/// 创建顶层弹出窗（全屏 y=0 胶囊 / 柔和下拉菜单 / 自适应 HUD）或子工具栏窗。
/// 弹出窗均套用 Win11 DWM 原生抗锯齿圆角与柔和深色边框（彻底告别锯齿 CreateRoundRectRgn）。
unsafe fn create_overlay(
    owner: HWND,
    kind: isize,
    w: i32,
    h: i32,
    hinstance: HINSTANCE,
) -> Option<HWND> {
    if kind == OVERLAY_KIND_TOOLBAR {
        let hwnd = CreateWindowExW(
            Default::default(),
            OVERLAY_CLASS_NAME,
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE,
            0,
            0,
            w,
            h,
            Some(owner),
            None,
            Some(hinstance),
            None,
        )
        .ok()?;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, kind);
        return Some(hwnd);
    }
    let mut ex = WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE;
    if kind == OVERLAY_KIND_HUD || kind == OVERLAY_KIND_TOAST {
        ex = ex
            | windows::Win32::UI::WindowsAndMessaging::WS_EX_LAYERED
            | windows::Win32::UI::WindowsAndMessaging::WS_EX_TRANSPARENT;
    }
    let hwnd = CreateWindowExW(
        ex,
        OVERLAY_CLASS_NAME,
        PCWSTR::null(),
        WS_POPUP,
        0,
        0,
        w,
        h,
        Some(owner),
        None,
        Some(hinstance),
        None,
    )
    .ok()?;
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, kind);
    apply_popup_dwm_chrome(hwnd);
    Some(hwnd)
}

/// 现代 Direct2D 覆盖层与工具栏窗口过程：
/// - `OVERLAY_KIND_TOOLBAR` / `OVERLAY_KIND_FSBAR`：D2D 抗锯齿工具栏与全屏 y=0 胶囊；
/// - `OVERLAY_KIND_MENU`：6 组声明式柔和下拉菜单（支持点击、Toggle、滑块拖动）；
/// - `OVERLAY_KIND_HUD`：DirectWrite 实时测宽零截断 HUD（HTTRANSPARENT 完全点击穿透）。
unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let kind = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    let owner = GetParent(hwnd).unwrap_or_default();
    let state_ptr = if owner.is_invalid() {
        std::ptr::null_mut()
    } else {
        GetWindowLongPtrW(owner, GWLP_USERDATA) as *mut WindowState
    };

    match msg {
        WM_NCHITTEST if kind == OVERLAY_KIND_HUD || kind == OVERLAY_KIND_TOAST => LRESULT(-1),
        WM_MOUSEACTIVATE if kind != OVERLAY_KIND_TOOLBAR => LRESULT(3), // MA_NOACTIVATE 不抢焦点
        WM_SETCURSOR
            if kind == OVERLAY_KIND_TOOLBAR
                || kind == OVERLAY_KIND_FSBAR
                || kind == OVERLAY_KIND_MENU =>
        {
            // 工具栏、全屏胶囊与下拉菜单永远显式恢复系统箭头光标，彻底杜绝光标隐身/沉底。
            let arrow = LoadCursorW(None, IDC_ARROW).ok();
            let _ = SetCursor(arrow);
            LRESULT(1)
        }
        WM_MOUSEMOVE if kind == OVERLAY_KIND_TOOLBAR || kind == OVERLAY_KIND_FSBAR => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as f32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
                let scale = s.panel_scale.max(1.0);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let w_dip = (rc.right - rc.left).max(1) as f32 / scale;
                let h_dip = (rc.bottom - rc.top).max(1) as f32 / scale;
                let btns = layout_toolbar_buttons(w_dip, h_dip, kind == OVERLAY_KIND_FSBAR);
                let hit = btns
                    .iter()
                    .find(|b| b.contains(x / scale, y / scale))
                    .map(|b| b.action);
                let slot = if kind == OVERLAY_KIND_FSBAR {
                    &mut s.fs_hover
                } else {
                    &mut s.tb_hover
                };
                if *slot != hit {
                    *slot = hit;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(hwnd), None, false);
                }
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                let _ = TrackMouseEvent(&mut tme);
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE if kind == OVERLAY_KIND_TOOLBAR || kind == OVERLAY_KIND_FSBAR => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let slot = if kind == OVERLAY_KIND_FSBAR {
                    &mut s.fs_hover
                } else {
                    &mut s.tb_hover
                };
                if slot.take().is_some() {
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(hwnd), None, false);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN if kind == OVERLAY_KIND_TOOLBAR || kind == OVERLAY_KIND_FSBAR => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as f32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
                let scale = s.panel_scale.max(1.0);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let w_dip = (rc.right - rc.left).max(1) as f32 / scale;
                let h_dip = (rc.bottom - rc.top).max(1) as f32 / scale;
                let btns = layout_toolbar_buttons(w_dip, h_dip, kind == OVERLAY_KIND_FSBAR);
                if let Some(btn) = btns.iter().find(|b| b.contains(x / scale, y / scale)) {
                    let (tag, group_val) = match btn.action {
                        ToolbarAction::Menu(group) => {
                            let g = match group {
                                MenuGroup::Display => 1,
                                MenuGroup::Quality => 2,
                                MenuGroup::Actions => 3,
                                MenuGroup::Audio => 4,
                                MenuGroup::Tools => 5,
                                MenuGroup::More => 6,
                            };
                            (1usize, g)
                        }
                        ToolbarAction::ToggleFullscreen => (2usize, 0),
                        ToolbarAction::Disconnect => (3usize, 0),
                    };
                    let mut wr = RECT::default();
                    let _ = GetWindowRect(hwnd, &mut wr);
                    let ax = wr.left + (btn.left * scale).round() as i32;
                    let ay = wr.bottom + 4;
                    let packed = (tag & 0xF)
                        | ((group_val & 0xF) << 4)
                        | (((ax as i64 & 0xFFFF) as usize) << 16);
                    let _ = PostMessageW(
                        Some(owner),
                        WM_APP_OVERLAY_TOOLBAR,
                        WPARAM(packed),
                        LPARAM(ay as isize),
                    );
                } else {
                    let _ = PostMessageW(Some(owner), WM_APP_OVERLAY_TOOLBAR, WPARAM(0), LPARAM(0));
                }
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE if kind == OVERLAY_KIND_MENU => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as f32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
                let scale = s.panel_scale.max(1.0);
                let x_dip = x / scale;
                let y_dip = y / scale;
                if let Some((_, cmd_id, min, max)) = s.menu_drag_slider {
                    let val = slider_value_from_x(x_dip, MENU_WIDTH_DIP, min, max);
                    s.apply_slider_value(cmd_id, val);
                    return LRESULT(0);
                }
                let hit = s
                    .menu_rows
                    .iter()
                    .find(|r| y_dip >= r.top && y_dip <= r.bottom)
                    .map(|r| r.index);
                if s.menu_hover != hit {
                    s.menu_hover = hit;
                    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(hwnd), None, false);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN if kind == OVERLAY_KIND_MENU => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as f32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
                let scale = s.panel_scale.max(1.0);
                let x_dip = x / scale;
                let y_dip = y / scale;
                if let Some(row) = s
                    .menu_rows
                    .iter()
                    .find(|r| y_dip >= r.top && y_dip <= r.bottom)
                    .cloned()
                {
                    if let Some(item) = s.menu_items.get(row.index).cloned() {
                        match item {
                            MenuItem::Slider {
                                cmd_id, min, max, ..
                            } => {
                                s.menu_drag_slider = Some((row.index, cmd_id, min, max));
                                let _ = SetCapture(hwnd);
                                let val = slider_value_from_x(x_dip, MENU_WIDTH_DIP, min, max);
                                s.apply_slider_value(cmd_id, val);
                            }
                            MenuItem::Toggle {
                                cmd_id, disabled, ..
                            } if !disabled => {
                                let _ = PostMessageW(
                                    Some(owner),
                                    WM_APP_OVERLAY_CMD,
                                    WPARAM(cmd_id as usize),
                                    LPARAM(1),
                                );
                            }
                            MenuItem::Action {
                                cmd_id, disabled, ..
                            } if !disabled => {
                                let _ = PostMessageW(
                                    Some(owner),
                                    WM_APP_OVERLAY_CMD,
                                    WPARAM(cmd_id as usize),
                                    LPARAM(0),
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONUP if kind == OVERLAY_KIND_MENU => {
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                if s.menu_drag_slider.take().is_some() {
                    let _ = ReleaseCapture();
                }
            }
            LRESULT(0)
        }
        WM_CAPTURECHANGED if kind == OVERLAY_KIND_MENU => {
            if !state_ptr.is_null() {
                (*state_ptr).menu_drag_slider = None;
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let _dc = BeginPaint(hwnd, &mut ps);
            if !state_ptr.is_null() {
                let s = &mut *state_ptr;
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let dpi = (s.panel_scale.max(1.0)) * 96.0;
                if kind == OVERLAY_KIND_TOOLBAR || kind == OVERLAY_KIND_FSBAR {
                    let fs = kind == OVERLAY_KIND_FSBAR;
                    let w_dip = (rc.right - rc.left).max(1) as f32 / s.panel_scale.max(1.0);
                    let h_dip = (rc.bottom - rc.top).max(1) as f32 / s.panel_scale.max(1.0);
                    let btns = layout_toolbar_buttons(w_dip, h_dip, fs);
                    let status = s.status_summary();
                    let controlling = s.can_control();
                    let hover = if fs { s.fs_hover } else { s.tb_hover };
                    let open_m = s.open_menu;
                    if let Some(d2d) = &s.d2d {
                        let surf = if fs {
                            &mut s.fs_surface
                        } else {
                            &mut s.tb_surface
                        };
                        d2d.paint_toolbar(
                            surf,
                            hwnd,
                            rc,
                            dpi,
                            fs,
                            controlling,
                            &status,
                            &btns,
                            hover,
                            open_m,
                        );
                    }
                } else if kind == OVERLAY_KIND_MENU {
                    let items = &s.menu_items;
                    let rows = &s.menu_rows;
                    let hover = s.menu_hover;
                    if let Some(d2d) = &s.d2d {
                        d2d.paint_menu(&mut s.menu_surface, hwnd, rc, dpi, items, rows, hover);
                    }
                } else if kind == OVERLAY_KIND_HUD {
                    let text = s.build_hud_text();
                    if let Some(d2d) = &s.d2d {
                        d2d.paint_hud(&mut s.hud_surface, hwnd, rc, dpi, &text);
                    }
                } else if kind == OVERLAY_KIND_TOAST {
                    let text = s.toast_text.clone();
                    if let Some(d2d) = &s.d2d {
                        d2d.paint_hud(&mut s.toast_surface, hwnd, rc, dpi, &text);
                    }
                }
            }
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
fn run_viewer_thread(
    launch: NativeViewerLaunch,
    queue: Arc<BoundedFrameQueue>,
    cursor_slot: Arc<Mutex<Option<crate::video::CursorShapeUpdate>>>,
    ready_tx: std::sync::mpsc::SyncSender<Result<u64, String>>,
) {
    unsafe {
        let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    let hmodule = match unsafe { GetModuleHandleW(None) } {
        Ok(m) => m,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("GetModuleHandleW: {e}")));
            return;
        }
    };
    let hinstance: HINSTANCE = hmodule.into();
    if let Err(e) = ensure_window_class(hinstance) {
        let _ = ready_tx.send(Err(e));
        return;
    }

    // 根据主显示器工作区计算合理的初始窗口尺寸与居中位置（原生标题栏 + 可拖拽缩放边框）。
    let (init_x, init_y, init_w, init_h) = unsafe {
        let mon = windows::Win32::Graphics::Gdi::MonitorFromPoint(
            POINT { x: 0, y: 0 },
            windows::Win32::Graphics::Gdi::MONITOR_DEFAULTTOPRIMARY,
        );
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(mon, &mut mi).as_bool() {
            let wa = mi.rcWork;
            let wa_w = (wa.right - wa.left).max(800);
            let wa_h = (wa.bottom - wa.top).max(600);
            let target_w = ((wa_w as f64 * 0.80) as i32).clamp(1080.min(wa_w), wa_w);
            let target_h = ((wa_h as f64 * 0.82) as i32).clamp(680.min(wa_h), wa_h);
            let x = wa.left + ((wa_w - target_w) / 2).max(0);
            let y = wa.top + ((wa_h - target_h) / 2).max(0);
            (x, y, target_w, target_h)
        } else {
            (
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                launch.width.clamp(1080, 1600) as i32,
                launch.height.clamp(680, 960) as i32,
            )
        }
    };
    let title_wide: Vec<u16> = launch
        .title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let hwnd = match unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW,
            VIEWER_CLASS_NAME,
            PCWSTR(title_wide.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(windowed_style()),
            init_x,
            init_y,
            init_w,
            init_h,
            None,
            None,
            Some(hinstance),
            None,
        )
    } {
        Ok(h) => {
            unsafe { apply_dark_dwm_main_window(h) };
            h
        }
        Err(e) => {
            let _ = ready_tx.send(Err(format!("CreateWindowExW: {e}")));
            return;
        }
    };

    let mut rect = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut rect) };
    let client_w = (rect.right - rect.left).max(1) as u32;
    let client_h = (rect.bottom - rect.top).max(1) as u32;

    // 视频子窗口：SwapChain 必须绑独立子 HWND。绑父窗口时 FLIP_DISCARD 呈现会
    // 盖住父窗口的全部子控件（标题栏按钮/标签全黑不可见、全屏浮钮触不到——
    // 真机已复现三项同源症状）。同级兄弟控件（z-order 更高）不受影响。
    let (area_w0, area_h0) = ViewportRect::video_area(client_w, client_h, TOP_BAR_H);
    let video_hwnd = match unsafe {
        make_child(
            hwnd,
            VIDEO_CLASS_NAME,
            "",
            None,
            0,
            true,
            0,
            TOP_BAR_H,
            area_w0 as i32,
            area_h0 as i32,
            hinstance,
        )
    } {
        Some(v) => v,
        None => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = ready_tx.send(Err("create_video_child_failed".into()));
            return;
        }
    };

    let init_plan = plan_viewport(area_w0, area_h0, launch.width, launch.height, 0, 100);
    let render_shared = Arc::new(RenderShared {
        area_w: AtomicU32::new(area_w0),
        area_h: AtomicU32::new(area_h0),
        video_w: AtomicU32::new(launch.width.max(64)),
        video_h: AtomicU32::new(launch.height.max(64)),
        plan: Mutex::new(init_plan),
        screenshot_requested: AtomicBool::new(false),
        decoded_total: AtomicU64::new(0),
        keyframes_total: AtomicU64::new(0),
        ui_hwnd_raw: AtomicU64::new(hwnd.0 as usize as u64),
        local_hdr: Mutex::new(crate::video::HdrDisplayInfo::sdr()),
    });

    // 独立解码+呈现线程：D3D11/MF COM 对象在渲染线程就地创建与销毁，彻底解除对 Win32 UI 泵的阻塞。
    let (render_init_tx, render_init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let (render_done_tx, render_done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let render_video_hwnd_raw = video_hwnd.0 as usize;
    let render_queue = queue.clone();
    let render_shared_t = render_shared.clone();
    let render_stop = launch.stop.clone();
    let render_host_dead = launch.host_dead.clone();
    let render_metrics = launch.metrics.clone();
    let render_ctrl_tx = launch.ctrl_tx.clone();
    let render_codec = launch.codec;
    let render_init_w = launch.width;
    let render_init_h = launch.height;
    let render_init_fmt = crate::video::PixelFormat::parse(&launch.pixel_format)
        .unwrap_or(crate::video::PixelFormat::Nv12);
    let render_init_color = launch.color_space.clone();
    let render_init_hdr = launch.hdr_active;
    let render_thread = std::thread::Builder::new()
        .name("mrd-native-render".into())
        .spawn(move || {
            let _timer_guard = crate::win::HighResTimerGuard::acquire(1);
            let vhwnd = HWND(render_video_hwnd_raw as *mut std::ffi::c_void);
            let mut local_hdr = crate::win::dxgi::hdr_info_for_window(vhwnd);
            *render_shared_t.local_hdr.lock().unwrap() = local_hdr;
            let mut presenter_hdr_mode: Option<HdrOutputMode> = None;
            let open_pair = |hdr_mode: Option<HdrOutputMode>,
                             fmt: crate::video::PixelFormat,
                             w: u32,
                             h: u32|
             -> Result<(D3dPresenter, MfH264Decoder), String> {
                let presenter = match hdr_mode {
                    Some(m) => D3dPresenter::create_hdr(vhwnd, w, h, m)?,
                    None => D3dPresenter::create(vhwnd, w, h)?,
                };
                let decoder = MfH264Decoder::open_with_codec_and_format(
                    presenter.device(),
                    render_codec,
                    fmt,
                    render_init_w,
                    render_init_h,
                )?;
                Ok((presenter, decoder))
            };
            let initial_want_hdr = if local_hdr.is_hdr
                && render_init_hdr
                && render_init_fmt == crate::video::PixelFormat::P010
            {
                Some(if render_init_color.contains("hlg") {
                    HdrOutputMode::Hlg
                } else {
                    HdrOutputMode::Pq
                })
            } else {
                None
            };
            let (mut presenter_opt, mut decoder_opt) = match initial_want_hdr {
                Some(mode) => match open_pair(Some(mode), render_init_fmt, area_w0, area_h0) {
                    Ok((p, d)) => {
                        presenter_hdr_mode = Some(mode);
                        (Some(p), Some(d))
                    }
                    Err(e) => {
                        crate::log_diag(&format!(
                            "[rd-viewer] HDR presenter init failed ({e}), falling back to SDR mapping"
                        ));
                        match open_pair(None, render_init_fmt, area_w0, area_h0) {
                            Ok((p, d)) => (Some(p), Some(d)),
                            Err(e2) => {
                                let _ = render_init_tx
                                    .send(Err(format!("d3d11_presenter_init: {e2}")));
                                return;
                            }
                        }
                    }
                },
                None => match open_pair(None, render_init_fmt, area_w0, area_h0) {
                    Ok((p, d)) => (Some(p), Some(d)),
                    Err(e) => {
                        let _ = render_init_tx
                            .send(Err(format!("mf_{}_decoder_init: {e}", render_codec.as_str())));
                        return;
                    }
                },
            };
            render_metrics
                .hdr_presenting
                .store(presenter_hdr_mode.is_some(), Ordering::Relaxed);
            let mut decoder_fmt = render_init_fmt;
            if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                crate::log_diag(&format!(
                    "[rd-viewer] initial fmt={} hdr_active={} color={} presenter_hdr={}",
                    render_init_fmt.as_str(),
                    render_init_hdr,
                    render_init_color,
                    presenter_hdr_mode.is_some()
                ));
            }
            let mut last_stream_state = (render_init_fmt, render_init_hdr, render_init_color.clone());
            // 某一流状态组合下 HDR 交换链/解码打开失败后停止反复重试，直到配置再次变化。
            let mut hdr_failed_state: Option<(crate::video::PixelFormat, bool, String)> = None;
            let mut sdr_hdr_hint_shown = false;
            let _ = render_init_tx.send(Ok(()));

            let mut decode_win = LatencyWindow::new(256);
            let mut present_win = LatencyWindow::new(256);
            let mut fps_frames = 0u32;
            let mut fps_window_start = Instant::now();
            let mut device_recoveries = 0u32;
            let mut consecutive_present_errs = 0u32;
            let mut last_presented_fmt: Option<crate::video::PixelFormat> = None;
            let mut last_slow_render_log_ms = 0u64;
            let mut seen_reset_seq = render_queue.reset_seq();
            let render_exit_reason;
            crate::log_diag(&format!(
                "[rd-viewer] render started codec={} fmt={} init={}x{} hdr_active={} local_hdr={} presenter_hdr={}",
                render_codec.as_str(),
                decoder_fmt.as_str(),
                render_init_w,
                render_init_h,
                render_init_hdr,
                local_hdr.is_hdr,
                presenter_hdr_mode.is_some()
            ));

            loop {
                if render_stop.load(Ordering::Relaxed) {
                    render_exit_reason = "stop_flag";
                    break;
                }
                if render_host_dead.load(Ordering::Relaxed) {
                    render_exit_reason = "host_dead";
                    break;
                }
                let shared_hdr = *render_shared_t.local_hdr.lock().unwrap();
                if shared_hdr != local_hdr {
                    local_hdr = shared_hdr;
                }
                // Phase 1：跟随 Host 真实 StreamConfigApplied 切换解码输出（NV12/P010）与
                // 呈现交换链（HDR10 R10G10B10A2 或 SDR BGRA8）。本地非 HDR 显示器严禁透传。
                let cur_fmt = render_metrics
                    .pixel_format
                    .lock()
                    .unwrap()
                    .as_deref()
                    .and_then(crate::video::PixelFormat::parse)
                    .unwrap_or(last_stream_state.0);
                let cur_hdr_active = render_metrics.stream_hdr_active.load(Ordering::Acquire);
                let cur_color = render_metrics
                    .stream_color_space
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_default();
                let state_changed = (cur_fmt, cur_hdr_active, cur_color.clone())
                    != last_stream_state;
                if state_changed {
                    if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                        crate::log_diag(&format!(
                            "[rd-viewer] stream state changed fmt={} hdr_active={} color={}",
                            cur_fmt.as_str(),
                            cur_hdr_active,
                            cur_color
                        ));
                    }
                    last_stream_state = (cur_fmt, cur_hdr_active, cur_color.clone());
                    hdr_failed_state = None;
                }
                let want_hdr = if local_hdr.is_hdr
                    && cur_hdr_active
                    && cur_fmt == crate::video::PixelFormat::P010
                {
                    Some(if cur_color.contains("hlg") {
                        HdrOutputMode::Hlg
                    } else {
                        HdrOutputMode::Pq
                    })
                } else {
                    None
                };
                let hdr_blocked = hdr_failed_state.as_ref().is_some_and(|(f, h, c)| {
                    *f == cur_fmt && *h == cur_hdr_active && *c == cur_color
                });
                let need_switch = (presenter_hdr_mode != want_hdr || decoder_fmt != cur_fmt)
                    && !hdr_blocked;
                if need_switch {
                    let aw = render_shared_t.area_w.load(Ordering::Relaxed).max(1);
                    let ah = render_shared_t.area_h.load(Ordering::Relaxed).max(1);
                    let old_mode = presenter_hdr_mode;
                    let old_fmt = decoder_fmt;
                    // DXGI flip-model 同一 HWND 同时只允许一个交换链：必须先释放旧 presenter
                    // （以及引用其 D3D 设备的解码器）再创建新的，否则 CreateSwapChainForHwnd
                    // 会返回 E_ACCESSDENIED。
                    decoder_opt.take();
                    presenter_opt.take();
                    let opened = match open_pair(want_hdr, cur_fmt, aw, ah) {
                        Ok(p) => Ok((p, want_hdr)),
                        Err(e) if want_hdr.is_some() => {
                            crate::log_diag(&format!(
                                "[rd-viewer] HDR presenter switch failed ({e}), using SDR mapping"
                            ));
                            open_pair(None, cur_fmt, aw, ah).map(|p| (p, None))
                        }
                        Err(e) => Err(e),
                    };
                    match opened {
                        Ok(((new_presenter, new_decoder), mode)) => {
                            presenter_opt = Some(new_presenter);
                            decoder_opt = Some(new_decoder);
                            presenter_hdr_mode = mode;
                            decoder_fmt = cur_fmt;
                            if want_hdr.is_some() && mode.is_none() {
                                hdr_failed_state =
                                    Some((cur_fmt, cur_hdr_active, cur_color.clone()));
                            } else if mode == want_hdr {
                                hdr_failed_state = None;
                            }
                            render_metrics
                                .hdr_presenting
                                .store(mode.is_some(), Ordering::Relaxed);
                            let _ = render_ctrl_tx.try_send(ControlMsg::RequestKeyframe);
                        }
                        Err(e) => {
                            crate::log_diag(&format!(
                                "[rd-viewer] decoder format switch to {} failed: {e}",
                                cur_fmt.as_str()
                            ));
                            // 记录失败状态，避免非 HDR 格式切换失败时以帧率反复重建抖动。
                            hdr_failed_state = Some((cur_fmt, cur_hdr_active, cur_color.clone()));
                            // 新组合打不开时恢复旧组合，保持已有画面可继续呈现。
                            match open_pair(old_mode, old_fmt, aw, ah) {
                                Ok((restored_presenter, restored_decoder)) => {
                                    presenter_opt = Some(restored_presenter);
                                    decoder_opt = Some(restored_decoder);
                                    presenter_hdr_mode = old_mode;
                                    decoder_fmt = old_fmt;
                                    render_metrics
                                        .hdr_presenting
                                        .store(old_mode.is_some(), Ordering::Relaxed);
                                }
                                Err(restore_err) => {
                                    crate::log_diag(&format!(
                                        "[rd-viewer] restore presenter failed: {restore_err}"
                                    ));
                                    render_exit_reason = "fmt_switch_restore_failed";
                                    break;
                                }
                            }
                        }
                    }
                }
                if cur_hdr_active
                    && cur_fmt == crate::video::PixelFormat::P010
                    && !local_hdr.is_hdr
                    && !sdr_hdr_hint_shown
                {
                    sdr_hdr_hint_shown = true;
                    *render_metrics.action_hint.lock().unwrap() =
                        "本机显示器非 HDR：已改用高精度 SDR 色调映射呈现".into();
                }
                let (batch, reset_seq, closed) =
                    render_queue.pop_batch_wait(Duration::from_millis(50));
                if reset_seq != seen_reset_seq {
                    seen_reset_seq = reset_seq;
                    decoder_opt.as_mut().expect("decoder").reset();
                }
                if batch.is_empty() {
                    if closed {
                        render_exit_reason = "queue_closed";
                        break;
                    }
                    if fps_window_start.elapsed() >= Duration::from_secs(1) {
                        let secs = fps_window_start.elapsed().as_secs_f64().max(0.001);
                        let fps = (fps_frames as f64 / secs).round() as u32;
                        *render_metrics.rendered_fps.lock().unwrap() = Some(fps);
                        *render_metrics.decode_p95_ms.lock().unwrap() = decode_win.p95_ms();
                        *render_metrics.present_wait_p95_ms.lock().unwrap() = present_win.p95_ms();
                        fps_frames = 0;
                        fps_window_start = Instant::now();
                    }
                    continue;
                }

                // 队列中所有帧按顺序喂入解码器以维护参考链完整性；仅呈现最新已解出表面以控低延迟。
                let mut latest_surface: Option<DecodedSurface> = None;
                let total = batch.len();
                for (idx, frame) in batch.into_iter().enumerate() {
                    *render_metrics.decode_queue.lock().unwrap() =
                        Some(total.saturating_sub(idx + 1) as u32);
                    let t0 = Instant::now();
                    match decoder_opt
                        .as_mut()
                        .expect("decoder")
                        .decode(&frame.data, frame.pts_us as i64 * 10)
                    {
                        Ok(surfaces) => {
                            let decode_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            decode_win.record_ms(decode_ms);
                            if decode_ms >= 80.0 {
                                let now_log = crate::session::now_epoch_ms();
                                if now_log.saturating_sub(last_slow_render_log_ms) >= 2000 {
                                    last_slow_render_log_ms = now_log;
                                    crate::log_diag(&format!(
                                        "[rd-viewer] slow_decode ms={decode_ms:.1} batch={total} codec={} fmt={:?}",
                                        render_codec.as_str(),
                                        decoder_fmt
                                    ));
                                }
                            }
                            let prev_decoded = render_shared_t
                                .decoded_total
                                .fetch_add(surfaces.len() as u64, Ordering::Relaxed);
                            if prev_decoded == 0 && !surfaces.is_empty() {
                                if let Some(first) = surfaces.first() {
                                    crate::log_diag(&format!(
                                        "[rd-viewer] first frame decoded surf={}x{} fmt={} codec={} hw={} decode_ms={decode_ms:.1}",
                                        first.width,
                                        first.height,
                                        first.pixel_format.as_str(),
                                        render_codec.as_str(),
                                        first.hw_d3d11
                                    ));
                                }
                            }
                            if frame.keyframe {
                                render_shared_t
                                    .keyframes_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(last) = surfaces.into_iter().last() {
                                latest_surface = Some(last);
                            }
                        }
                        Err(e) => {
                            if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                                crate::log_diag(&format!(
                                    "[rd-viewer] decode error (fmt={:?} codec={}): {e}",
                                    decoder_fmt, render_codec.as_str()
                                ));
                            }
                            decoder_opt.as_mut().expect("decoder").reset();
                            let _ = render_ctrl_tx.try_send(ControlMsg::RequestKeyframe);
                            break;
                        }
                    }
                }

                if let Some(surface) = latest_surface {
                    let prev_vw = render_shared_t.video_w.load(Ordering::Relaxed);
                    let prev_vh = render_shared_t.video_h.load(Ordering::Relaxed);
                    let aw = render_shared_t.area_w.load(Ordering::Relaxed).max(1);
                    let ah = render_shared_t.area_h.load(Ordering::Relaxed).max(1);
                    if surface.width != prev_vw || surface.height != prev_vh {
                        render_shared_t
                            .video_w
                            .store(surface.width, Ordering::Relaxed);
                        render_shared_t
                            .video_h
                            .store(surface.height, Ordering::Relaxed);
                        // 立即按新分辨率重算呈现计划，不等 UI 线程异步消化 WM_APP_VIDEO_SIZE，
                        // 彻底杜绝切换画质/分辨率时旧 plan 与新 surface 尺寸错配触发 E_INVALIDARG 闪退。
                        let fresh_plan =
                            plan_viewport(aw, ah, surface.width, surface.height, 0, 100);
                        *render_shared_t.plan.lock().unwrap() = fresh_plan;
                        let ui_raw = render_shared_t.ui_hwnd_raw.load(Ordering::Acquire);
                        if ui_raw != 0 {
                            let ui_hwnd = HWND(ui_raw as *mut std::ffi::c_void);
                            unsafe {
                                let _ = PostMessageW(
                                    Some(ui_hwnd),
                                    WM_APP_VIDEO_SIZE,
                                    WPARAM(surface.width as usize),
                                    LPARAM(surface.height as isize),
                                );
                            }
                        }
                    }
                    let plan = *render_shared_t.plan.lock().unwrap();
                    let presenter_pre = presenter_opt.as_mut().expect("presenter");
                    presenter_pre.local_hdr = local_hdr;
                    presenter_pre.source_hlg = render_metrics
                        .stream_color_space
                        .lock()
                        .unwrap()
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case("bt2020-hlg"));
                    match presenter_opt
                        .as_mut()
                        .expect("presenter")
                        .present_surface(&surface, aw, ah, plan)
                    {
                        Ok(present_ms) => {
                            if present_ms >= 80.0 {
                                let now_log = crate::session::now_epoch_ms();
                                if now_log.saturating_sub(last_slow_render_log_ms) >= 2000 {
                                    last_slow_render_log_ms = now_log;
                                    crate::log_diag(&format!(
                                        "[rd-viewer] slow_present ms={present_ms:.1} surf={}x{} area={}x{}",
                                        surface.width, surface.height, aw, ah
                                    ));
                                }
                            }
                            consecutive_present_errs = 0;
                            if last_presented_fmt.is_none() {
                                crate::log_diag(&format!(
                                    "[rd-viewer] first frame presented ms={present_ms:.1} fmt={} codec={} surf={}x{} area={}x{}",
                                    surface.pixel_format.as_str(),
                                    render_codec.as_str(),
                                    surface.width,
                                    surface.height,
                                    aw,
                                    ah
                                ));
                            } else if last_presented_fmt != Some(surface.pixel_format)
                                && std::env::var_os("MRD_DEBUG_PROBE").is_some()
                            {
                                crate::log_diag(&format!(
                                    "[rd-viewer] presented fmt={} codec={} {}x{}",
                                    surface.pixel_format.as_str(),
                                    render_codec.as_str(),
                                    surface.width,
                                    surface.height
                                ));
                            }
                            last_presented_fmt = Some(surface.pixel_format);
                            present_win.record_ms(present_ms);
                            fps_frames += 1;
                            if render_shared_t
                                .screenshot_requested
                                .swap(false, Ordering::AcqRel)
                            {
                                match presenter_opt.as_ref().expect("presenter").capture_png(&surface) {
                                    Ok(bytes) => {
                                        let saved = crate::viewer::download_dir().and_then(|dir| {
                                            std::fs::create_dir_all(&dir).ok()?;
                                            let ts = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_secs())
                                                .unwrap_or(0);
                                            let path = dir.join(format!("screenshot-{ts}.png"));
                                            std::fs::write(&path, &bytes).ok()?;
                                            Some(path)
                                        });
                                        *render_metrics.action_hint.lock().unwrap() = match saved {
                                            Some(p) => format!("已保存截屏：{}", p.display()),
                                            None => "截屏失败：无法写入 下载\\MobiHop 目录".into(),
                                        };
                                    }
                                    Err(e) => {
                                        *render_metrics.action_hint.lock().unwrap() =
                                            format!("截屏失败：{e}");
                                    }
                                }
                            }
                        }
                        Err(PresentError::DeviceLost) if device_recoveries < 2 => {
                            device_recoveries += 1;
                            // 先释放引用旧设备的解码器和 Flip-Model 交换链，再重建，避免 E_ACCESSDENIED。
                            decoder_opt.take();
                            presenter_opt.take();
                            let vw2 = render_shared_t.area_w.load(Ordering::Relaxed).max(1);
                            let vh2 = render_shared_t.area_h.load(Ordering::Relaxed).max(1);
                            let rebuilt = match presenter_hdr_mode {
                                Some(mode) => D3dPresenter::create_hdr(vhwnd, vw2, vh2, mode),
                                None => D3dPresenter::create(vhwnd, vw2, vh2),
                            };
                            if let Ok(new_presenter) = rebuilt {
                                let cur_vw = render_shared_t.video_w.load(Ordering::Relaxed);
                                let cur_vh = render_shared_t.video_h.load(Ordering::Relaxed);
                                if let Ok(new_decoder) = MfH264Decoder::open_with_codec_and_format(
                                    new_presenter.device(),
                                    render_codec,
                                    decoder_fmt,
                                    cur_vw,
                                    cur_vh,
                                ) {
                                    presenter_opt = Some(new_presenter);
                                    decoder_opt = Some(new_decoder);
                                    let _ = render_ctrl_tx.try_send(ControlMsg::RequestKeyframe);
                                } else {
                                    render_exit_reason = "device_lost_decoder_reopen_failed";
                                    render_stop.store(true, Ordering::SeqCst);
                                    break;
                                }
                            } else {
                                render_exit_reason = "device_lost_presenter_reopen_failed";
                                render_stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        Err(e) => {
                            consecutive_present_errs += 1;
                            crate::log_diag(&format!(
                                "[rd-viewer] present_surface error #{consecutive_present_errs}: {e:?} (surf={}x{}, area={}x{})",
                                surface.width, surface.height, aw, ah
                            ));
                            if consecutive_present_errs >= 15 {
                                render_exit_reason = "present_error_limit";
                                render_stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }

                if fps_window_start.elapsed() >= Duration::from_secs(1) {
                    let secs = fps_window_start.elapsed().as_secs_f64().max(0.001);
                    let fps = (fps_frames as f64 / secs).round() as u32;
                    *render_metrics.rendered_fps.lock().unwrap() = Some(fps);
                    *render_metrics.decode_p95_ms.lock().unwrap() = decode_win.p95_ms();
                    *render_metrics.present_wait_p95_ms.lock().unwrap() = present_win.p95_ms();
                    fps_frames = 0;
                    fps_window_start = Instant::now();
                }
            }
            crate::log_diag(&format!(
                "[rd-viewer] render exited reason={render_exit_reason} decoded={} keyframes={}",
                render_shared_t.decoded_total.load(Ordering::Relaxed),
                render_shared_t.keyframes_total.load(Ordering::Relaxed)
            ));
            drop(decoder_opt);
            drop(presenter_opt);
            let _ = render_done_tx.send(());
        });

    let render_thread = match render_thread {
        Ok(t) => match render_init_rx.recv() {
            Ok(Ok(())) => t,
            Ok(Err(e)) => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                let _ = ready_tx.send(Err(e));
                let _ = t.join();
                return;
            }
            Err(_) => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                let _ = ready_tx.send(Err("render_thread_init_dropped".into()));
                let _ = t.join();
                return;
            }
        },
        Err(e) => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = ready_tx.send(Err(format!("spawn_render_thread: {e}")));
            return;
        }
    };

    // DPI 缩放因子（逻辑 DIP -> 物理像素）。
    let dpi_f = (unsafe { GetDpiForWindow(hwnd) } as f32 / 96.0).clamp(1.0, 2.5);
    let sc = |v: f32| -> i32 { (v * dpi_f).round() as i32 };
    let toolbar_h_px = sc(TOOLBAR_HEIGHT_DIP).max(TOP_BAR_H);
    let d2d_engine = D2dUiEngine::new().ok();

    // Win10/11 原生深色标题栏 + 圆角阴影 + 拖拽文件上传支持。
    unsafe {
        apply_dark_dwm_main_window(hwnd);
        DragAcceptFiles(hwnd, true);
    }

    // 现代 Direct2D UI 四件套：窗口态工具栏、全屏 y=0 零缝隙胶囊、6 组柔和下拉菜单、自适应零截断 HUD。
    let toolbar_hwnd = unsafe {
        create_overlay(
            hwnd,
            OVERLAY_KIND_TOOLBAR,
            client_w as i32,
            toolbar_h_px,
            hinstance,
        )
    };
    let fsbar_hwnd =
        unsafe { create_overlay(hwnd, OVERLAY_KIND_FSBAR, sc(740.0), toolbar_h_px, hinstance) };
    let menu_hwnd = unsafe {
        create_overlay(
            hwnd,
            OVERLAY_KIND_MENU,
            sc(MENU_WIDTH_DIP),
            sc(240.0),
            hinstance,
        )
    };
    let hud_hwnd =
        unsafe { create_overlay(hwnd, OVERLAY_KIND_HUD, sc(460.0), sc(32.0), hinstance) };
    if let Some(hud) = hud_hwnd {
        unsafe {
            let _ = SetLayeredWindowAttributes(hud, COLORREF(0), 184, LWA_ALPHA);
        }
    }
    let toast_hwnd =
        unsafe { create_overlay(hwnd, OVERLAY_KIND_TOAST, sc(420.0), sc(32.0), hinstance) };
    if let Some(t) = toast_hwnd {
        unsafe {
            let _ = SetLayeredWindowAttributes(t, COLORREF(0), 230, LWA_ALPHA);
        }
    }
    let lbl_fs_status: Option<HWND> = None;
    let float_hwnd: Option<HWND> = None;
    let lbl_status: Option<HWND> = None;
    let btn_top_cc: Option<HWND> = None;
    let btn_top_fs: Option<HWND> = None;
    let btn_top_disconnect: Option<HWND> = None;
    let btn_win_min: Option<HWND> = None;
    let btn_win_max: Option<HWND> = None;
    let btn_win_close: Option<HWND> = None;

    let settings = load_viewer_settings();
    let hud_visible0 = settings.hud_visible;
    let init_plan = plan_viewport(
        area_w0,
        area_h0,
        launch.width.max(1),
        launch.height.max(1),
        settings.scale_mode,
        settings.zoom_percent,
    );
    let mut state = Box::new(WindowState {
        base_title: launch.title,
        codec: launch.codec,
        host_opus_audio: launch.host_opus_audio,
        client_w,
        client_h,
        video_w: launch.width.max(1),
        video_h: launch.height.max(1),
        plan: init_plan,
        settings,
        ctrl_tx: launch.ctrl_tx.clone(),
        stop: launch.stop.clone(),
        host_dead: launch.host_dead.clone(),
        metrics: launch.metrics.clone(),
        held_any_input: false,
        closed_sent: false,
        edge_bar: FullscreenEdgeBarState::default(),
        saved_rect: RECT::default(),
        hwnd,
        lbl_status,
        btn_top_cc,
        btn_top_fs,
        btn_top_disconnect,
        btn_win_min,
        btn_win_max,
        btn_win_close,
        video_hwnd: Some(video_hwnd),
        fsbar_hwnd,
        float_hwnd,
        hud_hwnd,
        toast_hwnd,
        toast_text: String::new(),
        toast_last_seen: String::new(),
        toast_hide_at: None,
        hud_visible: hud_visible0,
        hud_alpha_applied: 0,
        pending_move: None,
        opened_at: Instant::now(),
        last_wait_paint_sec: u64::MAX,
        diag_left: 8,
        panel_hwnd: None,
        panel_open: false,
        panel_tab: 0,
        panel_controls: Vec::new(),
        panel_scale: dpi_f,
        tab_btns: Vec::new(),
        display_btns: Vec::new(),
        preset_btns: Vec::new(),
        combo_btns: Vec::new(),
        scale_btns: Vec::new(),
        zoom_quick_btns: Vec::new(),
        fps_btns: Vec::new(),
        bitrate_quick_btns: Vec::new(),
        enc_btns: Vec::new(),
        priv_btns: Vec::new(),
        hud_pos_btns: Vec::new(),
        keymap_btns: Vec::new(),
        lbl_fs_status,
        lbl_perm: None,
        lbl_zoom_val: None,
        lbl_bitrate_val: None,
        lbl_vol_val: None,
        lbl_opacity_val: None,
        lbl_audio_state: None,
        lbl_mic_state: None,
        lbl_action_hint: None,
        lbl_stats1: None,
        lbl_stats2: None,
        lbl_stats3: None,
        lbl_inbox_dir: None,
        btn_abr: None,
        btn_chroma: None,
        btn_hdr: None,
        btn_mm_abs: None,
        btn_mm_rel: None,
        btn_lock_input: None,
        btn_audio_en: None,
        btn_local_mute: None,
        btn_host_mute: None,
        btn_hud_toggle: None,
        btn_autohide: None,
        btn_touchbar: None,
        btn_rec_combo: None,
        slider_zoom: None,
        slider_bitrate: None,
        slider_vol: None,
        slider_opacity: None,
        clip_edit: None,
        clip_ver_seen: 0,
        file_listbox: None,
        file_ver_seen: 0,
        mouse_rel: false,
        ime_high_surrogate: None,
        saved_himc: None,
        ime_detached: false,
        suppress_escape_up: false,
        recording_combo: false,
        privacy_mode: 0,
        lock_input: false,
        abr_enabled: true,
        encoder_pref: "auto".to_string(),
        chroma444: launch.pixel_format.eq_ignore_ascii_case("yuv444"),
        hdr10: launch.hdr_active,
        yuv444_decode_supported: launch.yuv444_decode_supported,
        p010_decode_supported: launch.p010_decode_supported,
        audio_en: true,
        host_mute: false,
        local_mute: false,
        mic_en: false,
        mic_stop: None,
        touchbar_on: false,
        touchbar_hwnd: None,
        touch_latched: Vec::new(),
        render_shared: render_shared.clone(),
        hdr_probe_tx: None,
        hook_guard: None,
        cursor_cache: LocalCursorCache::new(),
        d2d: d2d_engine,
        tb_surface: D2dSurface::new(),
        fs_surface: D2dSurface::new(),
        menu_surface: D2dSurface::new(),
        hud_surface: D2dSurface::new(),
        toast_surface: D2dSurface::new(),
        toolbar_hwnd,
        menu_hwnd,
        open_menu: None,
        combos_expanded: false,
        menu_anchor_x: 0,
        menu_anchor_y: 0,
        menu_items: Vec::new(),
        menu_rows: Vec::new(),
        menu_hover: None,
        menu_drag_slider: None,
        tb_hover: None,
        fs_hover: None,
        toolbar_h_px,
        saved_zoomed: false,
        fs_leave_ticks: 0,
        raw_mouse_paused: false,
        last_mouse_y: 0,
        fsbar_hover: false,
        combo_origin_y: 0,
    });
    let state_ptr: *mut WindowState = &mut *state;
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        let mut cr = RECT::default();
        let _ = GetClientRect(hwnd, &mut cr);
        state.client_w = (cr.right - cr.left).max(1) as u32;
        state.client_h = (cr.bottom - cr.top).max(1) as u32;
        state.update_viewport();
        state.sync_video_area();
        state.sync_title_bar();
        state.sync_overlays();
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetTimer(Some(hwnd), TIMER_WATCHDOG_ID, 250, None);
    }

    // 窗口计数 +1，确保重复连接准入逻辑知道当前已有活跃原生窗口。
    launch.metrics.active_windows.fetch_add(1, Ordering::SeqCst);
    let _ = ready_tx.send(Ok(hwnd.0 as usize as u64));

    // 首帧立即向被控端要一次关键帧，避免连上后等 GOP。
    let _ = launch.ctrl_tx.try_send(ControlMsg::RequestKeyframe);

    // 应用上次保存的音量设置到本会话独立的播放控制。
    state
        .metrics
        .audio_control
        .set_volume(state.settings.audio_vol);
    state.metrics.audio_control.set_muted(false);
    // 进程级单键盘钩子：窗口只登记自己的槽位，RAII 守卫在窗口退出/展开时自动注销。
    let capture_init = state.settings.capture_hotkeys && state.can_control();
    state.hook_guard = KeyboardHookGuard::register(hwnd, capture_init);
    unsafe { state.sync_ime_mode(hwnd) };
    crate::log_diag(&format!(
        "[rd-viewer] ui opened {}x{} codec={} kbd_hook={} capture={}",
        client_w,
        client_h,
        state.codec.as_str(),
        state.hook_guard.is_some(),
        capture_init
    ));

    // Wave 5：HDR 仅由后台线程在启动（渲染线程一次）及 WM_MOVE / WM_DISPLAYCHANGE 时查询；
    // 连续拖动时合并请求并等待 80ms 停顿，避免每帧/每秒枚举 DXGI 与 DisplayConfig。
    let (hdr_probe_tx, hdr_probe_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let hdr_probe_shared = render_shared.clone();
    let hdr_probe_video_hwnd_raw = video_hwnd.0 as usize;
    let mut hdr_probe_join = match std::thread::Builder::new()
        .name("mrd-hdr-probe".into())
        .spawn(move || {
            let video_hwnd = HWND(hdr_probe_video_hwnd_raw as *mut std::ffi::c_void);
            while hdr_probe_rx.recv().is_ok() {
                loop {
                    std::thread::sleep(Duration::from_millis(80));
                    match hdr_probe_rx.try_recv() {
                        Ok(()) => continue,
                        Err(std::sync::mpsc::TryRecvError::Empty) => break,
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                    }
                }
                let info = crate::win::dxgi::hdr_info_for_window(video_hwnd);
                *hdr_probe_shared.local_hdr.lock().unwrap() = info;
            }
        }) {
        Ok(handle) => {
            state.hdr_probe_tx = Some(hdr_probe_tx);
            Some(handle)
        }
        Err(e) => {
            crate::log_diag(&format!("[rd-viewer] hdr probe thread spawn failed: {e}"));
            None
        }
    };

    let mut ui_refresh_start = Instant::now();
    let mut msg = MSG::default();
    let loop_exit_reason;

    'msg_loop: loop {
        // 先排空当前窗口消息，保证鼠标/键盘/缩放零阻塞实时响应
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == windows::Win32::UI::WindowsAndMessaging::WM_QUIT {
                loop_exit_reason = "WM_QUIT";
                break 'msg_loop;
            }
            if msg.message == WM_APP_HOOK_KEY {
                let vk = (msg.wParam.0 & 0xFFFF) as u16;
                let scan = ((msg.wParam.0 >> 16) & 0xFFFF) as u16;
                let down = (msg.lParam.0 & 1) != 0;
                let extended = (msg.lParam.0 & 2) != 0;
                if let Some(code) = win_key_to_dom_code(vk, scan, extended) {
                    let mapped = if state.settings.keymap != 0 {
                        match code {
                            "MetaLeft" => "ControlLeft",
                            "MetaRight" => "ControlRight",
                            "ControlLeft" => "MetaLeft",
                            "ControlRight" => "MetaRight",
                            other => other,
                        }
                    } else {
                        code
                    };
                    state.send_input(InputEvent::Key {
                        code: mapped.to_string(),
                        down,
                    });
                }
                continue;
            }
            if msg.message == WM_APP_STOP {
                loop_exit_reason = "WM_APP_STOP";
                state.stop.store(true, Ordering::SeqCst);
                state.host_dead.store(true, Ordering::SeqCst);
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                break 'msg_loop;
            }
            if msg.message == WM_APP_VIDEO_SIZE {
                let vw = (msg.wParam.0 as u32).max(64);
                let vh = (msg.lParam.0 as u32).max(64);
                if vw != state.video_w || vh != state.video_h {
                    state.video_w = vw;
                    state.video_h = vh;
                    state.update_viewport();
                }
                continue;
            }
            if msg.message == WM_APP_CURSOR {
                if let Some(update) = cursor_slot.lock().unwrap().take() {
                    state.cursor_cache.apply_update(&update);
                    if let Some(vh) = state.video_hwnd {
                        unsafe {
                            let _ = SendMessageW(
                                vh,
                                WM_SETCURSOR,
                                Some(WPARAM(vh.0 as usize)),
                                Some(LPARAM(1)),
                            );
                        }
                    }
                }
                continue;
            }
            if msg.message == WM_APP_OVERLAY_TOOLBAR {
                let packed = msg.wParam.0;
                let tag = packed & 0xF;
                unsafe {
                    match tag {
                        0 => state.close_dropdown(),
                        1 => {
                            let group = match (packed >> 4) & 0xF {
                                1 => MenuGroup::Display,
                                2 => MenuGroup::Quality,
                                3 => MenuGroup::Actions,
                                4 => MenuGroup::Audio,
                                5 => MenuGroup::Tools,
                                _ => MenuGroup::More,
                            };
                            let ax = ((packed >> 16) as u16) as i16 as i32;
                            let ay = msg.lParam.0 as i32;
                            state.open_dropdown(group, ax, ay);
                        }
                        2 => state.toggle_fullscreen(hwnd),
                        3 => {
                            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if msg.message == WM_APP_OVERLAY_CMD {
                let cmd_id = msg.wParam.0 as u32;
                let is_toggle = msg.lParam.0 != 0;
                unsafe {
                    if !is_toggle && cmd_id as usize == ID_COMBOS_TOGGLE {
                        state.combos_expanded = !state.combos_expanded;
                        state.sync_dropdown_window();
                    } else if is_toggle {
                        dispatch_viewer_command(&mut state, hwnd, cmd_id, true);
                        state.sync_dropdown_window();
                    } else {
                        state.close_dropdown();
                        dispatch_viewer_command(&mut state, hwnd, cmd_id, false);
                    }
                }
                continue;
            }
            // F11 在消息泵层拦截（不论焦点在主窗口还是子按钮上都生效；
            // 子按钮持有焦点时 WM_KEYDOWN 不会到达主窗口 wndproc，是 F11 失效的
            // 常见成因）：切全屏且不转发给被控端，重复按下（bit30）忽略。
            {
                let vk = (msg.wParam.0 & 0xFFFF) as u16;
                let is_f11_key = vk == 0x7A
                    && (msg.message == WM_KEYDOWN
                        || msg.message == WM_SYSKEYDOWN
                        || msg.message == WM_KEYUP
                        || msg.message == WM_SYSKEYUP);
                if is_f11_key {
                    if (msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN)
                        && (msg.lParam.0 & (1 << 30)) == 0
                    {
                        unsafe {
                            state.toggle_fullscreen(hwnd);
                        }
                    }
                    continue;
                }
            }
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        // 合并后的远端移动只在排空消息后发一次（按钮按下路径仍同步直发）。
        if let Some((mx, my)) = state.pending_move.take() {
            state.send_move_at(mx, my);
        }

        if state.stop.load(Ordering::Relaxed) || state.host_dead.load(Ordering::Relaxed) {
            loop_exit_reason = if state.stop.load(Ordering::Relaxed) {
                "stop_flag"
            } else {
                "host_dead"
            };
            // 先隐藏窗口并退出消息循环，等独立渲染线程安全释放 SwapChain 后再 DestroyWindow，
            // 彻底杜绝 DXGI Present 与 DestroyWindow 互相死锁导致关窗后再也连不上。
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            break 'msg_loop;
        }

        // 每秒更新一次窗口标题、HUD 与面板统计（渲染统计已由 mrd-native-render 异步写入 metrics）。
        if ui_refresh_start.elapsed() >= Duration::from_secs(1) {
            ui_refresh_start = Instant::now();
            let fps = state.metrics.rendered_fps.lock().unwrap().unwrap_or(0);
            let rtt_str = state
                .metrics
                .rtt_ms
                .lock()
                .unwrap()
                .map(|r| format!(" · {r} ms"))
                .unwrap_or_default();
            let ro_tag = if state.can_control() { "" } else { " [只读]" };
            let title = format!(
                "{}{ro_tag} · {fps} FPS{rtt_str} · F11 全屏",
                state.base_title
            );
            let wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let _ = SetWindowTextW(hwnd, PCWSTR(wide.as_ptr()));
                state.sync_overlays();
                state.invalidate_chrome();
                if state.open_menu.is_some() {
                    state.sync_dropdown_window();
                }
            }
        }

        // UI 线程纯事件驱动阻塞等待（由输入、WM_APP_STOP、WM_APP_VIDEO_SIZE 或 250ms 定时器唤醒）。
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::WaitMessage();
        }
    }

    // 退出前显式注销本窗口的键盘钩子槽位（守卫 Drop 也会兜底）。
    state.hook_guard = None;
    state.hdr_probe_tx.take();
    if let Some(handle) = hdr_probe_join.take() {
        let _ = handle.join();
    }

    // 先停止并回收独立渲染线程，确保 SwapChain / D3D11 在 DestroyWindow 前安全释放（限时 2s 防驱动楔死）。
    state.stop.store(true, Ordering::SeqCst);
    state.host_dead.store(true, Ordering::SeqCst);
    queue.close();
    render_shared.ui_hwnd_raw.store(0, Ordering::Release);
    if render_done_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
        let _ = render_thread.join();
    } else {
        crate::log_diag(
            "[rd-viewer] render thread did not finish within 2s, detaching to avoid deadlock",
        );
    }

    // 清理窗口状态指针、定时器、输入释放与会话标志，最后再销毁窗口句柄。
    unsafe {
        let _ = KillTimer(Some(hwnd), TIMER_WATCHDOG_ID);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = DestroyWindow(hwnd);
    }
    if let Some(st) = state.mic_stop.take() {
        st.store(true, Ordering::SeqCst);
    }
    state.release_all();
    if !state.closed_sent {
        let _ = state.ctrl_tx.try_send(ControlMsg::Stop {
            reason: "native_viewer_closed".into(),
        });
    }
    state.metrics.active_windows.fetch_sub(1, Ordering::SeqCst);
    crate::log_diag(&format!(
        "[rd-viewer] native viewer closed cleanly reason={loop_exit_reason} closed_sent={}",
        state.closed_sent
    ));
}

/// 通用自绘按钮（深色主题）：常态深板、悬停/按下提亮、禁用灰字。
/// 文案直接读控件自身文本（WM_GETTEXT），与创建时文案单一来源。
unsafe fn draw_themed_button(dis: &DRAWITEMSTRUCT) {
    let dc = dis.hDC;
    let rc = dis.rcItem;
    let state_bits = dis.itemState.0;
    let fill = if state_bits & ODS_SELECTED.0 != 0 {
        COLORREF(0x00C7_8402) // RGB(2,132,199)
    } else if state_bits & ODS_HOTLIGHT.0 != 0 {
        COLORREF(0x0055_4133) // RGB(51,65,85)
    } else {
        COLORREF(0x003B_291E) // RGB(30,41,59)
    };
    // 圆角按钮（现代化）：RoundRect 填充+描边；聚焦时描边换强调色。
    let brush = CreateSolidBrush(fill);
    let border_color = if state_bits & ODS_FOCUS.0 != 0 {
        COLORREF(0x00F8_BD38) // RGB(56,189,248)
    } else {
        COLORREF(0x0069_5547) // RGB(71,85,105)
    };
    let pen = CreatePen(windows::Win32::Graphics::Gdi::PEN_STYLE(0), 1, border_color);
    let old_brush = SelectObject(dc, HGDIOBJ(brush.0));
    let old_pen = SelectObject(dc, HGDIOBJ(pen.0));
    let _ = RoundRect(dc, rc.left, rc.top, rc.right, rc.bottom, 12, 12);
    let _ = SelectObject(dc, old_pen);
    let _ = SelectObject(dc, old_brush);
    let _ = DeleteObject(HGDIOBJ(brush.0));
    let _ = DeleteObject(HGDIOBJ(pen.0));
    let _ = SetBkMode(dc, TRANSPARENT);
    let text_color = if state_bits & ODS_DISABLED.0 != 0 {
        COLORREF(0x0080_8080)
    } else {
        COLORREF(0x00FF_FFFF)
    };
    let _ = SetTextColor(dc, text_color);
    let font = GetStockObject(DEFAULT_GUI_FONT);
    let old = SelectObject(dc, font);
    let mut buf = [0u16; 128];
    let n = GetWindowTextW(dis.hwndItem, &mut buf);
    let text: Vec<u16> = buf.iter().take(n.max(0) as usize).copied().collect();
    let mut rect = rc;
    if !text.is_empty() {
        let mut t = text.clone();
        let _ = DrawTextW(
            dc,
            &mut t,
            &mut rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    }
    let _ = SelectObject(dc, old);
    // 页签激活态下划线（强调色短条，与网页版 hud-tab.active 的底边高亮同义）。
    let ctl_id = dis.CtlID as usize;
    if (ID_TAB0..ID_TAB0 + 7).contains(&ctl_id) && text.first() == Some(&0x2022) {
        let bar = CreateSolidBrush(COLORREF(0x00F8_BD38));
        let mut br = rc;
        br.left += 10;
        br.right -= 10;
        br.top = rc.bottom - 5;
        br.bottom = rc.bottom - 2;
        let _ = FillRect(dc, &br, bar);
        let _ = DeleteObject(HGDIOBJ(bar.0));
    }
}

/// 视频子窗口过程：SwapChain 的宿主。鼠标/滚轮消息在此翻译为远端输入
/// （坐标即视频区客户区坐标，与视口同系）；键盘焦点统一还给父窗口，
/// 本地光标在视频区隐藏（只看被控端合成的光标，避免双光标误判错位）。
unsafe extern "system" fn video_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let parent = match GetParent(hwnd) {
        Ok(p) => p,
        Err(_) => return DefWindowProcW(hwnd, msg, wparam, lparam),
    };
    // WM_SETFOCUS 只转发焦点到父窗口，无需借用 WindowState（避免与 viewer_wnd_proc 重入产生别名 &mut）。
    if msg == WM_SETFOCUS {
        let _ = SetFocus(Some(parent));
        return LRESULT(0);
    }
    // 鼠标按下会同步调用 SetFocus(Some(parent)) 触发父窗口 WM_KILLFOCUS/WM_SETFOCUS/WM_ACTIVATE，
    // 必须在调用前释放 &mut WindowState，并在返回后重新读取 GWLP_USERDATA，消除别名 UB。
    if matches!(
        msg,
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN
    ) {
        let lp = lparam.0;
        let x = (lp & 0xFFFF) as i16 as i32;
        let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
        if matches!(msg, WM_LBUTTONDOWN | WM_RBUTTONDOWN) {
            let ptr = GetWindowLongPtrW(parent, GWLP_USERDATA) as *mut WindowState;
            if !ptr.is_null() {
                let state = &mut *ptr;
                state.close_dropdown();
            }
        }
        let _ = SetFocus(Some(parent));
        let ptr = GetWindowLongPtrW(parent, GWLP_USERDATA) as *mut WindowState;
        if ptr.is_null() {
            return LRESULT(if msg == WM_XBUTTONDOWN { 1 } else { 0 });
        }
        let state = &mut *ptr;
        if !state.mouse_rel {
            state.pending_move = None;
            state.send_move_at(x, y);
        }
        let button = match msg {
            WM_LBUTTONDOWN => MouseButton::Left,
            WM_RBUTTONDOWN => MouseButton::Right,
            WM_MBUTTONDOWN => MouseButton::Middle,
            _ => {
                let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                if xbtn == 1 {
                    MouseButton::Back
                } else {
                    MouseButton::Forward
                }
            }
        };
        state.send_input(InputEvent::MouseButton { button, down: true });
        return LRESULT(if msg == WM_XBUTTONDOWN { 1 } else { 0 });
    }
    let ptr = GetWindowLongPtrW(parent, GWLP_USERDATA) as *mut WindowState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *ptr;
    let lp = lparam.0;
    let x = (lp & 0xFFFF) as i16 as i32;
    let y = ((lp >> 16) & 0xFFFF) as i16 as i32;

    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            // 首帧到达前绘制深色状态引导页（明确显示连接/等待首帧/断线状态，不再呈现无提示黑屏）；
            // 有帧后 SwapChain 自己呈现，这里只做 BeginPaint 兜底。
            let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
            let dc = BeginPaint(hwnd, &mut ps);
            if !dc.is_invalid() {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let has_frame = state.render_shared.decoded_total.load(Ordering::Relaxed) > 0;
                let bg = if has_frame {
                    COLORREF(0)
                } else {
                    COLORREF(0x002A_170F) // RGB(15, 23, 42) 深石板色
                };
                let brush = CreateSolidBrush(bg);
                let _ = FillRect(dc, &rc, brush);
                let _ = DeleteObject(HGDIOBJ(brush.0));
                if !has_frame {
                    let elapsed = state.opened_at.elapsed().as_secs();
                    let hint = state.metrics.action_hint.lock().unwrap().clone();
                    let status = if state.stop.load(Ordering::Relaxed)
                        || state.host_dead.load(Ordering::Relaxed)
                    {
                        "远端桌面连接已断开\n请关闭窗口后重新发起连接".to_string()
                    } else if elapsed < 3 {
                        "正在连接并加载远端画面，等待首帧…".to_string()
                    } else if elapsed < 10 {
                        format!(
                            "已建立连接，正在等待被控端输出首帧画面（已等待 {elapsed}s）…\n若被控端息屏、锁屏或静止画面，请稍候或轻触鼠标唤醒"
                        )
                    } else {
                        format!(
                            "暂未收到远端画面（已等待 {elapsed}s），正在持续请求关键帧…\n请检查被控端是否锁屏 / 处于安全桌面，或关闭窗口后重试"
                        )
                    };
                    let full_text = if hint.is_empty() {
                        status
                    } else {
                        format!("{status}\n\n{hint}")
                    };
                    let mut wide: Vec<u16> = full_text.encode_utf16().collect();
                    let _ = windows::Win32::Graphics::Gdi::SetBkMode(
                        dc,
                        windows::Win32::Graphics::Gdi::TRANSPARENT,
                    );
                    let _ = windows::Win32::Graphics::Gdi::SetTextColor(
                        dc,
                        COLORREF(0x00F0_E8E2), // 柔和浅灰白
                    );
                    let mut text_rc = rc;
                    let pad = 24;
                    text_rc.left += pad;
                    text_rc.right = (text_rc.right - pad).max(text_rc.left + 1);
                    text_rc.top = (rc.top + rc.bottom) / 2 - 48;
                    text_rc.bottom = (rc.top + rc.bottom) / 2 + 96;
                    let _ = windows::Win32::Graphics::Gdi::DrawTextW(
                        dc,
                        &mut wide,
                        &mut text_rc,
                        windows::Win32::Graphics::Gdi::DT_CENTER
                            | windows::Win32::Graphics::Gdi::DT_WORDBREAK
                            | windows::Win32::Graphics::Gdi::DT_NOPREFIX,
                    );
                }
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            // 仅当物理光标位于远端有效画面区 plan.dst 内时才应用远端硬件光标；
            // 一旦移出有效区（包含顶部/底部/左右黑边、标题栏、浮层菜单），立即恢复系统箭头，
            // 彻底消除顶部黑边隐形死区（问题 #3）。
            let mut pt = POINT::default();
            let in_dst = unsafe {
                GetCursorPos(&mut pt).is_ok()
                    && ScreenToClient(hwnd, &mut pt).as_bool()
                    && pt.x >= state.plan.dst.left
                    && pt.x < state.plan.dst.left + state.plan.dst.width
                    && pt.y >= state.plan.dst.top
                    && pt.y < state.plan.dst.top + state.plan.dst.height
            };
            if !in_dst {
                let arrow = LoadCursorW(None, IDC_ARROW).ok();
                let _ = SetCursor(arrow);
            } else if state.mouse_rel {
                let _ = SetCursor(None);
            } else if let Some(hc) = state.cursor_cache.active {
                // 绝对鼠标模式绝不因 DXGI 瞬时 visible=false 或首帧尚未收到形状而隐藏本地光标，
                // 彻底根治“光标突然消失只能看远端反馈”。
                let _ = SetCursor(Some(hc));
            } else {
                let arrow = LoadCursorW(None, IDC_ARROW).ok();
                let _ = SetCursor(arrow);
            }
            LRESULT(1)
        }
        WM_MOUSEMOVE => {
            // 全屏边缘激活（与网页版逻辑对齐）：触顶立即浮现，离开顶区
            // 延迟 450ms 收起（面板开着或关掉自动隐藏时不收起）。
            state.last_mouse_y = y;
            if state.edge_bar.fullscreen {
                if y <= FS_EDGE_REVEAL_Y {
                    if !state.edge_bar.visible {
                        state.edge_bar.visible = true;
                        state.sync_overlays();
                    }
                    let _ = KillTimer(Some(parent), TIMER_FS_HIDE_ID);
                } else if y > FS_EDGE_HIDE_Y
                    && state.edge_bar.visible
                    && !state.panel_open
                    && !state.fsbar_hover
                    && state.settings.fs_autohide
                {
                    let _ = SetTimer(Some(parent), TIMER_FS_HIDE_ID, 450, None);
                }
            }
            // 相对鼠标模式由 WM_INPUT 消费原生位移，不再发送绝对坐标冲突。
            if !state.mouse_rel {
                // 跨出 plan.dst（例如进入顶部黑边）时立即刷新光标样式为系统箭头，零卡顿滑进标题栏。
                let in_dst = x >= state.plan.dst.left
                    && x < state.plan.dst.left + state.plan.dst.width
                    && y >= state.plan.dst.top
                    && y < state.plan.dst.top + state.plan.dst.height;
                if in_dst {
                    // 只记最新点，泵循环排空消息后合并发送一次。
                    state.pending_move = Some((x, y));
                } else {
                    let arrow = LoadCursorW(None, IDC_ARROW).ok();
                    let _ = SetCursor(arrow);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            state.send_input(InputEvent::MouseButton {
                button: MouseButton::Left,
                down: false,
            });
            LRESULT(0)
        }
        WM_RBUTTONUP => {
            state.send_input(InputEvent::MouseButton {
                button: MouseButton::Right,
                down: false,
            });
            LRESULT(0)
        }
        WM_MBUTTONUP => {
            state.send_input(InputEvent::MouseButton {
                button: MouseButton::Middle,
                down: false,
            });
            LRESULT(0)
        }
        WM_XBUTTONUP => {
            let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
            let button = if xbtn == 1 {
                MouseButton::Back
            } else {
                MouseButton::Forward
            };
            state.send_input(InputEvent::MouseButton {
                button,
                down: false,
            });
            LRESULT(1)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if delta != 0 && delta.abs() < 120 {
                // 高精度触控板/精密滚轮的亚格增量保留为平滑滚动，避免被宿主按整格吞掉。
                state.send_input(InputEvent::WheelSmooth {
                    dx: 0.0,
                    dy: -(delta as f64) * 100.0 / 120.0,
                });
            } else {
                state.send_input(InputEvent::MouseWheel { dx: 0, dy: delta });
            }
            LRESULT(0)
        }
        WM_MOUSEHWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if delta != 0 && delta.abs() < 120 {
                state.send_input(InputEvent::WheelSmooth {
                    dx: (delta as f64) * 100.0 / 120.0,
                    dy: 0.0,
                });
            } else {
                state.send_input(InputEvent::MouseWheel { dx: delta, dy: 0 });
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
/// 发送组合键序列（按下正序、抬起逆序，与网页版 sendCombo 同语义）。
fn send_combo(state: &mut WindowState, codes: &[&str]) {
    if !state.can_control() {
        *state.metrics.action_hint.lock().unwrap() = "当前为仅查看模式，无法发送组合键".into();
        return;
    }
    for c in codes {
        state.send_input(InputEvent::Key {
            code: c.to_string(),
            down: true,
        });
    }
    for c in codes.iter().rev() {
        state.send_input(InputEvent::Key {
            code: c.to_string(),
            down: false,
        });
    }
}

/// 隐私防护控制（模式 + 锁定本地键鼠合成一条，与网页版 sendPrivacyControl 同字段）。
fn send_privacy(state: &mut WindowState) {
    use crate::privacy::PrivacyScreenMode;
    let mode = match state.privacy_mode {
        1 => PrivacyScreenMode::DisplayOff,
        2 => PrivacyScreenMode::Screensaver,
        _ => PrivacyScreenMode::Off,
    };
    let _ = state.ctrl_tx.try_send(ControlMsg::PrivacyControl {
        privacy_screen: state.privacy_mode != 0,
        privacy_mode: Some(mode),
        lock_local_input: state.lock_input,
    });
}

/// Wave 4：把光标限制在查看器窗口客户区，避免相对鼠标移动把光标甩出窗口/跨屏。
unsafe fn clip_cursor_to_client(hwnd: HWND) {
    let mut rc = windows::Win32::Foundation::RECT::default();
    if GetClientRect(hwnd, &mut rc).is_ok() {
        let mut tl = windows::Win32::Foundation::POINT { x: 0, y: 0 };
        let mut br = windows::Win32::Foundation::POINT {
            x: rc.right,
            y: rc.bottom,
        };
        let _ = windows::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut tl);
        let _ = windows::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut br);
        let clip = windows::Win32::Foundation::RECT {
            left: tl.x,
            top: tl.y,
            right: br.x,
            bottom: br.y,
        };
        let _ = ClipCursor(Some(&clip));
    }
}

/// 相对鼠标开关：开时向查看器窗口注册 RawInput 捕获相对位移（WM_INPUT），关时注销。
unsafe fn set_relative_mouse(state: &mut WindowState, hwnd: HWND, on: bool) {
    // P1-12：绝不使用 RIDEV_CAPTUREMOUSE（缺 RIDEV_NOLEGACY 时 Win32 直接拒绝注册，
    // 导致光标隐藏但既无 RawInput 又屏蔽绝对移动，鼠标彻底失灵）。
    let dev = RAWINPUTDEVICE {
        // HID_USAGE_PAGE_GENERIC=0x01、HID_USAGE_GENERIC_MOUSE=0x02（标准常量，字面量避免额外模块依赖）。
        usUsagePage: 0x01,
        usUsage: 0x02,
        dwFlags: if on {
            RAWINPUTDEVICE_FLAGS(0)
        } else {
            RIDEV_REMOVE
        },
        hwndTarget: if on { hwnd } else { HWND::default() },
    };
    let registered =
        RegisterRawInputDevices(&[dev], std::mem::size_of::<RAWINPUTDEVICE>() as u32).is_ok();
    if on && !registered {
        state.mouse_rel = false;
        let _ = ClipCursor(None);
        return;
    }
    state.mouse_rel = on;
    state.raw_mouse_paused = false;
    if on {
        state.suppress_escape_up = false;
        // 把光标限制在查看器窗口客户区，避免相对移动把光标甩出窗口/跨屏。
        clip_cursor_to_client(hwnd);
        let _ = SetCursor(None);
    } else {
        let _ = ClipCursor(None);
        let arrow = LoadCursorW(None, IDC_ARROW).ok();
        let _ = SetCursor(arrow);
    }
    state.sync_ime_mode(hwnd);
}

/// 文件上传后台线程：读文件 → 等 Host 续传回执 → 分块发送 → SHA-256 收尾。
/// 在独立线程跑，避免文件 IO 与 base64 编码堵住查看器消息泵。
fn spawn_upload(
    ctrl_tx: Sender<ControlMsg>,
    metrics: Arc<NativeViewerMetrics>,
    path: std::path::PathBuf,
) {
    std::thread::spawn(move || {
        use base64::Engine;
        use sha2::Digest;
        use std::io::Read as _;
        static UPLOAD_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let hint = |m: String| {
            *metrics.action_hint.lock().unwrap() = m;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into());
        // 流式上传：先看元数据大小，绝不把整文件读进内存（512 MiB 上限防 OOM）。
        let meta = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            _ => {
                hint(format!("读取文件失败：{name}"));
                return;
            }
        };
        let total = meta.len();
        if total > crate::file_transfer::MAX_FILE_BYTES {
            hint(format!("文件过大（上限 512 MiB）：{name}"));
            return;
        }
        let Ok(mut file) = std::fs::File::open(&path) else {
            hint(format!("读取文件失败：{name}"));
            return;
        };
        let tid = format!(
            "up-{}-{}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            UPLOAD_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            name.len()
        );
        hint(format!("正在上传 {name} …"));
        if ctrl_tx
            .blocking_send(ControlMsg::FileUploadBegin {
                transfer_id: tid.clone(),
                name: name.clone(),
                total_bytes: total,
                resume: true,
            })
            .is_err()
        {
            hint(format!("上传通道已关闭：{name}"));
            return;
        }
        // 等 Host 续传回执（accepted_offset）；5 秒没等到就当 0 偏移从头传。
        let mut offset: u64 = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Some(off) = metrics.upload_ack.lock().unwrap().remove(&tid) {
                offset = off.min(total);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; 48 * 1024];
        let mut read_pos: u64 = 0;
        let mut send_pos: u64 = offset;
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    hint(format!("读取文件失败：{name}（{e}）"));
                    return;
                }
            };
            hasher.update(&buf[..n]);
            let chunk_start = if read_pos + n as u64 <= send_pos {
                read_pos += n as u64;
                continue;
            } else if send_pos > read_pos {
                (send_pos - read_pos) as usize
            } else {
                0
            };
            let chunk = &buf[chunk_start..n];
            if !chunk.is_empty() {
                let msg = ControlMsg::FileUploadChunk {
                    transfer_id: tid.clone(),
                    offset: send_pos,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(chunk),
                };
                if ctrl_tx.blocking_send(msg).is_err() {
                    hint(format!("上传通道已关闭：{name}"));
                    return;
                }
                send_pos += chunk.len() as u64;
            }
            read_pos += n as u64;
        }
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let _ = ctrl_tx.blocking_send(ControlMsg::FileUploadFinish {
            transfer_id: tid,
            sha256: Some(hex),
        });
    });
}

/// 选择上传文件（单选；多选与拖拽为网页版体验，原生用系统文件对话框单文件上传）。
unsafe fn pick_upload_file(owner: HWND) -> Option<std::path::PathBuf> {
    let mut buf = vec![0u16; 4096];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFile: windows::core::PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as u32,
        ..Default::default()
    };
    if GetOpenFileNameW(&mut ofn).as_bool() {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(std::path::PathBuf::from(String::from_utf16_lossy(
            &buf[..end],
        )))
    } else {
        None
    }
}

/// 查看器统一命令分发（标题栏按钮、全屏边缘条、控制中心面板、触控条共用同一套动作，
/// 避免各写一遍后漂移）。from_panel=true 表示命令来自面板内控件：
/// 这类命令不把焦点抢回查看器（编辑框打字/滑杆拖动需要焦点留在面板）。
unsafe fn dispatch_viewer_command(
    state: &mut WindowState,
    hwnd: HWND,
    cmd_id: u32,
    from_panel: bool,
) {
    let cmd = cmd_id as usize;
    let focus_main = |hwnd: HWND| {
        if !from_panel {
            let _ = SetFocus(Some(hwnd));
        }
    };
    // ── 窗口与会话基础动作 ──
    if cmd == ID_BTN_EXIT_FS {
        if state.edge_bar.fullscreen {
            state.toggle_fullscreen(hwnd);
        }
        focus_main(hwnd);
        return;
    }
    if cmd == ID_BTN_CLOSE_FS || cmd == ID_BTN_TOP_DISCONNECT || cmd == ID_BTN_WIN_CLOSE {
        let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        return;
    }
    if cmd == ID_BTN_FLOAT_FS || cmd == ID_BTN_TOP_FS {
        state.toggle_fullscreen(hwnd);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_BTN_TOP_CC || cmd == ID_BTN_FS_CC {
        state.panel_open = !state.panel_open;
        if state.panel_open {
            state.sync_panel_visibility();
            state.refresh_panel(true);
            if let Some(p) = state.panel_hwnd {
                let _ = SetFocus(Some(p));
            }
        } else {
            focus_main(hwnd);
        }
        state.sync_overlays();
        return;
    }
    if cmd == ID_PANEL_CLOSE {
        state.panel_open = false;
        state.sync_overlays();
        focus_main(hwnd);
        return;
    }
    if (ID_TAB0..ID_TAB0 + 7).contains(&cmd) {
        state.panel_tab = (cmd - ID_TAB0) as u32;
        state.sync_panel_visibility();
        state.refresh_panel(false);
        return;
    }
    if cmd == ID_BTN_PANEL_KEYFRAME {
        let _ = state.ctrl_tx.try_send(ControlMsg::RequestKeyframe);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_BTN_PANEL_RELEASE {
        if let Some(st) = state.mic_stop.take() {
            st.store(true, Ordering::SeqCst);
        }
        if state.mic_en {
            state.mic_en = false;
            let _ = state.ctrl_tx.try_send(ControlMsg::MicControl {
                enabled: false,
                output_device: None,
            });
        }
        state.release_all();
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_BTN_WIN_MIN {
        let _ = ShowWindow(hwnd, SW_MINIMIZE);
        return;
    }
    if cmd == ID_BTN_WIN_MAX {
        if IsZoomed(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_MAXIMIZE);
        }
        focus_main(hwnd);
        return;
    }
    // ── 显示页 ──
    if (ID_BTN_PANEL_DISPLAY0..ID_BTN_PANEL_DISPLAY0 + MAX_PANEL_DISPLAYS).contains(&cmd) {
        let i = cmd - ID_BTN_PANEL_DISPLAY0;
        let target = state.metrics.displays.lock().unwrap().get(i).map(|d| d.0);
        if let Some(index) = target {
            let _ = state.ctrl_tx.try_send(ControlMsg::SwitchDisplay { index });
        }
        focus_main(hwnd);
        return;
    }
    if cmd == ID_PANEL_FOLLOW_LOCAL || cmd == ID_PANEL_FOLLOW_REMOTE {
        let is_local = cmd == ID_PANEL_FOLLOW_LOCAL;
        let mut dims = if is_local {
            let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(mon, &mut mi).as_bool() {
                Some((
                    (mi.rcMonitor.right - mi.rcMonitor.left) as u32,
                    (mi.rcMonitor.bottom - mi.rcMonitor.top) as u32,
                ))
            } else {
                None
            }
        } else {
            let displays = state.metrics.displays.lock().unwrap().clone();
            let active = state.metrics.active_display.lock().unwrap().unwrap_or(0);
            displays
                .iter()
                .find(|d| d.0 == active)
                .or_else(|| displays.first())
                .map(|d| (d.1, d.2))
        };
        // 被控端尚未上报显示器列表时，退回当前收到的视频画面尺寸，避免点了没反应。
        if dims.is_none() && state.video_w > 0 && state.video_h > 0 {
            dims = Some((state.video_w, state.video_h));
        }
        if let Some((w, h)) = dims {
            let even = |v: u32| (v.max(320) & !1).min(3840);
            let (w, h) = (even(w), even(h).min(2160));
            let mode = if is_local { "local" } else { "remote" };
            let sent = state
                .ctrl_tx
                .try_send(ControlMsg::UpdateStreamConfig {
                    preset: None,
                    max_width: Some(w),
                    max_height: Some(h),
                    max_fps: None,
                    bitrate_bps: None,
                    abr_enabled: None,
                    encoder_preference: None,
                    pixel_format: None,
                })
                .is_ok();
            crate::log_diag(&format!(
                "[rd-viewer] resolution mode={mode} target={w}x{h} sent={sent}"
            ));
            if sent {
                *state.metrics.resolution_mode.lock().unwrap() = Some(mode.to_string());
            }
        }
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_SCALE0..ID_SCALE0 + 4).contains(&cmd) {
        state.settings.scale_mode = (cmd - ID_SCALE0) as u8;
        state.update_viewport();
        save_viewer_settings(&state.settings);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_ZOOMQ0..ID_ZOOMQ0 + PANEL_ZOOM_QUICK.len()).contains(&cmd) {
        state.settings.zoom_percent = PANEL_ZOOM_QUICK[cmd - ID_ZOOMQ0];
        state.update_viewport();
        save_viewer_settings(&state.settings);
        state.refresh_panel(true);
        focus_main(hwnd);
        return;
    }
    // ── 画质页 ──
    if (ID_RES0..ID_RES0 + PANEL_RESOLUTIONS.len()).contains(&cmd) {
        let (key, _, mw, mh) = PANEL_RESOLUTIONS[cmd - ID_RES0];
        let cur_fps = state.metrics.target_fps.lock().unwrap().unwrap_or(60);
        let eff_fps = if key == "4k" && cur_fps > 90 {
            90
        } else {
            cur_fps
        };
        let preset_name = if matches!(eff_fps, 30 | 60 | 90 | 120 | 144) {
            Some(format!("{key}{eff_fps}"))
        } else {
            None
        };
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: preset_name,
            max_width: Some(mw),
            max_height: Some(mh),
            max_fps: Some(eff_fps),
            bitrate_bps: None,
            abr_enabled: None,
            encoder_preference: None,
            pixel_format: None,
        });
        // 选择固定分辨率档位即退出「跟随本机/被控端」模式。
        *state.metrics.resolution_mode.lock().unwrap() = None;
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_PANEL_PRESET0..ID_PANEL_PRESET0 + PANEL_PRESETS.len()).contains(&cmd) {
        let name = PANEL_PRESETS[cmd - ID_PANEL_PRESET0];
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: Some(name.to_string()),
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: None,
            abr_enabled: None,
            encoder_preference: None,
            pixel_format: None,
        });
        *state.metrics.resolution_mode.lock().unwrap() = None;
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_FPS0..ID_FPS0 + PANEL_FPS_VALUES.len()).contains(&cmd) {
        let v = PANEL_FPS_VALUES[cmd - ID_FPS0];
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: Some(v),
            bitrate_bps: None,
            abr_enabled: None,
            encoder_preference: None,
            pixel_format: None,
        });
        focus_main(hwnd);
        return;
    }
    if (ID_BRQ0..ID_BRQ0 + PANEL_BITRATE_QUICK.len()).contains(&cmd) {
        let kbps = PANEL_BITRATE_QUICK[cmd - ID_BRQ0];
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: Some(kbps * 1000),
            abr_enabled: None,
            encoder_preference: None,
            pixel_format: None,
        });
        focus_main(hwnd);
        return;
    }
    if cmd == ID_ABR {
        state.abr_enabled = !state.abr_enabled;
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: None,
            abr_enabled: Some(state.abr_enabled),
            encoder_preference: None,
            pixel_format: None,
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_ENC0..ID_ENC0 + 3).contains(&cmd) {
        let pref = ["auto", "hardware", "software"][cmd - ID_ENC0];
        state.encoder_pref = pref.to_string();
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: None,
            abr_enabled: None,
            encoder_preference: Some(pref.to_string()),
            pixel_format: None,
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_CHROMA444 {
        if !state.yuv444_decode_supported || state.codec != crate::video::VideoCodec::Hevc {
            return;
        }
        let currently_444 = state
            .metrics
            .pixel_format
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("yuv444"));
        state.chroma444 = !currently_444;
        // 保持 ABR 开启，避免公网直连下 4:4:4 滚动文字锁死码率导致拥塞；
        // 开启时仅将目标码率下限抬高至 16 Mbps（或保留当前更高值）。
        state.abr_enabled = true;
        let (bitrate, fmt) = if state.chroma444 {
            let cur_bps = state
                .metrics
                .bitrate_bps
                .lock()
                .unwrap()
                .unwrap_or(16_000_000);
            (Some(cur_bps.max(16_000_000)), "yuv444")
        } else {
            (None, "nv12")
        };
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: bitrate,
            abr_enabled: Some(true),
            encoder_preference: None,
            pixel_format: Some(fmt.to_string()),
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_HDR10 {
        let is_hevc = state.codec == crate::video::VideoCodec::Hevc;
        let win_hdr = state.render_shared.local_hdr.lock().unwrap().is_hdr;
        let p010_supported = state.p010_decode_supported;
        let stream_hdr_on = state.metrics.stream_hdr_active.load(Ordering::Acquire);
        let remote_hdr = state.metrics.remote_display_hdr.load(Ordering::Acquire) || stream_hdr_on;
        if !is_hevc || !win_hdr || !p010_supported || !remote_hdr {
            return;
        }
        state.hdr10 = !stream_hdr_on;
        state.abr_enabled = true;
        let fmt = if state.hdr10 { "p010" } else { "nv12" };
        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
            preset: None,
            max_width: None,
            max_height: None,
            max_fps: None,
            bitrate_bps: None,
            abr_enabled: Some(true),
            encoder_preference: None,
            pixel_format: Some(fmt.to_string()),
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    // ── 操作页 ──
    if cmd == ID_MM_ABS {
        set_relative_mouse(state, hwnd, false);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_MM_REL {
        set_relative_mouse(state, hwnd, true);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_COMBO0..ID_COMBO0 + BUILTIN_COMBOS.len()).contains(&cmd) {
        let codes = BUILTIN_COMBOS[cmd - ID_COMBO0].1;
        send_combo(state, codes);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_REC_COMBO {
        state.recording_combo = !state.recording_combo;
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_CUSTOM_COMBO0..ID_CUSTOM_COMBO0 + 6).contains(&cmd) {
        let i = cmd - ID_CUSTOM_COMBO0;
        if let Some((_, codes)) = state.settings.custom_combos.get(i).cloned() {
            let refs: Vec<&str> = codes.iter().map(|s| s.as_str()).collect();
            send_combo(state, &refs);
        }
        focus_main(hwnd);
        return;
    }
    if (ID_PRIV0..ID_PRIV0 + 3).contains(&cmd) {
        state.privacy_mode = (cmd - ID_PRIV0) as u8;
        send_privacy(state);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_CAPTURE_HOTKEYS {
        state.settings.capture_hotkeys = !state.settings.capture_hotkeys;
        save_viewer_settings(&state.settings);
        if let Some(g) = &state.hook_guard {
            g.set_capture(state.settings.capture_hotkeys && state.can_control());
        }
        *state.metrics.action_hint.lock().unwrap() = if state.settings.capture_hotkeys {
            "快捷键已锁定在被控端（Win / Alt+Tab 等仅在被控端生效）".into()
        } else {
            "快捷键已锁定在主控端（Win / Alt+Tab 等仅在主控端生效）".into()
        };
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_IME_MODE {
        state.settings.remote_ime = !state.settings.remote_ime;
        save_viewer_settings(&state.settings);
        state.sync_ime_mode(hwnd);
        *state.metrics.action_hint.lock().unwrap() = if state.mouse_rel {
            if state.settings.remote_ime {
                "已记住「被控端输入法」（当前相对鼠标模式已自动透传）".into()
            } else {
                "已记住「主控端输入法」（退出相对鼠标模式后恢复）".into()
            }
        } else if state.settings.remote_ime {
            "已切换为被控端输入法（已暂停本地 IME，直接透传原始键码）".into()
        } else {
            "已切换为主控端输入法（使用本地 IME 拼词并转发文本）".into()
        };
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_LOCK_INPUT {
        state.lock_input = !state.lock_input;
        send_privacy(state);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_POWER0..ID_POWER0 + 4).contains(&cmd) {
        use crate::session::SystemActionKind;
        let (label, action) = match cmd - ID_POWER0 {
            0 => ("锁屏", SystemActionKind::Lock),
            1 => ("注销", SystemActionKind::Logoff),
            2 => ("重启 (5s)", SystemActionKind::Restart),
            _ => ("关机 (5s)", SystemActionKind::Shutdown),
        };
        let text: Vec<u16> = format!("确认向被控端发送「{label}」指令吗？")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cap: Vec<u16> = "MobiHop 远程桌面"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let r = MessageBoxW(
            Some(hwnd),
            PCWSTR(text.as_ptr()),
            PCWSTR(cap.as_ptr()),
            MB_YESNO,
        );
        if r.0 == 6 {
            let _ = state.ctrl_tx.try_send(ControlMsg::SystemAction { action });
        }
        focus_main(hwnd);
        return;
    }
    // ── 声音页 ──
    if cmd == ID_AUDIO_EN {
        state.audio_en = !state.audio_en;
        let _ = state.ctrl_tx.try_send(ControlMsg::AudioControl {
            enabled: state.audio_en,
            mute_host: state.host_mute,
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_LOCAL_MUTE {
        state.local_mute = !state.local_mute;
        state.metrics.audio_control.set_muted(state.local_mute);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_HOST_MUTE {
        state.host_mute = !state.host_mute;
        let _ = state.ctrl_tx.try_send(ControlMsg::AudioControl {
            enabled: state.audio_en,
            mute_host: state.host_mute,
        });
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_MIC_TOGGLE {
        if !state.can_control() {
            return;
        }
        state.mic_en = !state.mic_en;
        if let Some(st) = state.mic_stop.take() {
            st.store(true, Ordering::SeqCst);
        }
        let _ = state.ctrl_tx.try_send(ControlMsg::MicControl {
            enabled: state.mic_en,
            output_device: None,
        });
        if state.mic_en {
            let stop_m = Arc::new(AtomicBool::new(false));
            // Wave 4：麦克风采集直接产出 PCM16，发送线程按 Host 能力直编 Opus 或兼容 IMA-ADPCM。
            let (tx_m, mut rx_m) = tokio::sync::mpsc::channel::<crate::audio::AudioPacket>(16);
            let host_opus = state.host_opus_audio;
            match crate::win::audio::spawn_mic_capture(stop_m.clone(), tx_m) {
                Ok(_) => {
                    state.mic_stop = Some(stop_m.clone());
                    let ctrl_tx_m = state.ctrl_tx.clone();
                    let session_stop = state.stop.clone();
                    std::thread::spawn(move || {
                        use base64::Engine as _;
                        let mut seq = 1u32;
                        let mut opus = if host_opus {
                            crate::audio::OpusStreamEncoder::new(
                                crate::audio::AUDIO_SAMPLE_RATE,
                                2,
                                None,
                            )
                            .ok()
                        } else {
                            None
                        };
                        while !stop_m.load(Ordering::Relaxed)
                            && !session_stop.load(Ordering::Relaxed)
                        {
                            match rx_m.blocking_recv() {
                                Some(pkt) => {
                                    let (payload, codec): (Vec<u8>, &'static str) = match pkt {
                                        crate::audio::AudioPacket::Pcm16(pcm) => {
                                            match opus.as_mut() {
                                                Some(enc) => match enc.encode_pcm16(&pcm) {
                                                    Ok(out) => (out, "opus"),
                                                    Err(_) => (
                                                        crate::audio::encode_stereo_ima_adpcm(&pcm),
                                                        "ima_adpcm",
                                                    ),
                                                },
                                                None => (
                                                    crate::audio::encode_stereo_ima_adpcm(&pcm),
                                                    "ima_adpcm",
                                                ),
                                            }
                                        }
                                        crate::audio::AudioPacket::Opus(data) => (data, "opus"),
                                        crate::audio::AudioPacket::ImaAdpcm(data) => {
                                            (data, "ima_adpcm")
                                        }
                                    };
                                    let _ = ctrl_tx_m.try_send(ControlMsg::MicFrame {
                                        seq,
                                        sample_rate: crate::audio::AUDIO_SAMPLE_RATE,
                                        channels: 2,
                                        codec: codec.to_string(),
                                        data_b64: base64::engine::general_purpose::STANDARD
                                            .encode(&payload),
                                    });
                                    seq = seq.wrapping_add(1);
                                }
                                None => break,
                            }
                        }
                    });
                }
                Err(e) => {
                    state.mic_en = false;
                    *state.metrics.mic_state_text.lock().unwrap() = format!("麦克风不可用：{e}");
                    let _ = state.ctrl_tx.try_send(ControlMsg::MicControl {
                        enabled: false,
                        output_device: None,
                    });
                }
            }
        }
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    // ── 外设页 ──
    if (ID_KEYMAP0..ID_KEYMAP0 + 3).contains(&cmd) {
        state.settings.keymap = (cmd - ID_KEYMAP0) as u8;
        save_viewer_settings(&state.settings);
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_TOUCHBAR {
        state.touchbar_on = !state.touchbar_on;
        state.sync_overlays();
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_TOUCH0..ID_TOUCH0 + TOUCH_BAR_KEYS.len()).contains(&cmd) {
        let (_, code, is_mod) = TOUCH_BAR_KEYS[cmd - ID_TOUCH0];
        if !state.can_control() {
            *state.metrics.action_hint.lock().unwrap() = "当前为仅查看模式".into();
            return;
        }
        if is_mod {
            if state.touch_latched.iter().any(|c| c == code) {
                state.touch_latched.retain(|c| c != code);
                state.send_input(InputEvent::Key {
                    code: code.to_string(),
                    down: false,
                });
            } else {
                state.touch_latched.push(code.to_string());
                state.send_input(InputEvent::Key {
                    code: code.to_string(),
                    down: true,
                });
            }
        } else {
            state.send_input(InputEvent::Key {
                code: code.to_string(),
                down: true,
            });
            state.send_input(InputEvent::Key {
                code: code.to_string(),
                down: false,
            });
            for m in std::mem::take(&mut state.touch_latched) {
                state.send_input(InputEvent::Key {
                    code: m,
                    down: false,
                });
            }
        }
        return;
    }
    // ── 工具页 ──
    if cmd == ID_SCREENSHOT {
        state
            .render_shared
            .screenshot_requested
            .store(true, Ordering::Release);
        *state.metrics.action_hint.lock().unwrap() = "正在截取画面…".into();
        focus_main(hwnd);
        return;
    }
    if cmd == ID_CLIP_PULL {
        let _ = state.ctrl_tx.try_send(ControlMsg::ClipboardRequest);
        state
            .metrics
            .clipboard_pull_seq
            .fetch_add(1, Ordering::Release);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_CLIP_PUSH {
        let mut text = String::new();
        if let Some(edit) = state.clip_edit {
            let mut buf = [0u16; 4096];
            let n = GetWindowTextW(edit, &mut buf).max(0) as usize;
            text = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
        }
        if !text.is_empty() && text.len() <= 128 * 1024 {
            let _ = state.ctrl_tx.try_send(ControlMsg::ClipboardSync {
                text,
                sha256: String::new(),
            });
            *state.metrics.action_hint.lock().unwrap() = "已推送文本框内容到远端剪贴板".into();
        } else {
            // 文本框为空时主动重扫并推送本机系统剪贴板（文本 + 文件/文件夹/图片）。
            if let Ok(sys_text) = crate::clipboard::read_system_text() {
                if !sys_text.is_empty() && sys_text.len() <= 128 * 1024 {
                    let sha256 = crate::clipboard::text_sha256(&sys_text);
                    let _ = state.ctrl_tx.try_send(ControlMsg::ClipboardSync {
                        text: sys_text,
                        sha256,
                    });
                }
            }
            state
                .metrics
                .clipboard_push_seq
                .fetch_add(1, Ordering::Release);
            *state.metrics.action_hint.lock().unwrap() = "正在推送本机剪贴板到远端…".into();
        }
        focus_main(hwnd);
        return;
    }
    if cmd == ID_FILE_UPLOAD {
        if let Some(path) = pick_upload_file(hwnd) {
            spawn_upload(state.ctrl_tx.clone(), state.metrics.clone(), path);
        }
        focus_main(hwnd);
        return;
    }
    if cmd == ID_FILE_LIST {
        let _ = state.ctrl_tx.try_send(ControlMsg::FileListRequest);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_SHARED_REFRESH {
        match state.ctrl_tx.try_send(ControlMsg::SharedDirListRequest) {
            Ok(()) => {
                *state.metrics.action_hint.lock().unwrap() = "正在加载受控共享目录…".into();
            }
            Err(e) => {
                *state.metrics.action_hint.lock().unwrap() = format!("无法请求受控共享目录：{e}");
            }
        }
        focus_main(hwnd);
        return;
    }
    if (ID_SHARED_FILE0..ID_SHARED_FILE0 + MAX_SHARED_MENU_FILES).contains(&cmd) {
        let idx = cmd - ID_SHARED_FILE0;
        let target = {
            let dirs = state.metrics.shared_dirs.lock().unwrap();
            dirs.iter()
                .flat_map(|d| {
                    d.entries
                        .iter()
                        .filter(|e| !e.is_dir)
                        .map(move |e| (d.id.clone(), e.rel_path.clone(), e.size))
                })
                .nth(idx)
        };
        if let Some((dir_id, rel_path, size)) = target {
            if size > crate::shared_dirs::MAX_SHARED_FILE_BYTES {
                *state.metrics.action_hint.lock().unwrap() =
                    format!("共享目录文件过大，已拒绝：{rel_path}");
            } else {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let tid = format!("sd-{now_ms}-{idx}");
                {
                    let mut pending = state.metrics.shared_dir_download_requests.lock().unwrap();
                    if pending.len() >= 8 {
                        pending.remove(0);
                    }
                    pending.push((tid.clone(), rel_path.clone()));
                }
                match state
                    .ctrl_tx
                    .try_send(ControlMsg::SharedDirDownloadRequest {
                        transfer_id: tid.clone(),
                        dir_id,
                        rel_path: rel_path.clone(),
                    }) {
                    Ok(()) => {
                        *state.metrics.action_hint.lock().unwrap() =
                            format!("开始下载共享目录文件：{rel_path}");
                    }
                    Err(e) => {
                        state
                            .metrics
                            .shared_dir_download_requests
                            .lock()
                            .unwrap()
                            .retain(|(t, _)| t != &tid);
                        *state.metrics.action_hint.lock().unwrap() =
                            format!("请求下载共享目录文件失败：{e}");
                    }
                }
            }
        }
        focus_main(hwnd);
        return;
    }
    if cmd == ID_FILE_DOWNLOAD {
        if let Some(lb) = state.file_listbox {
            let sel = SendMessageW(lb, 0x0188, Some(WPARAM(0)), Some(LPARAM(0))).0 as i32;
            let entries = state.metrics.file_list.lock().unwrap().1.clone();
            if sel >= 0 {
                if let Some((name, _)) = entries.get(sel as usize) {
                    let tid = format!(
                        "dl-{}-{}",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis())
                            .unwrap_or(0),
                        name.len()
                    );
                    let _ = state.ctrl_tx.try_send(ControlMsg::FileDownloadRequest {
                        transfer_id: tid.clone(),
                        name: name.clone(),
                    });
                    let mut pending = state.metrics.download_requests.lock().unwrap();
                    if pending.len() >= 8 {
                        pending.remove(0);
                    }
                    pending.push((tid, name.clone()));
                }
            }
        }
        focus_main(hwnd);
        return;
    }
    // ── 更多页 ──
    if cmd == ID_MENU_HUD {
        state.settings.hud_visible = !state.settings.hud_visible;
        state.hud_visible = state.settings.hud_visible;
        save_viewer_settings(&state.settings);
        state.sync_overlays();
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if (ID_HUD_POS0..ID_HUD_POS0 + 4).contains(&cmd) {
        state.settings.hud_pos = (cmd - ID_HUD_POS0) as u8;
        save_viewer_settings(&state.settings);
        state.sync_overlays();
        state.refresh_panel(false);
        focus_main(hwnd);
        return;
    }
    if cmd == ID_HUD_DETAIL {
        state.settings.hud_detailed = !state.settings.hud_detailed;
        save_viewer_settings(&state.settings);
        state.sync_overlays();
        state.sync_dropdown_window();
        focus_main(hwnd);
        return;
    }
    if cmd == ID_FS_AUTOHIDE {
        state.settings.fs_autohide = !state.settings.fs_autohide;
        save_viewer_settings(&state.settings);
        state.sync_dropdown_window();
        focus_main(hwnd);
    }
}

unsafe extern "system" fn viewer_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *ptr;

    match msg {
        WM_SIZE => {
            let w = (lparam.0 & 0xFFFF) as u32;
            let h = ((lparam.0 >> 16) & 0xFFFF) as u32;
            if w > 0 && h > 0 {
                state.client_w = w;
                state.client_h = h;
                state.update_viewport();
            }
            state.sync_video_area();
            state.sync_title_bar();
            state.sync_overlays();
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let mmi = lparam.0 as *mut MINMAXINFO;
            if !mmi.is_null() {
                (*mmi).ptMinTrackSize.x = 640;
                (*mmi).ptMinTrackSize.y = 400;
            }
            LRESULT(0)
        }
        WM_DROPFILES => {
            // 支持直接拖拽本地文件到查看器窗口上传至被控端收件箱。
            let hdrop = HDROP(wparam.0 as *mut core::ffi::c_void);
            if state.can_control() {
                let count = DragQueryFileW(hdrop, u32::MAX, None);
                for i in 0..count.min(8) {
                    let len = DragQueryFileW(hdrop, i, None);
                    if len > 0 {
                        let mut buf = vec![0u16; len as usize + 1];
                        let got = DragQueryFileW(hdrop, i, Some(&mut buf));
                        if got > 0 {
                            let path = std::path::PathBuf::from(String::from_utf16_lossy(
                                &buf[..got as usize],
                            ));
                            if path.is_file() {
                                spawn_upload(state.ctrl_tx.clone(), state.metrics.clone(), path);
                            }
                        }
                    }
                }
            }
            DragFinish(hdrop);
            LRESULT(0)
        }
        WM_DRAWITEM => {
            let dis = lparam.0 as *const DRAWITEMSTRUCT;
            if !dis.is_null() {
                draw_themed_button(&*dis);
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOVE => {
            // 拖动窗口时同步弹出窗位置（HUD/浮钮/面板跟随查看器，不得溢出窗外——
            // 真机反馈 HUD 滞留在原屏幕位置）。sync_overlays 只在位置变化时
            // SetWindowPos 已显示的窗体，拖动期成本可忽略。
            // 跨显示器拖动可能切换 HDR 状态，只排队后台探测，不在 UI/渲染热路径枚举 DXGI。
            if let Some(tx) = &state.hdr_probe_tx {
                let _ = tx.try_send(());
            }
            state.sync_overlays();
            LRESULT(0)
        }
        WM_DISPLAYCHANGE => {
            if let Some(tx) = &state.hdr_probe_tx {
                let _ = tx.try_send(());
            }
            state.sync_overlays();
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            // 状态标签：深底白字（默认静态文本是黑字，配深色标题栏不可见）。
            let dc = HDC(wparam.0 as *mut core::ffi::c_void);
            let _ = SetBkMode(dc, TRANSPARENT);
            let _ = SetTextColor(dc, COLORREF(0x00F0_E8E2));
            LRESULT(title_bg_brush().0 as isize)
        }
        WM_DPICHANGED => {
            // P1-18：跨缩放屏拖动后同步面板缩放、工具栏高度与 D2D DPI，避免菜单命中错位。
            let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as f32;
            if new_dpi >= 96.0 {
                let scale = (new_dpi / 96.0).clamp(1.0, 2.5);
                state.panel_scale = scale;
                state.toolbar_h_px =
                    (TOOLBAR_HEIGHT_DIP * scale).round().max(TOP_BAR_H as f32) as i32;
            }
            let suggested = lparam.0 as *const RECT;
            if !suggested.is_null() {
                let r = *suggested;
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                let mut cr = RECT::default();
                if GetClientRect(hwnd, &mut cr).is_ok() {
                    state.client_w = (cr.right - cr.left).max(0) as u32;
                    state.client_h = (cr.bottom - cr.top).max(0) as u32;
                    state.update_viewport();
                }
            }
            state.sync_video_area();
            state.sync_title_bar();
            state.sync_overlays();
            state.sync_dropdown_window();
            state.invalidate_chrome();
            LRESULT(0)
        }
        // 视频区鼠标（移动/按键）全部由视频子窗口处理（坐标系=视频区）。
        // 父窗口能收到的只剩标题栏拖动区与边框缩放区：绝不能转发到被控端，
        // 否则拖动窗口/缩放边框会变成远端点击。滚轮在标题栏悬停时仍转发
        // （焦点在父窗口时滚轮消息归父窗口）。
        WM_MOUSEMOVE => {
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let prev_vis = state.edge_bar.visible;
            let next_vis = state.edge_bar.on_mouse_y(y);
            if next_vis != prev_vis {
                state.sync_overlays();
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP => LRESULT(0),
        WM_XBUTTONDOWN | WM_XBUTTONUP => LRESULT(1),
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if delta != 0 && delta.abs() < 120 {
                // 高精度触控板/精密滚轮的亚格增量保留为平滑滚动，避免被宿主按整格吞掉。
                state.send_input(InputEvent::WheelSmooth {
                    dx: 0.0,
                    dy: -(delta as f64) * 100.0 / 120.0,
                });
            } else {
                state.send_input(InputEvent::MouseWheel { dx: 0, dy: delta });
            }
            LRESULT(0)
        }
        WM_MOUSEHWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if delta != 0 && delta.abs() < 120 {
                state.send_input(InputEvent::WheelSmooth {
                    dx: (delta as f64) * 100.0 / 120.0,
                    dy: 0.0,
                });
            } else {
                state.send_input(InputEvent::MouseWheel { dx: delta, dy: 0 });
            }
            LRESULT(0)
        }
        WM_CHAR => {
            if !state.recording_combo && !state.effective_remote_ime() {
                let unit = (wparam.0 & 0xFFFF) as u16;
                if let Some(text) = decode_ime_utf16_unit(unit, &mut state.ime_high_surrogate) {
                    state.send_input(InputEvent::Text { text });
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            let vk = (wparam.0 & 0xFFFF) as u16;
            // 输入法拼写期占位键码（VK_PROCESSKEY）：交由 DefWindowProcW/IME 完成上屏并产生 WM_CHAR。
            if vk == VK_PROCESSKEY {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let scan_code = ((lparam.0 >> 16) & 0xFF) as u16;
            let extended = ((lparam.0 >> 24) & 1) != 0;
            // P1-12：相对鼠标（游戏）模式按 Esc 立即退出并恢复绝对鼠标与本地光标。
            if state.mouse_rel && msg == WM_KEYDOWN && vk == 0x1B {
                set_relative_mouse(state, hwnd, false);
                // Wave 4：本次 Esc 按下被本地消费，配对 keyup 也必须吞掉，避免泄漏到远端。
                state.suppress_escape_up = true;
                state.refresh_panel(false);
                return LRESULT(0);
            }
            if vk == 0x1B && state.suppress_escape_up {
                // 吞掉配对的 WM_KEYUP 以及按住 Esc 的自动重复 keydown，避免泄漏到远端。
                if msg == WM_KEYUP {
                    state.suppress_escape_up = false;
                }
                return LRESULT(0);
            }
            // 自定义组合键录制：吞掉本次按键，合成 修饰键 + 主键 保存（与网页版同语义）。
            if state.recording_combo {
                const MOD_VKS: [u16; 5] = [0x10, 0x11, 0x12, 0x5B, 0x5C];
                if msg == WM_KEYDOWN && !MOD_VKS.contains(&vk) {
                    if let Some(code) = win_key_to_dom_code(vk, scan_code, extended) {
                        let mut codes: Vec<String> = Vec::new();
                        if unsafe { GetAsyncKeyState(0x11) } < 0 {
                            codes.push("ControlLeft".into());
                        }
                        if unsafe { GetAsyncKeyState(0x12) } < 0 {
                            codes.push("AltLeft".into());
                        }
                        if unsafe { GetAsyncKeyState(0x10) } < 0 {
                            codes.push("ShiftLeft".into());
                        }
                        if unsafe { GetAsyncKeyState(0x5B) } < 0 {
                            codes.push("MetaLeft".into());
                        }
                        codes.push(code.to_string());
                        let label = codes
                            .iter()
                            .map(|c| {
                                c.replace("Left", "")
                                    .replace("Control", "Ctrl")
                                    .replace("Meta", "Win")
                                    .replace("Key", "")
                            })
                            .collect::<Vec<_>>()
                            .join("+");
                        state.settings.custom_combos.push((label, codes));
                        save_viewer_settings(&state.settings);
                        state.recording_combo = false;
                        state.rebuild_combo_btns(hwnd);
                        state.refresh_panel(false);
                    }
                }
                return LRESULT(0);
            }
            // Ctrl+Alt+→ 循环切换显示器（与网页版 cycleDisplay 同键位）。
            if msg == WM_KEYDOWN
                && vk == 0x27
                && unsafe { GetAsyncKeyState(0x11) } < 0
                && unsafe { GetAsyncKeyState(0x12) } < 0
            {
                let displays = state.metrics.displays.lock().unwrap().clone();
                let active = state.metrics.active_display.lock().unwrap().unwrap_or(0);
                if displays.len() > 1 {
                    let pos = displays.iter().position(|d| d.0 == active).unwrap_or(0);
                    let next = displays[(pos + 1) % displays.len()].0;
                    let _ = state
                        .ctrl_tx
                        .try_send(ControlMsg::SwitchDisplay { index: next });
                }
                return LRESULT(0);
            }
            // F11 切换原生窗口无边框全屏（仅在非重复按下时触发）
            if msg == WM_KEYDOWN && vk == 0x7A && (lparam.0 & (1 << 30)) == 0 {
                state.toggle_fullscreen(hwnd);
                return LRESULT(0);
            }
            // 当快捷键锁定在「主控端」时，不向被控端重复发送 Win / Alt+Tab / Ctrl+Esc 等系统热键，
            // 避免出现“主控端和被控端同时弹出开始菜单/切换窗口”的双端冲突。
            if !state.settings.capture_hotkeys {
                let alt_down = unsafe { GetAsyncKeyState(0x12) } < 0;
                let ctrl_down = unsafe { GetAsyncKeyState(0x11) } < 0;
                let is_local_sys = matches!(vk, 0x5B..=0x5D)
                    || (alt_down && matches!(vk, 0x09 | 0x1B | 0x20 | 0x73))
                    || (ctrl_down && vk == 0x1B);
                if is_local_sys {
                    return DefWindowProcW(hwnd, msg, wparam, lparam);
                }
            }
            // 允许 Alt+F4 在「主控端模式」下正常关闭本地原生窗口
            if !state.settings.capture_hotkeys && msg == WM_SYSKEYDOWN && vk == 0x73 {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            // Phase 3：仅当系统剪贴板序号已变化，或本机剪贴板清单尚未完成上传时，
            // 才拦截 Ctrl+V 交给会话泵先重扫/等待上传再补发粘贴；若已自动同步完成则原生透传。
            let clip_changed = crate::clipboard::clipboard_sequence_number()
                .is_some_and(|s| s != state.metrics.last_seen_clip_seq.load(Ordering::Acquire));
            let pending_local_offer = state
                .metrics
                .local_clipboard_offer
                .lock()
                .unwrap()
                .is_some()
                && !state.metrics.local_clipboard_ready.load(Ordering::Acquire);
            if msg == WM_KEYDOWN
                && vk == 0x56
                && (lparam.0 & (1 << 30)) == 0
                && unsafe { GetAsyncKeyState(0x11) } < 0
                && unsafe { GetAsyncKeyState(0x12) } >= 0
                && (clip_changed || pending_local_offer)
            {
                // 跨 OS 键位映射开启时，对端（如 macOS）需要 MetaLeft+V 粘贴。
                state
                    .metrics
                    .clipboard_paste_meta
                    .store(state.settings.keymap != 0, Ordering::Release);
                state
                    .metrics
                    .clipboard_paste_seq
                    .fetch_add(1, Ordering::Release);
                return LRESULT(0);
            }
            if let Some(code) = win_key_to_dom_code(vk, scan_code, extended) {
                let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
                // 跨系统键位映射（非 0 时 Meta↔Control 对调，与网页版 mapKeyCode 同义）。
                let mapped = if state.settings.keymap != 0 {
                    match code {
                        "MetaLeft" => "ControlLeft",
                        "MetaRight" => "ControlRight",
                        "ControlLeft" => "MetaLeft",
                        "ControlRight" => "MetaRight",
                        other => other,
                    }
                } else {
                    code
                };
                state.send_input(InputEvent::Key {
                    code: mapped.to_string(),
                    down,
                });
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_KILLFOCUS => {
            // 焦点转给自身子控件（按钮/视频子窗）不算失焦：否则每次点按钮都会
            // 先 release_all 把正在按住的键弹起（且视频子窗把焦点还给父窗时会二次触发）。
            let gaining = HWND(wparam.0 as *mut core::ffi::c_void);
            let gains_child = !gaining.is_invalid()
                && (gaining == hwnd || GetParent(gaining).map(|p| p == hwnd).unwrap_or(false));
            if !gains_child {
                state.stop_mic_and_notify();
                state.release_all();
                let _ = ClipCursor(None);
            }
            LRESULT(0)
        }
        WM_CAPTURECHANGED => {
            state.stop_mic_and_notify();
            state.release_all();
            let _ = ClipCursor(None);
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if (wparam.0 & 0xFFFF) == 0 {
                // WA_INACTIVE：切到其他应用时释放按键、收起下拉菜单并隐藏顶层 HUD/全屏胶囊，
                // 避免查看器被遮挡后 HUD 仍浮在其他窗口最上层。
                let other = HWND(lparam.0 as *mut core::ffi::c_void);
                let is_own_overlay = !other.0.is_null()
                    && (other == hwnd
                        || IsChild(hwnd, other).as_bool()
                        || state.fsbar_hwnd == Some(other)
                        || state.menu_hwnd == Some(other)
                        || state.hud_hwnd == Some(other)
                        || state.toast_hwnd == Some(other));
                if !is_own_overlay {
                    state.stop_mic_and_notify();
                    state.release_all();
                    let _ = ClipCursor(None);
                    state.open_menu = None;
                    if let Some(m) = state.menu_hwnd {
                        let _ = ShowWindow(m, SW_HIDE);
                    }
                    if let Some(hud) = state.hud_hwnd {
                        let _ = ShowWindow(hud, SW_HIDE);
                    }
                    if let Some(t) = state.toast_hwnd {
                        let _ = ShowWindow(t, SW_HIDE);
                    }
                    if let Some(fs) = state.fsbar_hwnd {
                        let _ = ShowWindow(fs, SW_HIDE);
                    }
                }
            } else {
                // WA_ACTIVE / WA_CLICKACTIVE：切回查看器时立即恢复 HUD/浮层并触发一次剪贴板即时重扫。
                state
                    .metrics
                    .clipboard_rescan_seq
                    .fetch_add(1, Ordering::Release);
                state.sync_overlays();
                // Wave 4：重新激活时若仍处相对鼠标且未暂停，要重新把光标裁剪回客户区
                // （切出窗口时已 ClipCursor(None)）。
                if state.mouse_rel && !state.raw_mouse_paused {
                    clip_cursor_to_client(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_FS_HOVER_ID {
                // 基于屏幕物理坐标的可靠悬停保活：只要光标在全屏胶囊或已展开下拉菜单内，
                // 绝不闪退；离开两者 500ms（5 次 100ms 拍）后自动隐藏并恢复相对鼠标捕获。
                if state.edge_bar.fullscreen && state.edge_bar.visible && state.settings.fs_autohide
                {
                    let mut pt = POINT::default();
                    let in_ui = GetCursorPos(&mut pt).is_ok() && {
                        let in_rect = |h: Option<HWND>| -> bool {
                            let Some(h) = h else { return false };
                            let mut r = RECT::default();
                            GetWindowRect(h, &mut r).is_ok()
                                && pt.x >= r.left
                                && pt.x <= r.right
                                && pt.y >= r.top
                                && pt.y <= r.bottom
                        };
                        in_rect(state.fsbar_hwnd)
                            || (state.open_menu.is_some() && in_rect(state.menu_hwnd))
                    };
                    if in_ui || state.open_menu.is_some() {
                        state.fs_leave_ticks = 0;
                    } else {
                        state.fs_leave_ticks = state.fs_leave_ticks.saturating_add(1);
                        if state.fs_leave_ticks >= 5 {
                            state.fs_leave_ticks = 0;
                            state.edge_bar.visible = false;
                            state.sync_overlays();
                        }
                    }
                }
            } else if wparam.0 == TIMER_FS_HIDE_ID {
                let _ = KillTimer(Some(hwnd), TIMER_FS_HIDE_ID);
            } else if wparam.0 == TIMER_WATCHDOG_ID {
                // 同步剪贴板/操作提示浮窗（Toast）：新提示立刻弹出，稳态 4s 后自动收起。
                let cur_hint = state.metrics.action_hint.lock().unwrap().clone();
                if cur_hint != state.toast_last_seen {
                    state.toast_last_seen = cur_hint.clone();
                    state.toast_text = cur_hint.clone();
                    let persistent_hint = cur_hint.contains("正在")
                        || cur_hint.contains("读取")
                        || cur_hint.contains("拉取");
                    state.toast_hide_at = if cur_hint.is_empty() || persistent_hint {
                        None
                    } else {
                        Some(Instant::now() + Duration::from_secs(4))
                    };
                    state.sync_overlays();
                } else if state.toast_hide_at.is_some_and(|t| Instant::now() >= t) {
                    state.toast_hide_at = None;
                    state.toast_text.clear();
                    state.sync_overlays();
                }
                // 权限可能由远端 Permissions 消息随时变更：定时同步钩子捕获状态。
                if let Some(g) = &state.hook_guard {
                    g.set_capture(state.settings.capture_hotkeys && state.can_control());
                }
                if state.render_shared.decoded_total.load(Ordering::Relaxed) == 0 {
                    let sec = state.opened_at.elapsed().as_secs();
                    if sec != state.last_wait_paint_sec {
                        state.last_wait_paint_sec = sec;
                        if let Some(vh) = state.video_hwnd {
                            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(
                                Some(vh),
                                None,
                                false,
                            );
                        }
                    }
                }
            }
            LRESULT(0)
        }
        WM_HSCROLL => {
            // 面板滑杆通知（面板弹出窗转发到这里）：读位置后应用。
            let ctrl = HWND(lparam.0 as *mut core::ffi::c_void);
            if !ctrl.is_invalid() {
                let id = GetDlgCtrlID(ctrl) as usize;
                let pos = SendMessageW(ctrl, 0x0400, Some(WPARAM(0)), Some(LPARAM(0))).0 as i32; // TBM_GETPOS
                match id {
                    ID_SLIDER_ZOOM => {
                        state.settings.zoom_percent = pos.clamp(100, 200) as u32;
                        state.update_viewport();
                        save_viewer_settings(&state.settings);
                        state.refresh_panel(false);
                    }
                    ID_SLIDER_BITRATE => {
                        let kbps = (pos.clamp(1, 160) as u32) * 500;
                        let _ = state.ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                            preset: None,
                            max_width: None,
                            max_height: None,
                            max_fps: None,
                            bitrate_bps: Some(kbps * 1000),
                            abr_enabled: None,
                            encoder_preference: None,
                            pixel_format: None,
                        });
                        state.refresh_panel(false);
                    }
                    ID_SLIDER_VOL => {
                        state.settings.audio_vol = pos.clamp(0, 100) as u32;
                        state
                            .metrics
                            .audio_control
                            .set_volume(state.settings.audio_vol);
                        save_viewer_settings(&state.settings);
                        state.refresh_panel(false);
                    }
                    ID_SLIDER_OPACITY => {
                        state.settings.hud_opacity = pos.clamp(20, 100) as u32;
                        state.sync_overlays();
                        save_viewer_settings(&state.settings);
                        state.refresh_panel(false);
                    }
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_INPUT => {
            // 相对鼠标模式下使用类型安全的 RAWINPUT / RAWINPUTHEADER（x64 头长 24 字节，
            // 修复旧代码硬编码 cbSizeHeader=16 与偏移 48/52 导致相对鼠标失效的缺陷）。
            if state.mouse_rel {
                let mut raw = RAWINPUT::default();
                let mut size = std::mem::size_of::<RAWINPUT>() as u32;
                let got = unsafe {
                    GetRawInputData(
                        HRAWINPUT(lparam.0 as *mut core::ffi::c_void),
                        RID_INPUT,
                        Some((&mut raw as *mut RAWINPUT).cast()),
                        &mut size,
                        std::mem::size_of::<RAWINPUTHEADER>() as u32,
                    )
                };
                if got != u32::MAX && raw.header.dwType == RIM_TYPEMOUSE.0 {
                    // Wave 4：过滤绝对坐标鼠标包（远程桌面/数位板注入会带
                    // MOUSE_MOVE_ABSOLUTE 位），否则 dx/dy 是绝对坐标而非相对位移。
                    if (raw.data.mouse.usFlags.0 & MOUSE_MOVE_ABSOLUTE_BIT) == 0 {
                        let (dx, dy) = unsafe { (raw.data.mouse.lLastX, raw.data.mouse.lLastY) };
                        if dx != 0 || dy != 0 {
                            state.send_input(InputEvent::MouseMoveRel { dx, dy });
                        }
                    }
                }
            }
            // 交给默认处理完成 RawInput 清理，不吞掉 WM_INPUT。
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            let cmd_id = (wparam.0 & 0xFFFF) as u32;
            let ctrl_hwnd = HWND(lparam.0 as *mut core::ffi::c_void);
            let from_panel = !ctrl_hwnd.is_invalid()
                && state
                    .panel_hwnd
                    .map(|p| GetParent(ctrl_hwnd).map(|par| par == p).unwrap_or(false))
                    .unwrap_or(false);
            dispatch_viewer_command(state, hwnd, cmd_id, from_panel);
            LRESULT(0)
        }
        WM_APP_FRAME => LRESULT(0),
        WM_CLOSE => {
            crate::log_diag("[rd-viewer] WM_CLOSE received");
            state.stop_mic_and_notify();
            state.release_all();
            state.restore_ime(hwnd);
            let _ = ClipCursor(None);
            let _ = SetCursor(LoadCursorW(None, IDC_ARROW).ok());
            state.closed_sent = true;
            let _ = state.ctrl_tx.try_send(ControlMsg::Stop {
                reason: "native_viewer_closed".into(),
            });
            state.stop.store(true, Ordering::SeqCst);
            state.host_dead.store(true, Ordering::SeqCst);
            // 立即隐藏窗口并退出消息循环，绝不在 render_thread 还在 Present 时 DestroyWindow！
            let _ = ShowWindow(hwnd, SW_HIDE);
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::dom_code_to_vk;

    #[test]
    fn p010_present_shader_compiles_on_windows() {
        // Phase 1：HDR/SDR 共用的 P010 呈现着色器必须在 D3DCompiler 上编译通过。
        let vs = crate::win::gpu::compile_hlsl(P010_PRESENT_SHADER, "vs_main", "vs_5_0");
        let ps = crate::win::gpu::compile_hlsl(P010_PRESENT_SHADER, "ps_main", "ps_5_0");
        assert!(vs.is_ok(), "vs compile failed: {:?}", vs.err());
        assert!(ps.is_ok(), "ps compile failed: {:?}", ps.err());
    }

    #[test]
    fn fullscreen_edge_bar_stays_hidden_in_windowed_and_reveals_at_top_edge_in_fullscreen() {
        let mut bar = FullscreenEdgeBarState::default();
        // 窗口模式下永不悬浮显示控制按钮
        assert!(!bar.on_mouse_y(0));
        assert!(!bar.on_mouse_y(4));
        assert!(!bar.visible);

        // 进入全屏：默认隐藏，触碰顶部边缘（y <= 8）滑出
        assert!(!bar.set_fullscreen(true));
        assert!(!bar.on_mouse_y(20));
        assert!(bar.on_mouse_y(6));
        assert!(bar.on_mouse_y(30)); // 在按钮条高度内保持可见
        assert!(!bar.on_mouse_y(50)); // 离开顶部区后自动隐藏

        // 退出全屏立即隐藏
        assert!(bar.on_mouse_y(2));
        assert!(!bar.set_fullscreen(false));
        assert!(!bar.visible);
    }

    #[test]
    fn viewport_fit_preserves_aspect_ratio_and_maps_edges() {
        // 16:9 视频放在 1920x1200（16:10）客户区 → 上下各留 60px 黑边
        let vp = ViewportRect::fit(1920, 1200, 1920, 1080);
        assert_eq!(vp.left, 0);
        assert_eq!(vp.top, 60);
        assert_eq!(vp.width, 1920);
        assert_eq!(vp.height, 1080);

        assert_eq!(vp.map_client_point(0, 60), Some((0.0, 0.0)));
        assert_eq!(vp.map_client_point(1920, 1140), Some((1.0, 1.0)));
        // 黑边区域点击钳位到 [0.0, 1.0]
        assert_eq!(vp.map_client_point(960, 0), Some((0.5, 0.0)));
        assert_eq!(vp.map_client_point(960, 1200), Some((0.5, 1.0)));

        // 4:3 视频放在 1920x1080（16:9）客户区 → 左右留黑边
        let vp2 = ViewportRect::fit(1920, 1080, 1024, 768);
        assert_eq!(vp2.height, 1080);
        assert_eq!(vp2.width, 1440);
        assert_eq!(vp2.left, 240);
        assert_eq!(vp2.top, 0);
    }

    #[test]
    fn windowed_style_is_borderless_popup() {
        // 窗口态回归 Win10/11 原生深色系统标题栏（WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE）。
        assert_eq!(
            windowed_style(),
            WS_OVERLAPPEDWINDOW_BITS | WS_CLIPCHILDREN_BITS | WS_VISIBLE_BITS
        );
        assert_ne!(windowed_style() & 0x00C0_0000, 0, "必须带系统 CAPTION");
    }

    #[test]
    fn hit_zone_partitions_caption_borders_and_client() {
        // 1360x820 客户区，边框 8px，标题栏 36px。
        assert_eq!(hit_zone(1360, 820, 680, 10, 8, 36), HitZone::Caption);
        assert_eq!(hit_zone(1360, 820, 680, 400, 8, 36), HitZone::Client);
        assert_eq!(hit_zone(1360, 820, 4, 400, 8, 36), HitZone::Left);
        assert_eq!(hit_zone(1360, 820, 1355, 400, 8, 36), HitZone::Right);
        assert_eq!(hit_zone(1360, 820, 680, 4, 8, 36), HitZone::Top);
        assert_eq!(hit_zone(1360, 820, 680, 816, 8, 36), HitZone::Bottom);
        assert_eq!(hit_zone(1360, 820, 2, 2, 8, 36), HitZone::TopLeft);
        assert_eq!(hit_zone(1360, 820, 1358, 818, 8, 36), HitZone::BottomRight);
        // 最大化/全屏传 border=0：无缩放区，标题栏以下全是客户区。
        assert_eq!(hit_zone(1360, 820, 2, 400, 0, 36), HitZone::Client);
        assert_eq!(hit_zone(1360, 820, 680, 10, 0, 36), HitZone::Caption);
        // 全屏 caption_h=0：顶部不再是拖动区。
        assert_eq!(hit_zone(1360, 820, 680, 2, 0, 0), HitZone::Client);
        // 界外坐标不误判成边框。
        assert_eq!(hit_zone(1360, 820, -5, 10, 8, 36), HitZone::Client);
        assert_eq!(hit_zone(1360, 820, 2000, 10, 8, 36), HitZone::Client);
    }

    #[test]
    fn plan_viewport_modes_and_crop_mapping() {
        // contain：与 fit 一致，源为整帧。
        let p = plan_viewport(1920, 1200, 1920, 1080, 0, 100);
        assert_eq!((p.dst.width, p.dst.height), (1920, 1080));
        assert_eq!((p.src_l, p.src_t, p.src_w, p.src_h), (0, 0, 1920, 1080));
        assert_eq!(p.map_point(960, 600, 1920, 1080), Some((0.5, 0.5)));
        // pixel 1:1：视频比区域大时居中裁剪源矩形，映射回到子区比例。
        let p2 = plan_viewport(1280, 720, 1920, 1080, 2, 100);
        assert_eq!(
            (p2.dst.left, p2.dst.top, p2.dst.width, p2.dst.height),
            (0, 0, 1280, 720)
        );
        assert!(p2.src_l > 0 && p2.src_w < 1920);
        // 可见区中心应映射回视频中心。
        assert_eq!(p2.map_point(640, 360, 1920, 1080), Some((0.5, 0.5)));
        // fill：拉伸占满，源整帧。
        let p3 = plan_viewport(1280, 720, 1920, 1080, 3, 100);
        assert_eq!((p3.dst.width, p3.dst.height), (1280, 720));
        assert_eq!((p3.src_w, p3.src_h), (1920, 1080));
        // zoom 200%：contain 基准放大两倍后裁剪，中心仍映射到帧中心。
        let p4 = plan_viewport(1920, 1080, 1920, 1080, 0, 200);
        assert_eq!(p4.map_point(960, 540, 1920, 1080), Some((0.5, 0.5)));
        assert!(p4.src_w < 1920 && p4.src_h < 1080);
        // 黑边区点击钳位到 [0,1]。
        let p5 = plan_viewport(1920, 1200, 1920, 1080, 0, 100);
        assert_eq!(p5.map_point(0, 0, 1920, 1080), Some((0.0, 0.0)));
    }

    #[test]
    fn viewport_fit_with_top_offset_reserves_title_bar() {
        // 1920x1080 客户区预留顶部 36px，16:9 视频应从 y=36 起等比居中。
        let vp = ViewportRect::fit_with_top_offset(1920, 1080, 1920, 1080, 36);
        assert_eq!(vp.top, 36);
        assert_eq!(vp.height, 1044);
        assert_eq!(vp.map_client_point(vp.left, 36), Some((0.0, 0.0)));
        // 偏移为 0 时与普通 fit 一致（全屏路径）。
        assert_eq!(
            ViewportRect::fit_with_top_offset(1920, 1200, 1920, 1080, 0),
            ViewportRect::fit(1920, 1200, 1920, 1080)
        );
        // 预留超过客户区高度时不产生负尺寸。
        let tiny = ViewportRect::fit_with_top_offset(640, 30, 1920, 1080, 36);
        assert!(tiny.height >= 1 && tiny.top >= 36);
    }

    #[test]
    fn video_area_excludes_title_bar_and_panel() {
        // 窗口化仅标题栏：客户区扣 36px；展开控制中心再扣 32px；全屏不扣。
        assert_eq!(ViewportRect::video_area(1360, 820, 36), (1360, 784));
        assert_eq!(ViewportRect::video_area(1360, 820, 68), (1360, 752));
        assert_eq!(ViewportRect::video_area(1920, 1080, 0), (1920, 1080));
        // 预留超过客户区高度时至少保留 1px（不产生 0/负尺寸供 ResizeBuffers）。
        assert_eq!(ViewportRect::video_area(640, 30, 36), (640, 1));
        assert_eq!(ViewportRect::video_area(0, 0, 36), (1, 1));
    }

    #[test]
    fn win_key_to_dom_code_roundtrips_with_host_dom_code_to_vk() {
        let samples = [
            (0x41, 0x1E, false, "KeyA"),
            (0x30, 0x0B, false, "Digit0"),
            (0x70, 0x3B, false, "F1"),
            (0x7B, 0x58, false, "F12"),
            (0x10, 0x2A, false, "ShiftLeft"),
            (0x10, 0x36, false, "ShiftRight"),
            (0x11, 0x1D, false, "ControlLeft"),
            (0x11, 0x1D, true, "ControlRight"),
            (0x12, 0x38, false, "AltLeft"),
            (0x12, 0x38, true, "AltRight"),
            (0x0D, 0x1C, false, "Enter"),
            (0x0D, 0x1C, true, "NumpadEnter"),
            (0x26, 0x48, true, "ArrowUp"),
            (0x5B, 0x5B, true, "MetaLeft"),
            (0xBA, 0x27, false, "Semicolon"),
            (0x6F, 0x35, true, "NumpadDivide"),
        ];
        for (vk, scan, ext, expected) in samples {
            let code = win_key_to_dom_code(vk, scan, ext).expect("mapped");
            assert_eq!(code, expected);
            assert!(
                dom_code_to_vk(code).is_some(),
                "host dom_code_to_vk must accept {code}"
            );
        }
    }

    #[test]
    fn decode_ime_utf16_unit_forwards_cjk_and_surrogate_pairs_only() {
        let mut high = None;
        // ASCII 仍走 WM_KEYDOWN/WM_KEYUP
        assert_eq!(decode_ime_utf16_unit('a' as u16, &mut high), None);
        assert_eq!(decode_ime_utf16_unit('\r' as u16, &mut high), None);
        assert_eq!(high, None);
        // 中文与全角标点立即产出
        assert_eq!(
            decode_ime_utf16_unit('中' as u16, &mut high),
            Some("中".to_string())
        );
        assert_eq!(
            decode_ime_utf16_unit('，' as u16, &mut high),
            Some("，".to_string())
        );
        // emoji 代理对：高代理暂存，低代理重组
        assert_eq!(decode_ime_utf16_unit(0xD83D, &mut high), None);
        assert_eq!(high, Some(0xD83D));
        assert_eq!(
            decode_ime_utf16_unit(0xDE00, &mut high),
            Some("😀".to_string())
        );
        assert_eq!(high, None);
        // 孤立低代理忽略
        assert_eq!(decode_ime_utf16_unit(0xDE00, &mut high), None);
    }

    #[test]
    fn ime_mode_defaults_to_local_and_forces_remote_in_relative_mouse() {
        assert!(!ViewerSettings::default().remote_ime);
        assert!(!effective_remote_ime(false, false));
        assert!(effective_remote_ime(true, false));
        assert!(effective_remote_ime(false, true));
        assert!(effective_remote_ime(true, true));
        assert!(!parse_viewer_settings("{}").remote_ime);
        assert!(parse_viewer_settings(r#"{"remoteIme":true}"#).remote_ime);
        assert!(!parse_viewer_settings(r#"{"remoteIme":false}"#).remote_ime);
    }

    #[test]
    fn bounded_frame_queue_drops_oldest_and_requests_keyframe_on_backpressure() {
        let q = BoundedFrameQueue::new(2);
        let mk = |id: u32, keyframe: bool| WireVideoFrame {
            frame_id: id,
            pts_us: id as u64 * 16_666,
            keyframe,
            data: vec![0u8; 4],
            enqueued_ms: 0,
        };
        assert_eq!(q.push(mk(1, true)), (1, 0, false));
        assert_eq!(q.push(mk(2, false)), (2, 0, false));
        let seq_before = q.reset_seq();
        // 满队入 P 帧：清空残缺 GOP + 递增 reset_seq + 要求关键帧 + 阻断后续孤立 P 帧
        let (len, dropped, need_kf) = q.push(mk(3, false));
        assert_eq!((len, dropped, need_kf), (0, 3, true));
        assert_eq!(q.reset_seq(), seq_before + 1);
        // 等待关键帧期间后续 P 帧必须被丢弃，不再重复触发关键帧
        assert_eq!(q.push(mk(4, false)), (0, 1, false));
        // 新关键帧到达：解除阻断并正常入队
        let (len, dropped, need_kf) = q.push(mk(5, true));
        assert_eq!((len, dropped, need_kf), (1, 0, false));
        assert_eq!(q.pop().unwrap().0.frame_id, 5);
        // 满队入关键帧：直接清空旧积压，不需要再请求关键帧
        assert_eq!(q.push(mk(6, true)), (1, 0, false));
        assert_eq!(q.push(mk(7, false)), (2, 0, false));
        let (len, dropped, need_kf) = q.push(mk(8, true));
        assert_eq!((len, dropped, need_kf), (1, 2, false));
        assert_eq!(q.pop().unwrap().0.frame_id, 8);
    }

    #[test]
    fn latency_window_p95_is_bounded_and_accurate() {
        let mut win = LatencyWindow::new(100);
        for i in 1..=200 {
            win.record_ms(i as f64);
        }
        // 只保留最近 100 个样本（101..=200），P95 应为 195.0
        assert_eq!(win.p95_ms(), Some(195.0));
    }

    #[test]
    #[ignore = "requires a Windows desktop session with D3D11 GPU + MF H.264 HW codec"]
    fn hardware_decode_and_dxgi_swapchain_present_roundtrip() {
        use crate::video::{EncoderConfig, EncoderPreference, PixelFormat};
        use windows::Win32::Graphics::Direct3D11::{
            D3D11_BIND_RENDER_TARGET, D3D11_SUBRESOURCE_DATA, D3D11_TEXTURE2D_DESC,
        };

        unsafe {
            let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
        let hmodule = unsafe { GetModuleHandleW(None) }.unwrap();
        let hinstance: HINSTANCE = hmodule.into();
        ensure_window_class(hinstance).unwrap();

        // 创建隐藏测试窗口，验证真实 SwapChain 创建、ResizeBuffers 与 Present
        let hwnd = unsafe {
            CreateWindowExW(
                Default::default(),
                VIEWER_CLASS_NAME,
                w!("MobiHop C2 Hardware Present Test"),
                WS_POPUP,
                0,
                0,
                1280,
                720,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .unwrap();

        let mut presenter = D3dPresenter::create(hwnd, 1280, 720).unwrap();
        let mut decoder = MfH264Decoder::open(presenter.device(), 1920, 1080).unwrap();

        let mut src_tex = None;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: 1920,
            Height: 1080,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            MipLevels: 1,
            ArraySize: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            ..Default::default()
        };
        let pixels = vec![0xff4488ccu32; 1920 * 1080];
        let data = D3D11_SUBRESOURCE_DATA {
            pSysMem: pixels.as_ptr().cast(),
            SysMemPitch: 1920 * 4,
            SysMemSlicePitch: 0,
        };
        unsafe {
            presenter
                .device()
                .CreateTexture2D(&desc, Some(&data), Some(&mut src_tex))
                .unwrap();
        }
        let src_tex = src_tex.unwrap();

        let enc_cfg = EncoderConfig {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 12_000_000,
            gop: 60,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Nv12,
            codec: crate::video::VideoCodec::H264,
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        let mut encoder = crate::win::mf::open_gpu(&enc_cfg, &src_tex).unwrap();

        let mut presented = 0u32;
        let mut present_win = LatencyWindow::new(128);
        for i in 0..30i64 {
            let frames = encoder
                .encode_texture(&src_tex, i * 10_000_000 / 60)
                .unwrap();
            let (cw, ch) = if i < 15 { (1280, 720) } else { (1920, 1080) };
            for f in frames {
                for surf in decoder.decode(&f.data, f.pts_100ns).unwrap() {
                    let plan = plan_viewport(cw, ch, surf.width, surf.height, 0, 100);
                    let ms = presenter.present_surface(&surf, cw, ch, plan).unwrap();
                    assert_eq!((plan.dst.width, plan.dst.height), (cw as i32, ch as i32));
                    present_win.record_ms(ms);
                    presented += 1;
                }
            }
        }
        drop(decoder);
        drop(presenter);
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
        let p95 = present_win.p95_ms().unwrap_or(0.0);
        eprintln!("C2 HW decode+present: presented={presented}, present_p95={p95:.2}ms");
        assert!(presented >= 25);
        assert!(p95.is_finite() && p95 >= 0.0);
    }
}
