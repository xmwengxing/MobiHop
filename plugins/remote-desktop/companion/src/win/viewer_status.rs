//! 远程桌面原生查看器的「连接中 / 连接失败」状态窗（Windows）。
//!
//! 背景：旧流程先同步建连、握手成功后才创建原生查看器窗口；当被控端插件进程未启动或
//! 异常时，面板只能停在「正在连接」，用户看不到任何原因，也等不到查看器窗口。
//!
//! 现在点击「控制 / 观看 / 浏览器打开」时先立即弹出这个轻量原生窗口显示连接进度，
//! 建连成功后再关闭它并打开真正的查看器（原生 / 浏览器）；失败或超时则把该窗口原地
//! 切换为错误提示（含人话原因、排查建议与技术细节），不会出现无反馈的黑盒等待。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    GetMonitorInfoW, InvalidateRect, MonitorFromPoint, SelectObject, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_END_ELLIPSIS,
    DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_WORDBREAK, FW_NORMAL, FW_SEMIBOLD, HGDIOBJ,
    MONITORINFO, MONITOR_DEFAULTTOPRIMARY, OUT_DEFAULT_PRECIS, PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowLongPtrW, KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    TranslateMessage, GWLP_USERDATA, HWND_TOP, IDC_ARROW, MSG, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_SHOWWINDOW, SW_SHOW, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_KEYDOWN, WM_PAINT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CLIPCHILDREN,
    WS_SYSMENU, WS_VISIBLE,
};

const STATUS_CLASS_NAME: PCWSTR = w!("MobiHopViewerStatusClass");
const WM_APP_STATUS_UPDATE: u32 = WM_APP + 1;
const TIMER_SPINNER: usize = 1;
const BG_COLOR: u32 = 0x0020_110A; // RGB(10, 17, 32)
const TEXT_PRIMARY: u32 = 0x00F0_E8E2; // RGB(226, 232, 240)
const TEXT_SECONDARY: u32 = 0x00B8_A394; // RGB(148, 163, 184)
const TEXT_MUTED: u32 = 0x008B_7464; // RGB(100, 116, 139)
const TEXT_ACCENT: u32 = 0x00EE_D322; // RGB(34, 211, 238)
const TEXT_DANGER: u32 = 0x0085_71FB; // RGB(251, 113, 133)

struct StatusContent {
    heading: String,
    detail: String,
    loading: bool,
    error: bool,
}

struct StatusShared {
    content: Mutex<StatusContent>,
    dots: std::sync::atomic::AtomicU32,
    closed: AtomicBool,
}

/// 已打开的状态窗句柄（轻量、可跨线程更新）。错误状态窗口在句柄丢弃后继续保留，
/// 直到用户手动关闭；成功路径调用 [`ViewerStatusWindow::close`] 关闭。
pub struct ViewerStatusWindow {
    hwnd_raw: isize,
    shared: Arc<StatusShared>,
}

impl ViewerStatusWindow {
    /// 立即打开「正在连接」状态窗并等待窗口创建完成（通常 < 50ms）。
    pub fn open(title: &str, heading: &str, detail: &str) -> Result<Self, String> {
        ensure_class()?;
        let shared = Arc::new(StatusShared {
            content: Mutex::new(StatusContent {
                heading: heading.to_string(),
                detail: detail.to_string(),
                loading: true,
                error: false,
            }),
            dots: std::sync::atomic::AtomicU32::new(0),
            closed: AtomicBool::new(false),
        });
        let shared_thread = shared.clone();
        let title_wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<isize, String>>(1);
        std::thread::Builder::new()
            .name("mrd-viewer-status".into())
            .spawn(move || {
                let hwnd_raw = run_status_window(&shared_thread, &title_wide, &ready_tx);
                if let Some(raw) = hwnd_raw {
                    let mut msg = MSG::default();
                    unsafe {
                        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                    let _ = raw;
                }
            })
            .map_err(|e| format!("spawn_status_window: {e}"))?;
        let hwnd_raw = ready_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "status_window_timeout".to_string())??;
        Ok(Self { hwnd_raw, shared })
    }

    /// 原地切换为错误提示并停止加载动画。
    pub fn show_error(&self, heading: &str, detail: &str) {
        {
            let mut c = self
                .shared
                .content
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            c.heading = heading.to_string();
            c.detail = detail.to_string();
            c.loading = false;
            c.error = true;
        }
        if !self.shared.closed.load(Ordering::Acquire) {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd_raw as *mut core::ffi::c_void)),
                    WM_APP_STATUS_UPDATE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    /// 请求关闭状态窗（成功建立连接、即将打开真正查看器时调用）。
    pub fn close(&self) {
        if !self.shared.closed.load(Ordering::Acquire) {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd_raw as *mut core::ffi::c_void)),
                    WM_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
}

fn ensure_class() -> Result<(), String> {
    static REGISTER: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    REGISTER
        .get_or_init(|| unsafe {
            let hmodule = GetModuleHandleW(None).map_err(|e| format!("GetModuleHandleW: {e}"))?;
            let hinstance: HINSTANCE = hmodule.into();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(status_wnd_proc),
                hInstance: hinstance,
                hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
                hbrBackground: windows::Win32::Graphics::Gdi::CreateSolidBrush(COLORREF(BG_COLOR)),
                lpszClassName: STATUS_CLASS_NAME,
                ..Default::default()
            };
            if RegisterClassW(&wc) == 0 {
                return Err("RegisterClassW(viewer_status) failed".into());
            }
            Ok(())
        })
        .clone()
}

fn run_status_window(
    shared: &Arc<StatusShared>,
    title_wide: &[u16],
    ready_tx: &std::sync::mpsc::SyncSender<Result<isize, String>>,
) -> Option<isize> {
    let hmodule = match unsafe { GetModuleHandleW(None) } {
        Ok(m) => m,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("GetModuleHandleW: {e}")));
            return None;
        }
    };
    let hinstance: HINSTANCE = hmodule.into();
    let (x, y, w, h) = centered_geometry();
    let hwnd = match unsafe {
        CreateWindowExW(
            Default::default(),
            STATUS_CLASS_NAME,
            PCWSTR(title_wide.as_ptr()),
            WINDOW_STYLE(WS_CAPTION.0 | WS_SYSMENU.0 | WS_VISIBLE.0 | WS_CLIPCHILDREN.0),
            x,
            y,
            w,
            h,
            None,
            None,
            Some(hinstance),
            None,
        )
    } {
        Ok(hwnd) => hwnd,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("CreateWindowExW(status): {e}")));
            return None;
        }
    };
    unsafe {
        SetWindowLongPtrW(
            hwnd,
            GWLP_USERDATA,
            Arc::as_ptr(shared) as *const core::ffi::c_void as isize,
        );
        crate::win::viewer_ui::apply_dark_dwm_main_window(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOW);
        // companion 由宿主以子进程拉起，点击发生在宿主窗口上：新窗口默认可能被前台锁压到后面，
        // 这里主动提到 z-order 顶部并尝试抢前台，确保用户点击「控制」后立刻能看到加载/错误窗。
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOP),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        let _ = SetForegroundWindow(hwnd);
        let _ = SetTimer(Some(hwnd), TIMER_SPINNER, 120, None);
    }
    let _ = ready_tx.send(Ok(hwnd.0 as isize));
    Some(hwnd.0 as isize)
}

fn centered_geometry() -> (i32, i32, i32, i32) {
    // P1-18：按系统 DPI 换算逻辑尺寸，高 DPI 下不再固定 640×300 物理像素导致文本重叠。
    let scale = unsafe { GetDpiForSystem() }.max(96) as f32 / 96.0;
    let win_w = (640.0 * scale).round() as i32;
    let win_h = (300.0 * scale).round() as i32;
    let (left, top, right, bottom) = unsafe {
        let mon = MonitorFromPoint(
            windows::Win32::Foundation::POINT { x: 0, y: 0 },
            MONITOR_DEFAULTTOPRIMARY,
        );
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(mon, &mut mi).as_bool() {
            let wa = mi.rcWork;
            (wa.left, wa.top, wa.right, wa.bottom)
        } else {
            (0, 0, 1280, 720)
        }
    };
    let wa_w = (right - left).max(win_w);
    let wa_h = (bottom - top).max(win_h);
    let x = left + (wa_w - win_w) / 2;
    let y = top + (wa_h - win_h) / 2;
    (x, y, win_w, win_h)
}

unsafe extern "system" fn status_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const StatusShared;
    match msg {
        WM_APP_STATUS_UPDATE => {
            if !ptr.is_null() {
                let shared = &*ptr;
                let heading = shared
                    .content
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .heading
                    .clone();
                let title: Vec<u16> = format!("{heading} · MobiHop 远程桌面")
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let _ = SetWindowTextW(hwnd, PCWSTR(title.as_ptr()));
                let _ = KillTimer(Some(hwnd), TIMER_SPINNER);
            }
            let _ = InvalidateRect(Some(hwnd), None, false);
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_SPINNER && !ptr.is_null() {
                let shared = &*ptr;
                let loading = shared
                    .content
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .loading;
                if loading {
                    shared.dots.fetch_add(1, Ordering::Relaxed);
                    let _ = InvalidateRect(Some(hwnd), None, false);
                } else {
                    let _ = KillTimer(Some(hwnd), TIMER_SPINNER);
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            // Esc / Enter 关闭窗口，键盘也能退出。
            if matches!(wparam.0 as u32, 0x1B | 0x0D) {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_DPICHANGED => {
            let suggested = lparam.0 as *const RECT;
            if !suggested.is_null() {
                let r = *suggested;
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOP),
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOACTIVATE,
                );
                let _ = InvalidateRect(Some(hwnd), None, false);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            if !ptr.is_null() {
                paint_status(hwnd, &*ptr);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            if !ptr.is_null() {
                (*ptr).closed.store(true, Ordering::Release);
            }
            let _ = KillTimer(Some(hwnd), TIMER_SPINNER);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn paint_status(hwnd: HWND, shared: &StatusShared) {
    let mut ps = PAINTSTRUCT::default();
    let dc = BeginPaint(hwnd, &mut ps);
    if dc.is_invalid() {
        return;
    }
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let width = (rc.right - rc.left).max(1);
    let height = (rc.bottom - rc.top).max(1);
    let brush = CreateSolidBrush(COLORREF(BG_COLOR));
    let _ = FillRect(dc, &rc, brush);
    let _ = DeleteObject(HGDIOBJ(brush.0));

    let dpi = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
    let sc = |v: f32| -> i32 { (v * dpi).round() as i32 };
    let (heading, detail, loading, error) = {
        let c = shared.content.lock().unwrap_or_else(|err| err.into_inner());
        (c.heading.clone(), c.detail.clone(), c.loading, c.error)
    };
    let heading_text = if loading {
        let dots = shared.dots.load(Ordering::Relaxed) % 4;
        format!("{heading}{}", ".".repeat(dots as usize))
    } else {
        heading
    };

    let _ = SetBkMode(dc, TRANSPARENT);
    let face: Vec<u16> = "Microsoft YaHei UI"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let heading_font = CreateFontW(
        -sc(22.0),
        0,
        0,
        0,
        FW_SEMIBOLD.0 as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH.0 as u32,
        PCWSTR(face.as_ptr()),
    );
    let body_font = CreateFontW(
        -sc(15.0),
        0,
        0,
        0,
        FW_NORMAL.0 as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH.0 as u32,
        PCWSTR(face.as_ptr()),
    );
    let small_font = CreateFontW(
        -sc(12.5),
        0,
        0,
        0,
        FW_NORMAL.0 as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH.0 as u32,
        PCWSTR(face.as_ptr()),
    );

    let pad = sc(30.0);
    // 顶部强调色细条（加载态青色 / 错误态玫红）
    let bar_color = if error { TEXT_DANGER } else { TEXT_ACCENT };
    let bar_brush = CreateSolidBrush(COLORREF(bar_color));
    let bar_rc = RECT {
        left: pad,
        top: sc(24.0),
        right: pad + sc(4.0),
        bottom: sc(56.0),
    };
    let _ = FillRect(dc, &bar_rc, bar_brush);
    let _ = DeleteObject(HGDIOBJ(bar_brush.0));

    // 标题
    let old_font = SelectObject(dc, HGDIOBJ(heading_font.0));
    let _ = SetTextColor(dc, COLORREF(if error { TEXT_DANGER } else { TEXT_PRIMARY }));
    let mut head_rc = RECT {
        left: pad + sc(16.0),
        top: sc(22.0),
        right: (width - pad).max(pad + sc(16.0) + 1),
        bottom: sc(62.0),
    };
    let mut head_w: Vec<u16> = heading_text.encode_utf16().collect();
    let _ = DrawTextW(
        dc,
        &mut head_w,
        &mut head_rc,
        DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
    );

    // 正文
    let _ = SelectObject(dc, HGDIOBJ(body_font.0));
    let _ = SetTextColor(dc, COLORREF(TEXT_SECONDARY));
    let mut body_rc = RECT {
        left: pad + sc(16.0),
        top: sc(78.0),
        right: (width - pad).max(pad + sc(16.0) + 1),
        bottom: (height - sc(48.0)).max(sc(120.0)),
    };
    let mut body_w: Vec<u16> = detail.encode_utf16().collect();
    let _ = DrawTextW(
        dc,
        &mut body_w,
        &mut body_rc,
        DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
    );

    // 底部提示
    let _ = SelectObject(dc, HGDIOBJ(small_font.0));
    let _ = SetTextColor(dc, COLORREF(TEXT_MUTED));
    let mut foot_rc = RECT {
        left: pad + sc(16.0),
        top: height - sc(38.0),
        right: (width - pad).max(pad + sc(16.0) + 1),
        bottom: height - sc(12.0),
    };
    let footer = if loading {
        "正在等待被控端响应，通常不超过 15 秒；可按 Esc 关闭本窗口。"
    } else {
        "可按 Esc 或点击右上角 × 关闭本窗口；关闭后可在远程桌面面板重试。"
    };
    let mut foot_w: Vec<u16> = footer.encode_utf16().collect();
    let _ = DrawTextW(
        dc,
        &mut foot_w,
        &mut foot_rc,
        DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
    );

    let _ = SelectObject(dc, old_font);
    let _ = DeleteObject(HGDIOBJ(heading_font.0));
    let _ = DeleteObject(HGDIOBJ(body_font.0));
    let _ = DeleteObject(HGDIOBJ(small_font.0));
    let _ = EndPaint(hwnd, &ps);
}
