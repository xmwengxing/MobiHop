//! Windows 无驱动双模式防窥隐私屏（`WDA_EXCLUDEFROMCAPTURE`）与 `BlockInput` 本地键鼠锁定。
//!
//! 双模式：
//! - `PrivacyScreenMode::DisplayOff`（关闭显示）：纯黑 `RGB(0,0,0)` 无文字全屏置顶遮罩，远端 DXGI 采集不受影响，
//!   远端键鼠操作不会唤醒或闪烁；
//! - `PrivacyScreenMode::Screensaver`（隐私屏保）：深空暗色保护屏保（居中安全状态卡片 + 实时时钟 + 轻微防烧屏漂移），
//!   同样经 `WDA_EXCLUDEFROMCAPTURE` 对远端完全透明。
//!
//! 全部 Win32 GUI/GDI API 均经 `LoadLibraryW("user32.dll" / "gdi32.dll")` 动态加载，不引入静态导入，
//! 保持 Session 0 / 非交互会话安全。

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows::core::{s, w, PCSTR, PCWSTR};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};

use crate::privacy::{InputLockBackend, LocalInputLockGuard, PrivacyScreenMode};

const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const LWA_ALPHA: u32 = 0x0000_0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_HOTKEY: u32 = 0x0312;
const PM_REMOVE: u32 = 0x0001;
const MOD_ALT: u32 = 0x0001;
const MOD_CONTROL: u32 = 0x0002;
const MOD_SHIFT: u32 = 0x0004;
const VK_P: u32 = 0x50;
const HOTKEY_EMERGENCY_ID: i32 = 0x4D52;
const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;
const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const TRANSPARENT_BK: i32 = 1;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const FW_NORMAL: i32 = 400;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const DEFAULT_CHARSET: u32 = 1;
const CLEARTYPE_QUALITY: u32 = 5;

const PRIVACY_CLASS_NAME: PCWSTR = w!("MobiHopPrivacyCurtainClass");

static ACTIVE_MODE: AtomicU8 = AtomicU8::new(0);
static SCREENSAVER_TICK: AtomicU64 = AtomicU64::new(0);
static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
/// 本地紧急逃生热键 `Ctrl+Alt+Shift+P` 是否注册成功（失败时 UI 不得宣称可按热键退出）。
static HOTKEY_REGISTERED: AtomicBool = AtomicBool::new(false);
/// 隐私屏保自定义海报（解码后的 BGRA 位图）；仅在启动遮罩时由配置路径解码一次。
static CURTAIN_IMAGE: OnceLock<Mutex<Option<Arc<crate::privacy_image::DecodedImage>>>> =
    OnceLock::new();
const SRCCOPY: u32 = 0x00CC_0020;
const BI_RGB: u32 = 0;

fn curtain_image_slot() -> &'static Mutex<Option<Arc<crate::privacy_image::DecodedImage>>> {
    CURTAIN_IMAGE.get_or_init(|| Mutex::new(None))
}

/// 当前会话是否已成功注册隐私屏紧急逃生热键。
pub fn emergency_hotkey_registered() -> bool {
    HOTKEY_REGISTERED.load(Ordering::Acquire)
}

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_pels_per_meter: i32,
    y_pels_per_meter: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: *mut c_void,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct WndClassW {
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: PCWSTR,
    lpsz_class_name: PCWSTR,
}

#[repr(C)]
struct Msg {
    hwnd: *mut c_void,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

type BlockInputFn = unsafe extern "system" fn(i32) -> i32;
type GetSystemMetricsFn = unsafe extern "system" fn(i32) -> i32;
type RegisterClassWFn = unsafe extern "system" fn(*const WndClassW) -> u16;
type DefWindowProcWFn = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;
type CreateWindowExWFn = unsafe extern "system" fn(
    u32,
    PCWSTR,
    PCWSTR,
    u32,
    i32,
    i32,
    i32,
    i32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;
type DestroyWindowFn = unsafe extern "system" fn(*mut c_void) -> i32;
type SetLayeredWindowAttributesFn = unsafe extern "system" fn(*mut c_void, u32, u8, u32) -> i32;
type SetWindowDisplayAffinityFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type SetWindowPosFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, i32, i32, i32, i32, u32) -> i32;
type PostMessageWFn = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> i32;
type PeekMessageWFn = unsafe extern "system" fn(*mut Msg, *mut c_void, u32, u32, u32) -> i32;
type TranslateMessageFn = unsafe extern "system" fn(*const Msg) -> i32;
type DispatchMessageWFn = unsafe extern "system" fn(*const Msg) -> isize;
type RegisterHotKeyFn = unsafe extern "system" fn(*mut c_void, i32, u32, u32) -> i32;
type UnregisterHotKeyFn = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type BeginPaintFn = unsafe extern "system" fn(*mut c_void, *mut PaintStruct) -> *mut c_void;
type EndPaintFn = unsafe extern "system" fn(*mut c_void, *const PaintStruct) -> i32;
type GetClientRectFn = unsafe extern "system" fn(*mut c_void, *mut Rect) -> i32;
type FillRectFn = unsafe extern "system" fn(*mut c_void, *const Rect, *mut c_void) -> i32;
type FrameRectFn = unsafe extern "system" fn(*mut c_void, *const Rect, *mut c_void) -> i32;
type InvalidateRectFn = unsafe extern "system" fn(*mut c_void, *const Rect, i32) -> i32;
type DrawTextWFn = unsafe extern "system" fn(*mut c_void, *const u16, i32, *mut Rect, u32) -> i32;

type CreateSolidBrushFn = unsafe extern "system" fn(u32) -> *mut c_void;
type DeleteObjectFn = unsafe extern "system" fn(*mut c_void) -> i32;
type StretchDIBitsFn = unsafe extern "system" fn(
    *mut c_void,
    i32,
    i32,
    i32,
    i32,
    i32,
    i32,
    i32,
    i32,
    *const c_void,
    *const c_void,
    u32,
    u32,
) -> i32;
type SelectObjectFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> *mut c_void;
type SetBkModeFn = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type SetTextColorFn = unsafe extern "system" fn(*mut c_void, u32) -> u32;
type CreateFontWFn = unsafe extern "system" fn(
    i32,
    i32,
    i32,
    i32,
    i32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    PCWSTR,
) -> *mut c_void;

struct PrivacyUser32Api {
    block_input: Option<BlockInputFn>,
    get_system_metrics: GetSystemMetricsFn,
    register_class: RegisterClassWFn,
    def_window_proc: DefWindowProcWFn,
    create_window_ex: CreateWindowExWFn,
    destroy_window: DestroyWindowFn,
    set_layered_attrs: SetLayeredWindowAttributesFn,
    set_display_affinity: Option<SetWindowDisplayAffinityFn>,
    set_window_pos: SetWindowPosFn,
    post_message: PostMessageWFn,
    peek_message: PeekMessageWFn,
    translate_message: TranslateMessageFn,
    dispatch_message: DispatchMessageWFn,
    register_hotkey: Option<RegisterHotKeyFn>,
    unregister_hotkey: Option<UnregisterHotKeyFn>,
    begin_paint: BeginPaintFn,
    end_paint: EndPaintFn,
    get_client_rect: GetClientRectFn,
    fill_rect: FillRectFn,
    frame_rect: FrameRectFn,
    invalidate_rect: InvalidateRectFn,
    draw_text: DrawTextWFn,
    create_solid_brush: CreateSolidBrushFn,
    delete_object: DeleteObjectFn,
    select_object: SelectObjectFn,
    set_bk_mode: SetBkModeFn,
    set_text_color: SetTextColorFn,
    create_font: CreateFontWFn,
    stretch_dib_bits: Option<StretchDIBitsFn>,
}

unsafe fn sym<T: Copy>(module: HMODULE, name: PCSTR) -> Option<T> {
    let p = GetProcAddress(module, name)?;
    Some(std::mem::transmute_copy::<_, T>(&p))
}

fn api() -> Option<&'static PrivacyUser32Api> {
    static API: OnceLock<Option<PrivacyUser32Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let user = LoadLibraryW(w!("user32.dll")).ok()?;
        let gdi = LoadLibraryW(w!("gdi32.dll")).ok()?;
        Some(PrivacyUser32Api {
            block_input: sym(user, s!("BlockInput")),
            get_system_metrics: sym(user, s!("GetSystemMetrics"))?,
            register_class: sym(user, s!("RegisterClassW"))?,
            def_window_proc: sym(user, s!("DefWindowProcW"))?,
            create_window_ex: sym(user, s!("CreateWindowExW"))?,
            destroy_window: sym(user, s!("DestroyWindow"))?,
            set_layered_attrs: sym(user, s!("SetLayeredWindowAttributes"))?,
            set_display_affinity: sym(user, s!("SetWindowDisplayAffinity")),
            set_window_pos: sym(user, s!("SetWindowPos"))?,
            post_message: sym(user, s!("PostMessageW"))?,
            peek_message: sym(user, s!("PeekMessageW"))?,
            translate_message: sym(user, s!("TranslateMessage"))?,
            dispatch_message: sym(user, s!("DispatchMessageW"))?,
            register_hotkey: sym(user, s!("RegisterHotKey")),
            unregister_hotkey: sym(user, s!("UnregisterHotKey")),
            begin_paint: sym(user, s!("BeginPaint"))?,
            end_paint: sym(user, s!("EndPaint"))?,
            get_client_rect: sym(user, s!("GetClientRect"))?,
            fill_rect: sym(user, s!("FillRect"))?,
            frame_rect: sym(user, s!("FrameRect"))?,
            invalidate_rect: sym(user, s!("InvalidateRect"))?,
            draw_text: sym(user, s!("DrawTextW"))?,
            create_solid_brush: sym(gdi, s!("CreateSolidBrush"))?,
            delete_object: sym(gdi, s!("DeleteObject"))?,
            select_object: sym(gdi, s!("SelectObject"))?,
            set_bk_mode: sym(gdi, s!("SetBkMode"))?,
            set_text_color: sym(gdi, s!("SetTextColor"))?,
            create_font: sym(gdi, s!("CreateFontW"))?,
            stretch_dib_bits: sym(gdi, s!("StretchDIBits")),
        })
    })
    .as_ref()
}

fn format_local_hms() -> String {
    // 使用本地偏移近似不可用时退回 UTC；Windows GetLocalTime 可零依赖拿到本机时间。
    #[repr(C)]
    #[derive(Default)]
    struct SystemTimeWin {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        millis: u16,
    }
    type GetLocalTimeFn = unsafe extern "system" fn(*mut SystemTimeWin);
    static GET_LOCAL_TIME: OnceLock<Option<GetLocalTimeFn>> = OnceLock::new();
    if let Some(f) = *GET_LOCAL_TIME.get_or_init(|| unsafe {
        let k32 = LoadLibraryW(w!("kernel32.dll")).ok()?;
        sym(k32, s!("GetLocalTime"))
    }) {
        let mut st = SystemTimeWin::default();
        unsafe { f(&mut st) };
        return format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second);
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!(
        "{:02}:{:02}:{:02}",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
}

unsafe fn draw_centered_text(
    a: &PrivacyUser32Api,
    hdc: *mut c_void,
    text: &str,
    rect: &mut Rect,
    color: u32,
    height: i32,
    weight: i32,
) {
    let font = (a.create_font)(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        0,
        0,
        CLEARTYPE_QUALITY,
        0,
        w!("Microsoft YaHei UI"),
    );
    let prev = if !font.is_null() {
        (a.select_object)(hdc, font)
    } else {
        ptr::null_mut()
    };
    let _ = (a.set_text_color)(hdc, color);
    let wide: Vec<u16> = text.encode_utf16().collect();
    let _ = (a.draw_text)(
        hdc,
        wide.as_ptr(),
        wide.len() as i32,
        rect,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );
    if !prev.is_null() {
        let _ = (a.select_object)(hdc, prev);
    }
    if !font.is_null() {
        let _ = (a.delete_object)(font);
    }
}

/// 把自定义海报等比缩放居中绘制到遮罩；成功返回 `true`。
unsafe fn draw_custom_image(
    a: &PrivacyUser32Api,
    hdc: *mut c_void,
    rc: &Rect,
    img: &crate::privacy_image::DecodedImage,
) -> bool {
    let Some(f) = a.stretch_dib_bits else {
        return false;
    };
    let (w, h) = ((rc.right - rc.left).max(1), (rc.bottom - rc.top).max(1));
    let iw = img.width as i32;
    let ih = img.height as i32;
    if iw <= 0 || ih <= 0 {
        return false;
    }
    // 等比适配（contain）：计算目标矩形并居中，避免拉伸变形。
    let scale = (w as f64 / iw as f64).min(h as f64 / ih as f64);
    let dw = ((iw as f64 * scale).round() as i32).max(1);
    let dh = ((ih as f64 * scale).round() as i32).max(1);
    let dx = rc.left + (w - dw) / 2;
    let dy = rc.top + (h - dh) / 2;
    let bih = BitmapInfoHeader {
        size: std::mem::size_of::<BitmapInfoHeader>() as u32,
        width: iw,
        // 负高度表示 top-down BGRA 缓冲区。
        height: -ih,
        planes: 1,
        bit_count: 32,
        compression: BI_RGB,
        size_image: (iw as u32).saturating_mul(ih as u32).saturating_mul(4),
        ..Default::default()
    };
    let copied = (f)(
        hdc,
        dx,
        dy,
        dw,
        dh,
        0,
        0,
        iw,
        ih,
        img.bgra.as_ptr() as *const c_void,
        &bih as *const _ as *const c_void,
        0,
        SRCCOPY,
    );
    copied != 0
}

unsafe fn paint_curtain(a: &PrivacyUser32Api, hwnd: *mut c_void) {
    let mut ps = std::mem::zeroed::<PaintStruct>();
    let hdc = (a.begin_paint)(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }
    let mut rc = Rect::default();
    let _ = (a.get_client_rect)(hwnd, &mut rc);
    let mode = PrivacyScreenMode::from_u8(ACTIVE_MODE.load(Ordering::Acquire));

    match mode {
        PrivacyScreenMode::Screensaver => {
            // 深空暗色背景 + 居中安全状态卡片 + 实时时钟 + 轻微防烧屏漂移
            let bg = (a.create_solid_brush)(rgb(7, 11, 20));
            if !bg.is_null() {
                let _ = (a.fill_rect)(hdc, &rc, bg);
                let _ = (a.delete_object)(bg);
            }
            let _ = (a.set_bk_mode)(hdc, TRANSPARENT_BK);

            // Phase 3：配置了自定义本地海报时优先绘制海报（BMP/PNG，等比居中），
            // 底部保留退出提示；未配置或解码失败则回退到内置深空卡片。
            let custom = curtain_image_slot()
                .lock()
                .ok()
                .and_then(|slot| slot.clone());
            if let Some(img) = custom {
                if draw_custom_image(a, hdc, &rc, &img) {
                    let mut hint_rc = Rect {
                        left: rc.left + 12,
                        top: rc.bottom - 40,
                        right: rc.right - 12,
                        bottom: rc.bottom - 12,
                    };
                    draw_centered_text(
                        a,
                        hdc,
                        "MobiHop 隐私屏保 · 本机退出 Ctrl+Alt+Shift+P",
                        &mut hint_rc,
                        rgb(226, 232, 240),
                        -15,
                        FW_SEMIBOLD,
                    );
                    let _ = (a.end_paint)(hwnd, &ps);
                    return;
                }
            }

            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);
            let tick = SCREENSAVER_TICK.load(Ordering::Relaxed);
            // 每 60 秒循环 ±24 px 温和漂移，避免长时间显示导致烧屏
            let phase = (tick % 60) as f64 / 60.0 * std::f64::consts::TAU;
            let dx = (phase.sin() * 24.0).round() as i32;
            let dy = (phase.cos() * 16.0).round() as i32;

            let card_w = 560.min((w - 40).max(280));
            let card_h = 260.min((h - 40).max(180));
            let cx = rc.left + (w - card_w) / 2 + dx;
            let cy = rc.top + (h - card_h) / 2 + dy;
            let card_rc = Rect {
                left: cx,
                top: cy,
                right: cx + card_w,
                bottom: cy + card_h,
            };

            let card_bg = (a.create_solid_brush)(rgb(15, 23, 42));
            if !card_bg.is_null() {
                let _ = (a.fill_rect)(hdc, &card_rc, card_bg);
                let _ = (a.delete_object)(card_bg);
            }
            let border = (a.create_solid_brush)(rgb(56, 189, 248));
            if !border.is_null() {
                let _ = (a.frame_rect)(hdc, &card_rc, border);
                let _ = (a.delete_object)(border);
            }

            let mut badge_rc = Rect {
                left: cx + 20,
                top: cy + 28,
                right: cx + card_w - 20,
                bottom: cy + 62,
            };
            draw_centered_text(
                a,
                hdc,
                "MobiHop 隐私屏保保护中",
                &mut badge_rc,
                rgb(56, 189, 248),
                -22,
                FW_BOLD,
            );

            let clock = format_local_hms();
            let mut clock_rc = Rect {
                left: cx + 20,
                top: cy + 70,
                right: cx + card_w - 20,
                bottom: cy + 148,
            };
            draw_centered_text(
                a,
                hdc,
                &clock,
                &mut clock_rc,
                rgb(248, 250, 252),
                -56,
                FW_SEMIBOLD,
            );

            let mut sub_rc = Rect {
                left: cx + 20,
                top: cy + 156,
                right: cx + card_w - 20,
                bottom: cy + 190,
            };
            draw_centered_text(
                a,
                hdc,
                "远程桌面会话已启用现场防窥 · 远端控制画面不受影响",
                &mut sub_rc,
                rgb(203, 213, 225),
                -16,
                FW_NORMAL,
            );

            let mut hint_rc = Rect {
                left: cx + 20,
                top: cy + 204,
                right: cx + card_w - 20,
                bottom: cy + 236,
            };
            draw_centered_text(
                a,
                hdc,
                "本机紧急退出快捷键：Ctrl + Alt + Shift + P",
                &mut hint_rc,
                rgb(148, 163, 184),
                -14,
                FW_NORMAL,
            );
        }
        PrivacyScreenMode::DisplayOff | PrivacyScreenMode::Off => {
            // 纯黑息屏防窥：RGB(0,0,0) 无任何文字与图案
            let black = (a.create_solid_brush)(rgb(0, 0, 0));
            if !black.is_null() {
                let _ = (a.fill_rect)(hdc, &rc, black);
                let _ = (a.delete_object)(black);
            }
        }
    }

    let _ = (a.end_paint)(hwnd, &ps);
}

unsafe extern "system" fn privacy_wnd_proc(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let Some(a) = api() else {
        return 0;
    };
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_curtain(a, hwnd);
            0
        }
        _ => (a.def_window_proc)(hwnd, msg, wparam, lparam),
    }
}

/// 无驱动防窥隐私屏句柄：支持「关闭显示 / 隐私屏保」双模式与零闪烁热切换，
/// Drop 时自动发送关闭消息并销毁全屏防窥遮罩。
pub struct WinPrivacyCurtain {
    stop: Arc<AtomicBool>,
    hwnd_raw: Arc<AtomicIsize>,
    mode: Arc<AtomicU8>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WinPrivacyCurtain {
    /// 启动默认「关闭显示（纯黑）」防窥隐私屏。
    pub fn start() -> Result<Self, String> {
        Self::start_with_mode(PrivacyScreenMode::DisplayOff)
    }

    /// 按指定模式启动覆盖整个虚拟桌面的防窥遮罩（`WDA_EXCLUDEFROMCAPTURE`，远端 DXGI 采集不受影响）。
    /// 本地用户按 `Ctrl+Alt+Shift+P` 可随时紧急退出。
    pub fn start_with_mode(initial_mode: PrivacyScreenMode) -> Result<Self, String> {
        Self::start_with_options(initial_mode, None)
    }

    /// Phase 3：按指定模式与可选自定义海报（BMP/PNG）启动防窥遮罩。
    pub fn start_with_options(
        initial_mode: PrivacyScreenMode,
        image_path: Option<&Path>,
    ) -> Result<Self, String> {
        let initial_mode = if initial_mode == PrivacyScreenMode::Off {
            PrivacyScreenMode::DisplayOff
        } else {
            initial_mode
        };
        if let Ok(mut slot) = curtain_image_slot().lock() {
            *slot = match image_path {
                Some(path) => match crate::privacy_image::load_privacy_image(path) {
                    Ok(img) => Some(Arc::new(img)),
                    Err(e) => {
                        crate::log_diag(&format!(
                            "[rd-privacy] custom image rejected, falling back to built-in card: {e}"
                        ));
                        None
                    }
                },
                None => None,
            };
        }
        let a = api().ok_or_else(|| "user32.dll / gdi32.dll unavailable".to_string())?;
        if a.set_display_affinity.is_none() {
            return Err("SetWindowDisplayAffinity unavailable (requires Windows 10 2004+)".into());
        }
        ACTIVE_MODE.store(initial_mode.to_u8(), Ordering::Release);
        SCREENSAVER_TICK.store(0, Ordering::Relaxed);

        let stop = Arc::new(AtomicBool::new(false));
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let mode_atom = Arc::new(AtomicU8::new(initial_mode.to_u8()));
        let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();

        let stop_t = stop.clone();
        let hwnd_t = hwnd_raw.clone();
        let mode_t = mode_atom.clone();
        let thread = std::thread::Builder::new()
            .name("mrd-privacy-curtain".into())
            .spawn(move || unsafe {
                let Some(a) = api() else {
                    let _ = tx.send(Err("user32.dll unavailable".into()));
                    return;
                };
                let hinst = GetModuleHandleW(None)
                    .map(|h| h.0)
                    .unwrap_or(ptr::null_mut());
                if !CLASS_REGISTERED.swap(true, Ordering::AcqRel) {
                    let wc = WndClassW {
                        style: 0,
                        lpfn_wnd_proc: privacy_wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hinst,
                        h_icon: ptr::null_mut(),
                        h_cursor: ptr::null_mut(),
                        hbr_background: ptr::null_mut(),
                        lpsz_menu_name: PCWSTR::null(),
                        lpsz_class_name: PRIVACY_CLASS_NAME,
                    };
                    let _ = (a.register_class)(&wc);
                }

                let vx = (a.get_system_metrics)(SM_XVIRTUALSCREEN);
                let vy = (a.get_system_metrics)(SM_YVIRTUALSCREEN);
                let vw = (a.get_system_metrics)(SM_CXVIRTUALSCREEN).max(1);
                let vh = (a.get_system_metrics)(SM_CYVIRTUALSCREEN).max(1);

                let hwnd = (a.create_window_ex)(
                    WS_EX_TOPMOST
                        | WS_EX_LAYERED
                        | WS_EX_TRANSPARENT
                        | WS_EX_TOOLWINDOW
                        | WS_EX_NOACTIVATE,
                    PRIVACY_CLASS_NAME,
                    w!("MobiHop Privacy Curtain"),
                    // P2-7：先隐藏创建并设置 WDA_EXCLUDEFROMCAPTURE，再显示，避免首帧黑闪。
                    WS_POPUP,
                    vx,
                    vy,
                    vw,
                    vh,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                if hwnd.is_null() {
                    let _ = tx.send(Err("CreateWindowExW failed for privacy curtain".into()));
                    return;
                }
                let _ = (a.set_layered_attrs)(hwnd, 0, 255, LWA_ALPHA);
                if let Some(set_aff) = a.set_display_affinity {
                    if set_aff(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0 {
                        let _ = (a.destroy_window)(hwnd);
                        let _ = tx.send(Err(
                            "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) rejected".into(),
                        ));
                        return;
                    }
                }
                let _ = (a.set_window_pos)(
                    hwnd,
                    HWND_TOPMOST as *mut c_void,
                    vx,
                    vy,
                    vw,
                    vh,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
                let _ = (a.invalidate_rect)(hwnd, ptr::null(), 1);
                let mut hotkey_ok = false;
                if let Some(reg) = a.register_hotkey {
                    hotkey_ok = reg(
                        hwnd,
                        HOTKEY_EMERGENCY_ID,
                        MOD_CONTROL | MOD_ALT | MOD_SHIFT,
                        VK_P,
                    ) != 0;
                }
                HOTKEY_REGISTERED.store(hotkey_ok, Ordering::Release);
                hwnd_t.store(hwnd as isize, Ordering::Release);
                let _ = tx.send(Ok(()));

                let mut msg = std::mem::zeroed::<Msg>();
                let mut last_refresh = std::time::Instant::now();
                let mut last_mode = mode_t.load(Ordering::Acquire);
                while !stop_t.load(Ordering::Relaxed) {
                    while (a.peek_message)(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {
                        if msg.message == WM_CLOSE || msg.message == WM_HOTKEY {
                            stop_t.store(true, Ordering::SeqCst);
                            break;
                        }
                        let _ = (a.translate_message)(&msg);
                        let _ = (a.dispatch_message)(&msg);
                    }
                    let cur_mode = mode_t.load(Ordering::Acquire);
                    if cur_mode != last_mode {
                        last_mode = cur_mode;
                        ACTIVE_MODE.store(cur_mode, Ordering::Release);
                        let _ = (a.invalidate_rect)(hwnd, ptr::null(), 1);
                    }
                    // 每秒保活置顶、跟踪虚拟桌面分辨率变化并刷新屏保时钟
                    if last_refresh.elapsed() >= Duration::from_secs(1) {
                        last_refresh = std::time::Instant::now();
                        let nvx = (a.get_system_metrics)(SM_XVIRTUALSCREEN);
                        let nvy = (a.get_system_metrics)(SM_YVIRTUALSCREEN);
                        let nvw = (a.get_system_metrics)(SM_CXVIRTUALSCREEN).max(1);
                        let nvh = (a.get_system_metrics)(SM_CYVIRTUALSCREEN).max(1);
                        let _ = (a.set_window_pos)(
                            hwnd,
                            HWND_TOPMOST as *mut c_void,
                            nvx,
                            nvy,
                            nvw,
                            nvh,
                            SWP_NOACTIVATE | SWP_SHOWWINDOW,
                        );
                        if PrivacyScreenMode::from_u8(cur_mode) == PrivacyScreenMode::Screensaver {
                            SCREENSAVER_TICK.fetch_add(1, Ordering::Relaxed);
                            let _ = (a.invalidate_rect)(hwnd, ptr::null(), 0);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if let Some(unreg) = a.unregister_hotkey {
                    let _ = unreg(hwnd, HOTKEY_EMERGENCY_ID);
                }
                let _ = (a.destroy_window)(hwnd);
                hwnd_t.store(0, Ordering::Release);
                HOTKEY_REGISTERED.store(false, Ordering::Release);
                ACTIVE_MODE.store(PrivacyScreenMode::Off.to_u8(), Ordering::Release);
                if let Ok(mut slot) = curtain_image_slot().lock() {
                    *slot = None;
                }
            })
            .map_err(|e| format!("spawn privacy curtain thread failed: {e}"))?;

        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(Self {
                stop,
                hwnd_raw,
                mode: mode_atom,
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                stop.store(true, Ordering::SeqCst);
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                Err("privacy curtain startup timed out".into())
            }
        }
    }

    /// 零闪烁切换隐私屏模式（`DisplayOff` ↔ `Screensaver`）。
    pub fn set_mode(&self, new_mode: PrivacyScreenMode) {
        if new_mode == PrivacyScreenMode::Off {
            return;
        }
        self.mode.store(new_mode.to_u8(), Ordering::Release);
        ACTIVE_MODE.store(new_mode.to_u8(), Ordering::Release);
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            if let Some(a) = api() {
                unsafe {
                    let _ = (a.invalidate_rect)(raw as *mut c_void, ptr::null(), 1);
                }
            }
        }
    }

    pub fn mode(&self) -> PrivacyScreenMode {
        if !self.is_active() {
            PrivacyScreenMode::Off
        } else {
            PrivacyScreenMode::from_u8(self.mode.load(Ordering::Acquire))
        }
    }

    pub fn is_active(&self) -> bool {
        !self.stop.load(Ordering::Acquire) && self.hwnd_raw.load(Ordering::Acquire) != 0
    }
}

impl Drop for WinPrivacyCurtain {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            if let Some(a) = api() {
                unsafe {
                    let _ = (a.post_message)(raw as *mut c_void, WM_CLOSE, 0, 0);
                }
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

enum LockCmd {
    Unlock(std::sync::mpsc::SyncSender<Result<(), String>>),
}

/// P0-5：`BlockInput` 强制要求加锁与解锁在同一 OS 线程执行。经过 `.await` 后
/// 收权/断线清理会被调度到其他 Tokio 工作线程，跨线程 `BlockInput(0)` 静默失败会把被控机
/// 键鼠永久锁死。这里为锁定建立专属 OS 线程，加锁/解锁/兜底释放全部在该线程执行。
pub struct WinInputLockBackend {
    tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<LockCmd>>>,
    thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl WinInputLockBackend {
    fn new() -> Self {
        Self {
            tx: std::sync::Mutex::new(None),
            thread: std::sync::Mutex::new(None),
        }
    }
}

impl Drop for WinInputLockBackend {
    fn drop(&mut self) {
        // 先发解锁命令；无论成功与否，关闭通道后锁定线程会自行退出并触发系统自动解锁兜底。
        let _ = self.set_locked_inner(false);
        if let Ok(mut tx) = self.tx.lock() {
            drop(tx.take());
        }
        if let Ok(mut t) = self.thread.lock() {
            if let Some(h) = t.take() {
                let _ = h.join();
            }
        }
    }
}

impl WinInputLockBackend {
    fn set_locked_inner(&self, locked: bool) -> Result<(), String> {
        if locked {
            let mut guard = self
                .tx
                .lock()
                .map_err(|_| "input lock mutex poisoned".to_string())?;
            if guard.is_some() {
                return Ok(());
            }
            let a = api().ok_or_else(|| "user32.dll unavailable".to_string())?;
            let f = a
                .block_input
                .ok_or_else(|| "BlockInput unavailable".to_string())?;
            let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<LockCmd>();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
            let handle = std::thread::Builder::new()
                .name("mrd-input-lock".into())
                .spawn(move || {
                    let ok = unsafe { f(1) };
                    if ok == 0 {
                        let _ = ready_tx.send(Err(
                            "requires_elevation: BlockInput requires administrator privileges"
                                .into(),
                        ));
                        return;
                    }
                    let _ = ready_tx.send(Ok(()));
                    // 阻塞等待解锁命令；若发送端被直接丢弃也落到下方兜底解锁后退出。
                    if let Ok(LockCmd::Unlock(rep)) = cmd_rx.recv() {
                        let un_ok = unsafe { f(0) };
                        let r = if un_ok != 0 {
                            Ok(())
                        } else {
                            Err("BlockInput(0) unlock failed on lock thread".to_string())
                        };
                        let _ = rep.send(r);
                        return;
                    }
                    let _ = unsafe { f(0) };
                })
                .map_err(|e| format!("spawn input lock thread failed: {e}"))?;
            match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Ok(())) => {
                    *guard = Some(cmd_tx);
                    if let Ok(mut t) = self.thread.lock() {
                        *t = Some(handle);
                    }
                    Ok(())
                }
                Ok(Err(e)) => {
                    let _ = handle.join();
                    Err(e)
                }
                Err(_) => {
                    // 超时：丢弃 sender 让线程兜底解锁退出，不把系统留在锁定态。
                    drop(cmd_tx);
                    let _ = handle.join();
                    Err("BlockInput lock thread startup timed out".into())
                }
            }
        } else {
            let sender = self.tx.lock().ok().and_then(|mut g| g.take());
            if let Some(tx) = sender {
                let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
                let _ = tx.send(LockCmd::Unlock(rep_tx));
                let res = match rep_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(r) => r,
                    Err(_) => Err("BlockInput unlock timed out".to_string()),
                };
                drop(tx);
                if let Ok(mut t) = self.thread.lock() {
                    if let Some(h) = t.take() {
                        let _ = h.join();
                    }
                }
                if let Err(e) = &res {
                    crate::log_diag(&format!("[rd-privacy] {e}"));
                }
                res
            } else {
                Ok(())
            }
        }
    }
}

impl InputLockBackend for WinInputLockBackend {
    fn set_locked(&self, locked: bool) -> Result<(), String> {
        self.set_locked_inner(locked)
    }
}

pub fn engage_local_input_lock() -> Result<LocalInputLockGuard<WinInputLockBackend>, String> {
    LocalInputLockGuard::engage(WinInputLockBackend::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires interactive Windows desktop session"]
    fn privacy_curtain_dual_mode_starts_switches_and_drops_cleanly() {
        let c = WinPrivacyCurtain::start_with_mode(PrivacyScreenMode::DisplayOff)
            .expect("start DisplayOff");
        assert!(c.is_active());
        assert_eq!(c.mode(), PrivacyScreenMode::DisplayOff);
        std::thread::sleep(Duration::from_millis(120));

        c.set_mode(PrivacyScreenMode::Screensaver);
        assert_eq!(c.mode(), PrivacyScreenMode::Screensaver);
        std::thread::sleep(Duration::from_millis(120));

        drop(c);
        assert_eq!(
            PrivacyScreenMode::from_u8(ACTIVE_MODE.load(Ordering::Acquire)),
            PrivacyScreenMode::Off
        );
    }
}
