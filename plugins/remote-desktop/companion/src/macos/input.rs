//! macOS 输入注入：CoreGraphics `CGEvent` / `CGWarpMouseCursorPosition`。
//!
//! 未授予「辅助功能（Accessibility）」权限时 CGEvent 只会静默丢弃；`CGPreflightPostEventAccess`
//! 可在不弹窗的前提下查询，因此这里先探测再注入，权限不足时返回明确错误而不是假成功。

use std::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;

use crate::input::{InputBackend, InputEvent, MouseButton};
use crate::video::DisplayInfo;

use super::screen::CGPoint;

type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;

type CGPreflightPostEventAccessFn = unsafe extern "C" fn() -> bool;
type CGEventSourceCreateFn = unsafe extern "C" fn(c_int) -> CGEventSourceRef;
type CGEventCreateMouseFn =
    unsafe extern "C" fn(CGEventSourceRef, c_int, CGPoint, c_int) -> CGEventRef;
type CGEventCreateKeyboardFn = unsafe extern "C" fn(CGEventSourceRef, u16, bool) -> CGEventRef;
type CGEventPostFn = unsafe extern "C" fn(c_int, CGEventRef);
type CGEventCreateScrollWheelEventFn =
    unsafe extern "C" fn(CGEventSourceRef, c_int, u32, i32) -> CGEventRef;
type CGWarpMouseCursorPositionFn = unsafe extern "C" fn(CGPoint) -> c_int;

/// `CGEventType` 里我们需要的取值。
const MOUSE_MOVED: c_int = 5;
const LEFT_DOWN: c_int = 1;
const LEFT_UP: c_int = 2;
const RIGHT_DOWN: c_int = 3;
const RIGHT_UP: c_int = 4;
const OTHER_DOWN: c_int = 25;
const OTHER_UP: c_int = 26;
/// `CGEventTapLocation::cghidEventTap`。
const HID_TAP: c_int = 0;
/// `CGEventSourceStateID::hidSystemState`。
const HID_SYSTEM_STATE: c_int = 1;
/// `CGMouseButton::left`。
const LEFT_BUTTON: c_int = 0;

struct CGEventApi {
    preflight_post: Option<CGPreflightPostEventAccessFn>,
    source_create: CGEventSourceCreateFn,
    create_mouse: CGEventCreateMouseFn,
    create_keyboard: CGEventCreateKeyboardFn,
    create_scroll: Option<CGEventCreateScrollWheelEventFn>,
    post: CGEventPostFn,
    warp: CGWarpMouseCursorPositionFn,
}

unsafe fn sym<T: Copy>(handle: *mut std::ffi::c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut std::ffi::c_void, T>(&p))
    }
}

fn api() -> Option<&'static CGEventApi> {
    static API: OnceLock<Option<CGEventApi>> = OnceLock::new();
    API.get_or_init(|| {
        const PATH: &[u8] = b"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics\0";
        let h = unsafe { libc::dlopen(PATH.as_ptr() as *const c_char, libc::RTLD_NOW) };
        if h.is_null() {
            return None;
        }
        unsafe {
            Some(CGEventApi {
                preflight_post: sym(h, b"CGPreflightPostEventAccess\0"),
                source_create: sym(h, b"CGEventSourceCreate\0")?,
                create_mouse: sym(h, b"CGEventCreateMouseEvent\0")?,
                create_keyboard: sym(h, b"CGEventCreateKeyboardEvent\0")?,
                create_scroll: sym(h, b"CGEventCreateScrollWheelEvent\0"),
                post: sym(h, b"CGEventPost\0")?,
                warp: sym(h, b"CGWarpMouseCursorPosition\0")?,
            })
        }
    })
    .as_ref()
}

/// 辅助功能权限是否已授予（查询不会弹窗）。
pub fn accessibility_allowed() -> Option<bool> {
    let a = api();
    match a {
        Some(a) => a.preflight_post.map(|f| unsafe { f() }),
        None => None,
    }
}

/// DOM `KeyboardEvent.code` → macOS 虚拟键码（`kVK_*`）。
///
/// 只覆盖常用按键；返回 `None` 表示本后端不认识该键，调用方按「忽略」处理，
/// 不猜测键码（猜错会在目标机上敲出别的字符）。
pub fn dom_code_to_vk(code: &str) -> Option<u16> {
    if let Some(ch) = code.strip_prefix("Key") {
        return match ch {
            "A" => Some(0x00),
            "B" => Some(0x0B),
            "C" => Some(0x08),
            "D" => Some(0x02),
            "E" => Some(0x0E),
            "F" => Some(0x03),
            "G" => Some(0x05),
            "H" => Some(0x04),
            "I" => Some(0x22),
            "J" => Some(0x26),
            "K" => Some(0x28),
            "L" => Some(0x25),
            "M" => Some(0x2E),
            "N" => Some(0x2D),
            "O" => Some(0x1F),
            "P" => Some(0x23),
            "Q" => Some(0x0C),
            "R" => Some(0x0F),
            "S" => Some(0x01),
            "T" => Some(0x11),
            "U" => Some(0x20),
            "V" => Some(0x09),
            "W" => Some(0x0D),
            "X" => Some(0x07),
            "Y" => Some(0x10),
            "Z" => Some(0x06),
            _ => None,
        };
    }
    if let Some(d) = code.strip_prefix("Digit") {
        return match d {
            "0" => Some(0x1D),
            "1" => Some(0x12),
            "2" => Some(0x13),
            "3" => Some(0x14),
            "4" => Some(0x15),
            "5" => Some(0x17),
            "6" => Some(0x16),
            "7" => Some(0x1A),
            "8" => Some(0x1C),
            "9" => Some(0x19),
            _ => None,
        };
    }
    Some(match code {
        "Enter" => 0x24,
        "NumpadEnter" => 0x4C,
        "Tab" => 0x30,
        "Space" => 0x31,
        "Backspace" => 0x33,
        "Escape" => 0x35,
        "MetaLeft" => 0x37,
        "MetaRight" => 0x36,
        "ShiftLeft" => 0x38,
        "CapsLock" => 0x39,
        "AltLeft" => 0x3A,
        "ControlLeft" => 0x3B,
        "ShiftRight" => 0x3C,
        "AltRight" => 0x3D,
        "ControlRight" => 0x3E,
        "ArrowLeft" => 0x7B,
        "ArrowRight" => 0x7C,
        "ArrowDown" => 0x7D,
        "ArrowUp" => 0x7E,
        "Delete" => 0x75,
        "Home" => 0x73,
        "End" => 0x77,
        "PageUp" => 0x74,
        "PageDown" => 0x79,
        "F1" => 0x7A,
        "F2" => 0x78,
        "F3" => 0x63,
        "F4" => 0x76,
        "F5" => 0x60,
        "F6" => 0x61,
        "F7" => 0x62,
        "F8" => 0x64,
        "F9" => 0x65,
        "F10" => 0x6D,
        "F11" => 0x67,
        "F12" => 0x6F,
        "Minus" => 0x1B,
        "Equal" => 0x18,
        "BracketLeft" => 0x21,
        "BracketRight" => 0x1E,
        "Backslash" => 0x2A,
        "Semicolon" => 0x29,
        "Quote" => 0x27,
        "Backquote" => 0x32,
        "Comma" => 0x2B,
        "Period" => 0x2F,
        "Slash" => 0x2C,
        _ => return None,
    })
}
/// macOS 输入注入后端（CoreGraphics CGEvent）。
pub struct CGEventInputBackend {
    display: DisplayInfo,
    cursor: CGPoint,
}

impl CGEventInputBackend {
    pub fn for_display(display: &DisplayInfo) -> Result<Self, String> {
        if api().is_none() {
            return Err("CoreGraphics.framework unavailable".into());
        }
        // 目标显示器左上角即虚拟桌面坐标原点偏移。
        Ok(Self {
            display: display.clone(),
            cursor: CGPoint {
                x: display.x as f64 + display.width as f64 / 2.0,
                y: display.y as f64 + display.height as f64 / 2.0,
            },
        })
    }

    fn absolute(&self, nx: f64, ny: f64) -> CGPoint {
        let w = self.display.width.saturating_sub(1).max(1) as f64;
        let h = self.display.height.saturating_sub(1).max(1) as f64;
        CGPoint {
            x: self.display.x as f64 + nx.clamp(0.0, 1.0) * w,
            y: self.display.y as f64 + ny.clamp(0.0, 1.0) * h,
        }
    }
}

impl InputBackend for CGEventInputBackend {
    fn apply(&mut self, event: &InputEvent) -> Result<(), String> {
        let a = api().ok_or_else(|| "CoreGraphics.framework unavailable".to_string())?;
        if a.preflight_post.map(|f| unsafe { f() }) == Some(false) {
            return Err("macOS accessibility (CGEvent post) permission not granted".into());
        }
        let source = unsafe { (a.source_create)(HID_SYSTEM_STATE) };
        macro_rules! post {
            ($ev:expr) => {
                if !$ev.is_null() {
                    unsafe { (a.post)(HID_TAP, $ev) };
                    unsafe { crate::macos::screen::cf_release($ev) };
                }
            };
        }
        match event {
            InputEvent::MouseMove { x, y } => {
                let p = self.absolute(*x, *y);
                let ev = unsafe { (a.create_mouse)(source, MOUSE_MOVED, p, LEFT_BUTTON) };
                post!(ev);
                // CGEvent 只「投递」不动光标，配合 warp 保证指针真到目标位置。
                unsafe { (a.warp)(p) };
                self.cursor = p;
            }
            InputEvent::MouseMoveRel { dx, dy } => {
                let p = CGPoint {
                    x: self.cursor.x + f64::from(*dx),
                    y: self.cursor.y + f64::from(*dy),
                };
                let ev = unsafe { (a.create_mouse)(source, MOUSE_MOVED, p, LEFT_BUTTON) };
                post!(ev);
                unsafe { (a.warp)(p) };
                self.cursor = p;
            }
            InputEvent::MouseButton { button, down } => {
                let (ty, btn) = match (button, down) {
                    (MouseButton::Left, true) => (LEFT_DOWN, LEFT_BUTTON),
                    (MouseButton::Left, false) => (LEFT_UP, LEFT_BUTTON),
                    (MouseButton::Right, true) => (RIGHT_DOWN, 1),
                    (MouseButton::Right, false) => (RIGHT_UP, 1),
                    (_, true) => (OTHER_DOWN, 2),
                    (_, false) => (OTHER_UP, 2),
                };
                let ev = unsafe { (a.create_mouse)(source, ty, self.cursor, btn) };
                post!(ev);
            }
            InputEvent::MouseWheel { dx, dy } => {
                if let Some(make) = a.create_scroll {
                    // 每格 ±120 记作 1 个单位，与 WebView 的 wheel notch 对齐。
                    let wheel = -(*dy as f64 / 120.0).round() as i32;
                    let horiz = (*dx as f64 / 120.0).round() as i32;
                    if wheel != 0 || horiz != 0 {
                        let ev = unsafe { make(source, 0, 1, wheel) };
                        post!(ev);
                    }
                }
            }
            InputEvent::Key { code, down } => {
                let Some(vk) = dom_code_to_vk(code) else {
                    return Ok(());
                };
                let ev = unsafe { (a.create_keyboard)(source, vk, *down) };
                post!(ev);
            }
        }
        if !source.is_null() {
            unsafe { crate::macos::screen::cf_release(source) };
        }
        Ok(())
    }
}
