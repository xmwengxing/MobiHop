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
type CGEventKeyboardSetUnicodeStringFn = unsafe extern "C" fn(CGEventRef, usize, *const u16);
type CGEventPostFn = unsafe extern "C" fn(c_int, CGEventRef);
type CGEventCreateScrollWheelEventFn =
    unsafe extern "C" fn(CGEventSourceRef, c_int, u32, i32, ...) -> CGEventRef;
type CGEventSetFlagsFn = unsafe extern "C" fn(CGEventRef, u64);
type CGEventSetIntegerValueFieldFn = unsafe extern "C" fn(CGEventRef, u32, i64);
type CGWarpMouseCursorPositionFn = unsafe extern "C" fn(CGPoint) -> c_int;

/// `CGEventType` 里我们需要的取值。
const LEFT_DOWN: c_int = 1;
const LEFT_UP: c_int = 2;
const RIGHT_DOWN: c_int = 3;
const RIGHT_UP: c_int = 4;
const MOUSE_MOVED: c_int = 5;
const LEFT_DRAGGED: c_int = 6;
const RIGHT_DRAGGED: c_int = 7;
const OTHER_DRAGGED: c_int = 27;
const OTHER_DOWN: c_int = 25;
const OTHER_UP: c_int = 26;
/// `CGEventField::kCGMouseEventButtonNumber` 等常量。
const MOUSE_EVENT_BUTTON_NUMBER: u32 = 3;
const SCROLL_WHEEL1: u32 = 11;
const SCROLL_WHEEL2: u32 = 12;
/// `CGEventFlags` 修饰键掩码。
const FLAG_SHIFT: u64 = 1 << 17;
const FLAG_CONTROL: u64 = 1 << 18;
const FLAG_ALTERNATE: u64 = 1 << 19;
const FLAG_COMMAND: u64 = 1 << 20;
/// `CGEventTapLocation::cghidEventTap`。
const HID_TAP: c_int = 0;
/// `CGEventSourceStateID::hidSystemState`。
const HID_SYSTEM_STATE: c_int = 1;

struct CGEventApi {
    preflight_post: Option<CGPreflightPostEventAccessFn>,
    source_create: CGEventSourceCreateFn,
    create_mouse: CGEventCreateMouseFn,
    create_keyboard: CGEventCreateKeyboardFn,
    set_unicode: Option<CGEventKeyboardSetUnicodeStringFn>,
    create_scroll: Option<CGEventCreateScrollWheelEventFn>,
    set_flags: Option<CGEventSetFlagsFn>,
    set_field: Option<CGEventSetIntegerValueFieldFn>,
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
                set_unicode: sym(h, b"CGEventKeyboardSetUnicodeString\0"),
                create_scroll: sym(h, b"CGEventCreateScrollWheelEvent\0"),
                set_flags: sym(h, b"CGEventSetFlags\0"),
                set_field: sym(h, b"CGEventSetIntegerValueField\0"),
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
    displays: Vec<DisplayInfo>,
    active: std::sync::Arc<std::sync::atomic::AtomicU32>,
    cursor: CGPoint,
    flags: u64,
    pressed: Option<MouseButton>,
    wheel_accum_x: f64,
    wheel_accum_y: f64,
}

impl CGEventInputBackend {
    pub fn for_display(display: &DisplayInfo) -> Result<Self, String> {
        Self::for_displays(
            vec![display.clone()],
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(display.index)),
        )
    }

    pub fn for_displays(
        displays: Vec<DisplayInfo>,
        active: std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) -> Result<Self, String> {
        if api().is_none() {
            return Err("CoreGraphics.framework unavailable".into());
        }
        let d = displays
            .first()
            .ok_or_else(|| "no displays available for CGEvent input".to_string())?;
        Ok(Self {
            cursor: CGPoint {
                x: d.x as f64 + d.width as f64 / 2.0,
                y: d.y as f64 + d.height as f64 / 2.0,
            },
            displays,
            active,
            flags: 0,
            pressed: None,
            wheel_accum_x: 0.0,
            wheel_accum_y: 0.0,
        })
    }

    fn current_display(&self) -> DisplayInfo {
        let idx = self.active.load(std::sync::atomic::Ordering::Acquire);
        self.displays
            .iter()
            .find(|d| d.index == idx)
            .cloned()
            .unwrap_or_else(|| self.displays[0].clone())
    }

    fn absolute(&self, display: &DisplayInfo, nx: f64, ny: f64) -> CGPoint {
        let w = display.width.saturating_sub(1).max(1) as f64;
        let h = display.height.saturating_sub(1).max(1) as f64;
        CGPoint {
            x: display.x as f64 + nx.clamp(0.0, 1.0) * w,
            y: display.y as f64 + ny.clamp(0.0, 1.0) * h,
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
        let display = self.current_display();
        macro_rules! post {
            ($ev:expr) => {
                if !$ev.is_null() {
                    if let Some(set) = a.set_flags {
                        unsafe { set($ev, self.flags) };
                    }
                    unsafe { (a.post)(HID_TAP, $ev) };
                    unsafe { crate::macos::screen::cf_release($ev) };
                }
            };
        }
        let mouse_index = |b: MouseButton| -> i32 {
            match b {
                MouseButton::Left => 0,
                MouseButton::Right => 1,
                MouseButton::Middle => 2,
                MouseButton::Back => 3,
                MouseButton::Forward => 4,
            }
        };
        match event {
            InputEvent::MouseMove { x, y } => {
                let p = self.absolute(&display, *x, *y);
                let (ty, btn) = match self.pressed {
                    Some(MouseButton::Left) => (LEFT_DRAGGED, 0),
                    Some(MouseButton::Right) => (RIGHT_DRAGGED, 1),
                    Some(b) => (OTHER_DRAGGED, mouse_index(b)),
                    None => (MOUSE_MOVED, 0),
                };
                let ev = unsafe { (a.create_mouse)(source, ty, p, btn) };
                post!(ev);
                unsafe { (a.warp)(p) };
                self.cursor = p;
            }
            InputEvent::MouseMoveRel { dx, dy } => {
                let p = CGPoint {
                    x: (self.cursor.x + f64::from(*dx)).clamp(
                        display.x as f64,
                        (display.x + display.width as i32 - 1) as f64,
                    ),
                    y: (self.cursor.y + f64::from(*dy)).clamp(
                        display.y as f64,
                        (display.y + display.height as i32 - 1) as f64,
                    ),
                };
                let (ty, btn) = match self.pressed {
                    Some(MouseButton::Left) => (LEFT_DRAGGED, 0),
                    Some(MouseButton::Right) => (RIGHT_DRAGGED, 1),
                    Some(b) => (OTHER_DRAGGED, mouse_index(b)),
                    None => (MOUSE_MOVED, 0),
                };
                let ev = unsafe { (a.create_mouse)(source, ty, p, btn) };
                post!(ev);
                unsafe { (a.warp)(p) };
                self.cursor = p;
            }
            InputEvent::MouseButton { button, down } => {
                let btn = mouse_index(*button);
                let ty = match (button, down) {
                    (MouseButton::Left, true) => LEFT_DOWN,
                    (MouseButton::Left, false) => LEFT_UP,
                    (MouseButton::Right, true) => RIGHT_DOWN,
                    (MouseButton::Right, false) => RIGHT_UP,
                    (_, true) => OTHER_DOWN,
                    (_, false) => OTHER_UP,
                };
                let ev = unsafe { (a.create_mouse)(source, ty, self.cursor, btn) };
                if !ev.is_null() {
                    if let Some(set) = a.set_field {
                        unsafe { set(ev, MOUSE_EVENT_BUTTON_NUMBER, i64::from(btn)) };
                    }
                }
                post!(ev);
                if *down {
                    self.pressed = Some(*button);
                } else if self.pressed == Some(*button) {
                    self.pressed = None;
                }
            }
            InputEvent::MouseWheel { dx, dy } => {
                if let Some(make) = a.create_scroll {
                    // 单位 1 = line；每格 ±120 记作 1 格，水平/垂直同时存在时一次构造双轴事件。
                    let vert = -(*dy as f64 / 120.0).round() as i32;
                    let horiz = -(*dx as f64 / 120.0).round() as i32;
                    let ev = match (vert != 0, horiz != 0) {
                        (true, true) => unsafe { make(source, 1, 2, vert, horiz) },
                        (true, false) => unsafe { make(source, 1, 1, vert) },
                        (false, true) => unsafe { make(source, 1, 1, horiz) },
                        (false, false) => std::ptr::null_mut(),
                    };
                    if !ev.is_null() {
                        if let Some(set) = a.set_field {
                            if vert != 0 && horiz != 0 {
                                unsafe {
                                    set(ev, SCROLL_WHEEL1, i64::from(vert));
                                    set(ev, SCROLL_WHEEL2, i64::from(horiz));
                                }
                            } else if horiz != 0 {
                                unsafe { set(ev, SCROLL_WHEEL2, i64::from(horiz)) };
                            }
                        }
                        post!(ev);
                    }
                }
            }
            InputEvent::WheelSmooth { dx, dy } => {
                // 统一按浏览器 CSS 像素口径（100px = 120 滚轮单位，+dy 向下、+dx 向右）累积后转整格。
                const PX_PER_NOTCH: f64 = 100.0;
                let ux = self.wheel_accum_x + dx.clamp(-2000.0, 2000.0) * 120.0 / PX_PER_NOTCH;
                let uy = self.wheel_accum_y + dy.clamp(-2000.0, 2000.0) * 120.0 / PX_PER_NOTCH;
                let ix = ux.trunc() as i32;
                let iy = uy.trunc() as i32;
                self.wheel_accum_x = ux - ix as f64;
                self.wheel_accum_y = uy - iy as f64;
                if ix != 0 || iy != 0 {
                    // MouseWheel 约定 dy>0 为向上；浏览器/WheelSmooth dy>0 为向下，故垂直轴取负。
                    let wheel = InputEvent::MouseWheel { dx: ix, dy: -iy };
                    return self.apply(&wheel);
                }
            }
            InputEvent::Pointer { .. } => {
                // macOS 原生后端尚未接入触控/笔注入。
            }
            InputEvent::Key { code, down } => {
                let Some(vk) = dom_code_to_vk(code) else {
                    if !source.is_null() {
                        unsafe { crate::macos::screen::cf_release(source) };
                    }
                    return Ok(());
                };
                let ev = unsafe { (a.create_keyboard)(source, vk, *down) };
                post!(ev);
                // 记录修饰键状态，后续鼠标/键盘事件携带 CGEventFlags，避免远端丢失 Shift/Ctrl/Alt/Cmd。
                let bit = match vk {
                    0x38 | 0x3C => Some(FLAG_SHIFT),
                    0x3B | 0x3E => Some(FLAG_CONTROL),
                    0x3A | 0x3D => Some(FLAG_ALTERNATE),
                    0x37 | 0x36 => Some(FLAG_COMMAND),
                    _ => None,
                };
                if let Some(bit) = bit {
                    if *down {
                        self.flags |= bit;
                    } else {
                        self.flags &= !bit;
                    }
                }
            }
            InputEvent::Text { text } => {
                let Some(set_unicode) = a.set_unicode else {
                    if !source.is_null() {
                        unsafe { crate::macos::screen::cf_release(source) };
                    }
                    return Err("CGEventKeyboardSetUnicodeString unavailable".into());
                };
                // 按完整 Unicode 标量值切块（每块 ≤ 20 个 UTF-16 码元，不拆代理对）。
                let mut chunk: Vec<u16> = Vec::with_capacity(20);
                let emit = |buf: &[u16]| {
                    if buf.is_empty() {
                        return;
                    }
                    for down in [true, false] {
                        let ev = unsafe { (a.create_keyboard)(source, 0, down) };
                        if !ev.is_null() {
                            if let Some(set) = a.set_flags {
                                unsafe { set(ev, 0) };
                            }
                            unsafe {
                                set_unicode(ev, buf.len(), buf.as_ptr());
                                (a.post)(HID_TAP, ev);
                                crate::macos::screen::cf_release(ev);
                            }
                        }
                    }
                };
                for ch in text.chars() {
                    if ch == '\0' {
                        continue;
                    }
                    let mut tmp = [0u16; 2];
                    let encoded = ch.encode_utf16(&mut tmp);
                    if chunk.len() + encoded.len() > 20 {
                        emit(&chunk);
                        chunk.clear();
                    }
                    chunk.extend_from_slice(encoded);
                }
                emit(&chunk);
            }
        }
        if !source.is_null() {
            unsafe { crate::macos::screen::cf_release(source) };
        }
        Ok(())
    }
}
