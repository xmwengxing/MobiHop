//! Linux X11 XTest 输入注入后端（运行时 `dlopen` `libX11.so.6` + `libXtst.so.6`）。

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr;
use std::sync::OnceLock;

use crate::input::{InputBackend, InputEvent, MouseButton};
use crate::video::DisplayInfo;

type XOpenDisplayFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type XCloseDisplayFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type XFlushFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type XKeysymToKeycodeFn = unsafe extern "C" fn(*mut c_void, c_ulong) -> u8;
type XTestFakeMotionFn = unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_ulong) -> c_int;
type XTestFakeRelMotionFn = unsafe extern "C" fn(*mut c_void, c_int, c_int, c_ulong) -> c_int;
type XTestFakeButtonFn = unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int;
type XTestFakeKeyFn = unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int;

struct XTestApi {
    open_display: XOpenDisplayFn,
    close_display: XCloseDisplayFn,
    flush: XFlushFn,
    keysym_to_keycode: XKeysymToKeycodeFn,
    fake_motion: XTestFakeMotionFn,
    fake_rel_motion: Option<XTestFakeRelMotionFn>,
    fake_button: XTestFakeButtonFn,
    fake_key: XTestFakeKeyFn,
}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn xtest_api() -> Option<&'static XTestApi> {
    static API: OnceLock<Option<XTestApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let x11 = libc::dlopen(c"libX11.so.6".as_ptr(), libc::RTLD_NOW);
        let xtst = libc::dlopen(c"libXtst.so.6".as_ptr(), libc::RTLD_NOW);
        if x11.is_null() || xtst.is_null() {
            return None;
        }
        Some(XTestApi {
            open_display: dl_sym(x11, b"XOpenDisplay\0")?,
            close_display: dl_sym(x11, b"XCloseDisplay\0")?,
            flush: dl_sym(x11, b"XFlush\0")?,
            keysym_to_keycode: dl_sym(x11, b"XKeysymToKeycode\0")?,
            fake_motion: dl_sym(xtst, b"XTestFakeMotionEvent\0")?,
            fake_rel_motion: dl_sym(xtst, b"XTestFakeRelativeMotionEvent\0"),
            fake_button: dl_sym(xtst, b"XTestFakeButtonEvent\0")?,
            fake_key: dl_sym(xtst, b"XTestFakeKeyEvent\0")?,
        })
    })
    .as_ref()
}

/// DOM `KeyboardEvent.code` → X11 KeySym 映射。
pub fn dom_code_to_keysym(code: &str) -> Option<c_ulong> {
    if let Some(ch) = code.strip_prefix("Key") {
        let b = ch.as_bytes();
        if b.len() == 1 && b[0].is_ascii_uppercase() {
            return Some(b[0].to_ascii_lowercase() as c_ulong);
        }
    }
    if let Some(d) = code.strip_prefix("Digit") {
        let b = d.as_bytes();
        if b.len() == 1 && b[0].is_ascii_digit() {
            return Some(b[0] as c_ulong);
        }
    }
    if let Some(num) = code.strip_prefix('F') {
        if let Ok(n) = num.parse::<c_ulong>() {
            if (1..=24).contains(&n) {
                return Some(0xFFBE + n - 1); // XK_F1..XK_F24
            }
        }
    }
    if let Some(d) = code.strip_prefix("Numpad") {
        let sym = match d {
            "0" => 0xFFB0,
            "1" => 0xFFB1,
            "2" => 0xFFB2,
            "3" => 0xFFB3,
            "4" => 0xFFB4,
            "5" => 0xFFB5,
            "6" => 0xFFB6,
            "7" => 0xFFB7,
            "8" => 0xFFB8,
            "9" => 0xFFB9,
            "Add" => 0xFFAB,
            "Subtract" => 0xFFAD,
            "Multiply" => 0xFFAA,
            "Divide" => 0xFFAF,
            "Decimal" => 0xFFAE,
            _ => return None,
        };
        return Some(sym);
    }
    let sym: c_ulong = match code {
        "Backspace" => 0xFF08,
        "Tab" => 0xFF09,
        "Enter" => 0xFF0D,
        "NumpadEnter" => 0xFF8D,
        "Escape" => 0xFF1B,
        "Space" => 0x0020,
        "Home" => 0xFF50,
        "ArrowLeft" => 0xFF51,
        "ArrowUp" => 0xFF52,
        "ArrowRight" => 0xFF53,
        "ArrowDown" => 0xFF54,
        "PageUp" => 0xFF55,
        "PageDown" => 0xFF56,
        "End" => 0xFF57,
        "Insert" => 0xFF63,
        "Delete" => 0xFFFF,
        "ShiftLeft" => 0xFFE1,
        "ShiftRight" => 0xFFE2,
        "ControlLeft" => 0xFFE3,
        "ControlRight" => 0xFFE4,
        "CapsLock" => 0xFFE5,
        "MetaLeft" => 0xFFEB,
        "MetaRight" => 0xFFEC,
        "AltLeft" => 0xFFE9,
        "AltRight" => 0xFFEA,
        "Minus" => b'-' as c_ulong,
        "Equal" => b'=' as c_ulong,
        "BracketLeft" => b'[' as c_ulong,
        "BracketRight" => b']' as c_ulong,
        "Backslash" => b'\\' as c_ulong,
        "Semicolon" => b';' as c_ulong,
        "Quote" => b'\'' as c_ulong,
        "Backquote" => b'`' as c_ulong,
        "Comma" => b',' as c_ulong,
        "Period" => b'.' as c_ulong,
        "Slash" => b'/' as c_ulong,
        _ => return None,
    };
    Some(sym)
}

pub struct X11InputBackend {
    displays: Vec<DisplayInfo>,
    active: std::sync::Arc<std::sync::atomic::AtomicU32>,
    active_fallback: DisplayInfo,
    dpy: *mut c_void,
}

unsafe impl Send for X11InputBackend {}

impl X11InputBackend {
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
        let api =
            xtest_api().ok_or_else(|| "libX11.so.6 / libXtst.so.6 unavailable".to_string())?;
        let dpy = unsafe { (api.open_display)(ptr::null()) };
        if dpy.is_null() {
            return Err("cannot open X11 display for XTest input".into());
        }
        let active_fallback = displays
            .first()
            .cloned()
            .ok_or_else(|| "no displays available for X11 input".to_string())?;
        Ok(Self {
            displays,
            active,
            active_fallback,
            dpy,
        })
    }

    fn current_display(&self) -> DisplayInfo {
        let idx = self.active.load(std::sync::atomic::Ordering::Acquire);
        self.displays
            .iter()
            .find(|d| d.index == idx)
            .cloned()
            .unwrap_or_else(|| self.active_fallback.clone())
    }
}

impl Drop for X11InputBackend {
    fn drop(&mut self) {
        if let Some(api) = xtest_api() {
            unsafe {
                (api.close_display)(self.dpy);
            }
        }
    }
}

impl InputBackend for X11InputBackend {
    fn apply(&mut self, event: &InputEvent) -> Result<(), String> {
        let api = xtest_api().ok_or_else(|| "XTest unavailable".to_string())?;
        let display = self.current_display();
        unsafe {
            match event {
                InputEvent::MouseMove { x, y } => {
                    let px = display.x
                        + (x.clamp(0.0, 1.0) * display.width.saturating_sub(1) as f64).round()
                            as i32;
                    let py = display.y
                        + (y.clamp(0.0, 1.0) * display.height.saturating_sub(1) as f64).round()
                            as i32;
                    (api.fake_motion)(self.dpy, -1, px, py, 0);
                }
                InputEvent::MouseMoveRel { dx, dy } => {
                    if let Some(rel) = api.fake_rel_motion {
                        rel(
                            self.dpy,
                            (*dx).clamp(-2000, 2000),
                            (*dy).clamp(-2000, 2000),
                            0,
                        );
                    }
                }
                InputEvent::MouseButton { button, down } => {
                    let btn: c_uint = match button {
                        MouseButton::Left => 1,
                        MouseButton::Middle => 2,
                        MouseButton::Right => 3,
                        MouseButton::Back => 8,
                        MouseButton::Forward => 9,
                    };
                    (api.fake_button)(self.dpy, btn, i32::from(*down), 0);
                }
                InputEvent::MouseWheel { dx, dy } => {
                    let notches = |delta: i32| -> i32 {
                        let mag = (delta.unsigned_abs().saturating_add(119) / 120).min(10) as i32;
                        mag * delta.signum()
                    };
                    if *dy != 0 {
                        let n = notches(*dy);
                        let btn = if n > 0 { 4 } else { 5 };
                        for _ in 0..n.abs() {
                            (api.fake_button)(self.dpy, btn, 1, 0);
                            (api.fake_button)(self.dpy, btn, 0, 0);
                        }
                    }
                    if *dx != 0 {
                        let n = notches(*dx);
                        let btn = if n > 0 { 7 } else { 6 };
                        for _ in 0..n.abs() {
                            (api.fake_button)(self.dpy, btn, 1, 0);
                            (api.fake_button)(self.dpy, btn, 0, 0);
                        }
                    }
                }
                InputEvent::WheelSmooth { dx, dy } => {
                    // 统一按浏览器 CSS 像素口径（100px = 1 格，+dy 向下、+dx 向右）。
                    if dy.abs() > 0.01 {
                        let btn = if *dy < 0.0 { 4 } else { 5 };
                        let steps = (dy.abs() / 100.0).ceil().clamp(1.0, 10.0) as usize;
                        for _ in 0..steps {
                            (api.fake_button)(self.dpy, btn, 1, 0);
                            (api.fake_button)(self.dpy, btn, 0, 0);
                        }
                    }
                    if dx.abs() > 0.01 {
                        let btn = if *dx < 0.0 { 6 } else { 7 };
                        let steps = (dx.abs() / 100.0).ceil().clamp(1.0, 10.0) as usize;
                        for _ in 0..steps {
                            (api.fake_button)(self.dpy, btn, 1, 0);
                            (api.fake_button)(self.dpy, btn, 0, 0);
                        }
                    }
                }
                InputEvent::Pointer { .. } => {
                    // X11 后端目前只注入鼠标/键盘；原生触控与笔由平台特定路径处理。
                }
                InputEvent::Key { code, down } => {
                    let Some(sym) = dom_code_to_keysym(code) else {
                        return Ok(());
                    };
                    let keycode = (api.keysym_to_keycode)(self.dpy, sym);
                    if keycode != 0 {
                        (api.fake_key)(self.dpy, keycode as c_uint, i32::from(*down), 0);
                    }
                }
                InputEvent::Text { .. } => {
                    // X11 后端暂未接入 Unicode/IME 文本注入；仅忽略该事件避免中断会话。
                }
            }
            (api.flush)(self.dpy);
        }
        Ok(())
    }
}

/// RD8：Linux 桌面电源与锁屏指令（普通用户作用域，不做提权绕过）。
pub fn execute_system_action(action: crate::session::SystemActionKind) -> Result<String, String> {
    use crate::session::SystemActionKind;
    let (cmd, args, ok_msg): (&str, &[&str], &str) = match action {
        SystemActionKind::Lock => ("loginctl", &["lock-session"], "session locked"),
        SystemActionKind::Logoff => (
            "loginctl",
            &["terminate-session", "self"],
            "session terminated",
        ),
        SystemActionKind::Restart => ("systemctl", &["reboot"], "reboot initiated"),
        SystemActionKind::Shutdown => ("systemctl", &["poweroff"], "poweroff initiated"),
    };
    let status = std::process::Command::new(cmd)
        .args(args)
        .status()
        .map_err(|e| format!("{cmd} failed: {e}"))?;
    if status.success() {
        Ok(ok_msg.into())
    } else {
        Err(format!("{cmd} exited with {:?}", status.code()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_code_maps_to_x11_keysyms() {
        assert_eq!(dom_code_to_keysym("KeyA"), Some(b'a' as c_ulong));
        assert_eq!(dom_code_to_keysym("Digit9"), Some(b'9' as c_ulong));
        assert_eq!(dom_code_to_keysym("F1"), Some(0xFFBE));
        assert_eq!(dom_code_to_keysym("ControlLeft"), Some(0xFFE3));
        assert_eq!(dom_code_to_keysym("Enter"), Some(0xFF0D));
        assert_eq!(dom_code_to_keysym("NoSuchKey"), None);
    }
}
