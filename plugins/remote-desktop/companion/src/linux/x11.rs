//! Linux X11 显示器枚举（XRandR 优先，根窗口回退）与 `XGetImage` 采集。
//!
//! 通过 `libc::dlopen` 动态加载 `libX11.so.6` 与 `libXrandr.so.2`：
//! - 无图形库或无 `DISPLAY` 时返回结构化 `CaptureError`，进程永不因缺 `.so` 崩溃；
//! - 纯 Wayland 会话（无 X11 `DISPLAY`）明确返回 `CaptureError::Unsupported`，引导查阅 ADR-015。

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use std::ptr;
use std::sync::OnceLock;

use crate::video::{BgraFrame, CaptureError, DisplayInfo, FrameSource, FrameStatus};

const ZPIXMAP: c_int = 2;
const ALL_PLANES: c_ulong = !0;

#[repr(C)]
struct XImage {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut c_char,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    obdata: *mut c_void,
    f: XImageFuncs,
}

#[repr(C)]
struct XImageFuncs {
    create_image: *const c_void,
    destroy_image: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
    get_pixel: *const c_void,
    put_pixel: *const c_void,
    sub_image: *const c_void,
    add_pixel: *const c_void,
}

#[repr(C)]
struct XrrScreenResources {
    timestamp: c_ulong,
    config_timestamp: c_ulong,
    ncrtc: c_int,
    crtcs: *mut c_ulong,
    noutput: c_int,
    outputs: *mut c_ulong,
    nmode: c_int,
    modes: *mut c_void,
}

#[repr(C)]
struct XrrOutputInfo {
    timestamp: c_ulong,
    crtc: c_ulong,
    name: *mut c_char,
    name_len: c_int,
    mm_width: c_ulong,
    mm_height: c_ulong,
    connection: u16,
    subpixel_order: u16,
    ncrtc: c_int,
    crtcs: *mut c_ulong,
    nclone: c_int,
    clones: *mut c_ulong,
    nmode: c_int,
    npreferred: c_int,
    modes: *mut c_ulong,
}

#[repr(C)]
struct XrrCrtcInfo {
    timestamp: c_ulong,
    x: c_int,
    y: c_int,
    width: c_uint,
    height: c_uint,
    mode: c_ulong,
    noutput: c_int,
    outputs: *mut c_ulong,
    rotation: u16,
    npossible: c_int,
    possible: *mut c_ulong,
}

type XOpenDisplayFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type XCloseDisplayFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type XDefaultScreenFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type XRootWindowFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_ulong;
type XDisplayWidthFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type XDisplayHeightFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type XDisplayWidthMmFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type XGetImageFn = unsafe extern "C" fn(
    *mut c_void,
    c_ulong,
    c_int,
    c_int,
    c_uint,
    c_uint,
    c_ulong,
    c_int,
) -> *mut XImage;

type XSetErrorHandlerFn = unsafe extern "C" fn(
    Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>,
) -> *const c_void;
static X11_ERROR_SEEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
unsafe extern "C" fn x11_error_handler(_display: *mut c_void, _event: *mut c_void) -> c_int {
    X11_ERROR_SEEN.store(true, std::sync::atomic::Ordering::SeqCst);
    0
}
type XrrGetResFn = unsafe extern "C" fn(*mut c_void, c_ulong) -> *mut XrrScreenResources;
type XrrFreeResFn = unsafe extern "C" fn(*mut XrrScreenResources);
type XrrGetOutputPrimaryFn = unsafe extern "C" fn(*mut c_void, c_ulong) -> c_ulong;
type XrrGetOutputInfoFn =
    unsafe extern "C" fn(*mut c_void, *mut XrrScreenResources, c_ulong) -> *mut XrrOutputInfo;
type XrrFreeOutputInfoFn = unsafe extern "C" fn(*mut XrrOutputInfo);
type XrrGetCrtcInfoFn =
    unsafe extern "C" fn(*mut c_void, *mut XrrScreenResources, c_ulong) -> *mut XrrCrtcInfo;
type XrrFreeCrtcInfoFn = unsafe extern "C" fn(*mut XrrCrtcInfo);

struct XrrApi {
    get_res: XrrGetResFn,
    free_res: XrrFreeResFn,
    get_primary: Option<XrrGetOutputPrimaryFn>,
    get_output_info: XrrGetOutputInfoFn,
    free_output_info: XrrFreeOutputInfoFn,
    get_crtc_info: XrrGetCrtcInfoFn,
    free_crtc_info: XrrFreeCrtcInfoFn,
}

struct X11Api {
    open_display: XOpenDisplayFn,
    close_display: XCloseDisplayFn,
    default_screen: XDefaultScreenFn,
    root_window: XRootWindowFn,
    display_width: XDisplayWidthFn,
    display_height: XDisplayHeightFn,
    display_width_mm: XDisplayWidthMmFn,
    get_image: XGetImageFn,
    set_error_handler: Option<XSetErrorHandlerFn>,
    xrr: Option<XrrApi>,
}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn x11_api() -> Option<&'static X11Api> {
    static API: OnceLock<Option<X11Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let x11 = libc::dlopen(c"libX11.so.6".as_ptr(), libc::RTLD_NOW);
        if x11.is_null() {
            return None;
        }
        let xrr_handle = libc::dlopen(c"libXrandr.so.2".as_ptr(), libc::RTLD_NOW);
        let xrr = if !xrr_handle.is_null() {
            (|| {
                Some(XrrApi {
                    get_res: dl_sym(xrr_handle, b"XRRGetScreenResourcesCurrent\0")
                        .or_else(|| dl_sym(xrr_handle, b"XRRGetScreenResources\0"))?,
                    free_res: dl_sym(xrr_handle, b"XRRFreeScreenResources\0")?,
                    get_primary: dl_sym(xrr_handle, b"XRRGetOutputPrimary\0"),
                    get_output_info: dl_sym(xrr_handle, b"XRRGetOutputInfo\0")?,
                    free_output_info: dl_sym(xrr_handle, b"XRRFreeOutputInfo\0")?,
                    get_crtc_info: dl_sym(xrr_handle, b"XRRGetCrtcInfo\0")?,
                    free_crtc_info: dl_sym(xrr_handle, b"XRRFreeCrtcInfo\0")?,
                })
            })()
        } else {
            None
        };
        Some(X11Api {
            open_display: dl_sym(x11, b"XOpenDisplay\0")?,
            close_display: dl_sym(x11, b"XCloseDisplay\0")?,
            default_screen: dl_sym(x11, b"XDefaultScreen\0")?,
            root_window: dl_sym(x11, b"XRootWindow\0")?,
            display_width: dl_sym(x11, b"XDisplayWidth\0")?,
            display_height: dl_sym(x11, b"XDisplayHeight\0")?,
            display_width_mm: dl_sym(x11, b"XDisplayWidthMM\0")?,
            get_image: dl_sym(x11, b"XGetImage\0")?,
            set_error_handler: dl_sym(x11, b"XSetErrorHandler\0"),
            xrr,
        })
    })
    .as_ref()
}

/// 检查当前 Linux 图形会话类型（用于清晰区分 X11 / Wayland / 无桌面）。
pub fn check_session_env() -> Result<(), CaptureError> {
    let has_display = std::env::var("DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let has_wayland = std::env::var("WAYLAND_DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let session_type = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
    if !has_display {
        if has_wayland || session_type.eq_ignore_ascii_case("wayland") {
            return Err(CaptureError::Unsupported(
                "Wayland-only session without X11 DISPLAY (see ADR-015 for PipeWire/portal roadmap)",
            ));
        }
        return Err(CaptureError::NotInteractiveSession);
    }
    Ok(())
}

fn rr_rotation_degrees(rot: u16) -> u32 {
    match rot & 0x0f {
        2 => 90,
        4 => 180,
        8 => 270,
        _ => 0,
    }
}

/// 枚举当前 X11 会话中的活跃显示器。
pub fn list_displays() -> Result<Vec<DisplayInfo>, CaptureError> {
    check_session_env()?;
    let api = x11_api().ok_or(CaptureError::Unsupported("libX11.so.6 not available"))?;
    unsafe {
        let dpy = (api.open_display)(ptr::null());
        if dpy.is_null() {
            return Err(CaptureError::NotInteractiveSession);
        }
        let screen = (api.default_screen)(dpy);
        let root = (api.root_window)(dpy, screen);
        let full_w = (api.display_width)(dpy, screen).max(1) as u32;
        let full_h = (api.display_height)(dpy, screen).max(1) as u32;
        let width_mm = (api.display_width_mm)(dpy, screen).max(0) as u32;
        let default_dpi = if width_mm > 0 {
            let dpi = (full_w as f64 * 25.4 / width_mm as f64).round() as u32;
            ((dpi * 100 + 48) / 96).clamp(100, 300)
        } else {
            100
        };

        let mut displays = Vec::new();
        if let Some(xrr) = &api.xrr {
            let res = (xrr.get_res)(dpy, root);
            if !res.is_null() {
                let primary_out = xrr.get_primary.map(|f| f(dpy, root)).unwrap_or(0);
                let n = (*res).noutput.max(0) as usize;
                let outputs = if n > 0 && !(*res).outputs.is_null() {
                    std::slice::from_raw_parts((*res).outputs, n)
                } else {
                    &[]
                };
                for (idx, &out_id) in outputs.iter().enumerate() {
                    let oi = (xrr.get_output_info)(dpy, res, out_id);
                    if oi.is_null() {
                        continue;
                    }
                    let crtc_id = (*oi).crtc;
                    let name = if !(*oi).name.is_null() {
                        CStr::from_ptr((*oi).name).to_string_lossy().into_owned()
                    } else {
                        format!("X11-{idx}")
                    };
                    let mm_w = (*oi).mm_width as u32;
                    (xrr.free_output_info)(oi);
                    if crtc_id == 0 {
                        continue;
                    }
                    let ci = (xrr.get_crtc_info)(dpy, res, crtc_id);
                    if ci.is_null() {
                        continue;
                    }
                    let (x, y, w, h, rot) = (
                        (*ci).x,
                        (*ci).y,
                        (*ci).width,
                        (*ci).height,
                        rr_rotation_degrees((*ci).rotation),
                    );
                    (xrr.free_crtc_info)(ci);
                    if w == 0 || h == 0 {
                        continue;
                    }
                    let dpi = if mm_w > 0 {
                        let d = (w as f64 * 25.4 / mm_w as f64).round() as u32;
                        ((d * 100 + 48) / 96).clamp(100, 300)
                    } else {
                        default_dpi
                    };
                    displays.push(DisplayInfo {
                        index: displays.len() as u32,
                        adapter_index: 0,
                        output_index: displays.len() as u32,
                        name,
                        adapter_name: "X11".into(),
                        width: w,
                        height: h,
                        x,
                        y,
                        rotation: rot,
                        dpi_scale_percent: dpi,
                        primary: primary_out != 0 && out_id == primary_out,
                        hdr: crate::video::HdrDisplayInfo::sdr(),
                    });
                }
                (xrr.free_res)(res);
            }
        }
        (api.close_display)(dpy);

        if displays.is_empty() {
            displays.push(DisplayInfo {
                index: 0,
                adapter_index: 0,
                output_index: 0,
                name: "X11-root".into(),
                adapter_name: "X11".into(),
                width: full_w,
                height: full_h,
                x: 0,
                y: 0,
                rotation: 0,
                dpi_scale_percent: default_dpi,
                primary: true,
                hdr: crate::video::HdrDisplayInfo::sdr(),
            });
        } else if !displays.iter().any(|d| d.primary) {
            displays[0].primary = true;
        }
        Ok(displays)
    }
}

pub struct X11Capturer {
    display: DisplayInfo,
    dpy: *mut c_void,
    root: c_ulong,
    frame: BgraFrame,
    has_frame: bool,
}

unsafe impl Send for X11Capturer {}

impl X11Capturer {
    pub fn new(display_index: u32) -> Result<Self, CaptureError> {
        let displays = list_displays()?;
        let info = displays
            .into_iter()
            .find(|d| d.index == display_index)
            .ok_or(CaptureError::NoSuchDisplay(display_index))?;
        let api = x11_api().ok_or(CaptureError::Unsupported("libX11.so.6 not available"))?;
        unsafe {
            let dpy = (api.open_display)(ptr::null());
            if dpy.is_null() {
                return Err(CaptureError::NotInteractiveSession);
            }
            let screen = (api.default_screen)(dpy);
            let root = (api.root_window)(dpy, screen);
            Ok(Self {
                frame: BgraFrame::new(info.width, info.height),
                display: info,
                dpy,
                root,
                has_frame: false,
            })
        }
    }

    pub fn display(&self) -> &DisplayInfo {
        &self.display
    }
}

impl Drop for X11Capturer {
    fn drop(&mut self) {
        if let Some(api) = x11_api() {
            unsafe {
                (api.close_display)(self.dpy);
            }
        }
    }
}

impl FrameSource for X11Capturer {
    fn next_frame(&mut self, _timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
        let api = x11_api().ok_or(CaptureError::Unsupported("libX11.so.6 not available"))?;
        unsafe {
            // 安装非致命 X11 错误处理器：分辨率切换/热插拔引发 BadMatch 时不再被 Xlib 默认 handler exit(1)。
            X11_ERROR_SEEN.store(false, std::sync::atomic::Ordering::SeqCst);
            let prev_handler = api
                .set_error_handler
                .map(|set| set(Some(x11_error_handler)));
            let img = (api.get_image)(
                self.dpy,
                self.root,
                self.display.x,
                self.display.y,
                self.display.width,
                self.display.height,
                ALL_PLANES,
                ZPIXMAP,
            );
            if let (Some(set), Some(prev)) = (api.set_error_handler, prev_handler) {
                if !prev.is_null() {
                    // XSetErrorHandler 参数无法直接还原旧处理器指针，恢复为默认处理器即可。
                    let _ = set(None);
                }
            }
            if X11_ERROR_SEEN.load(std::sync::atomic::Ordering::SeqCst) {
                if !img.is_null() {
                    if let Some(destroy) = (*img).f.destroy_image {
                        let _ = destroy(img);
                    }
                }
                return Err(CaptureError::AccessLost);
            }
            if img.is_null() {
                return Err(CaptureError::AccessLost);
            }
            let bpp = (*img).bits_per_pixel;
            let stride = (*img).bytes_per_line.max(0) as usize;
            let w = self.display.width as usize;
            let h = self.display.height as usize;
            let data_ptr = (*img).data as *const u8;
            let ok = if bpp == 32 && !data_ptr.is_null() && stride >= w * 4 {
                let row_bytes = w * 4;
                for y in 0..h {
                    let src = std::slice::from_raw_parts(data_ptr.add(y * stride), row_bytes);
                    self.frame.data[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src);
                }
                true
            } else {
                false
            };
            if let Some(destroy) = (*img).f.destroy_image {
                let _ = destroy(img);
            }
            if !ok {
                return Err(CaptureError::Os(format!(
                    "unsupported XImage format: bpp={bpp}, stride={stride}"
                )));
            }
        }
        self.has_frame = true;
        Ok(FrameStatus::Fresh)
    }

    fn frame(&self) -> &BgraFrame {
        &self.frame
    }

    fn has_frame(&self) -> bool {
        self.has_frame
    }
}

#[allow(dead_code)]
fn _unused(_: c_long) {}
