//! macOS 显示器枚举（CoreGraphics `CGGetActiveDisplayList` + `CGDisplayBounds`）。
//!
//! 注意：macOS 14+ 已废弃 `CGDisplayCreateImage`，屏幕采集走 ScreenCaptureKit（见本文件后半段）；
//! 枚举本身只用 CoreGraphics，在 SSH 非图形登录下同样可用。

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::sync::OnceLock;

use crate::video::{CaptureError, DisplayInfo};

type CGDirectDisplayId = c_uint;
type CGError = c_int;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGRect {
    pub origin: CGPoint,
    pub size: CGSize,
}

type CGGetActiveDisplayListFn =
    unsafe extern "C" fn(c_uint, *mut CGDirectDisplayId, *mut c_uint) -> CGError;
type CGDisplayBoundsFn = unsafe extern "C" fn(CGDirectDisplayId) -> CGRect;
type CGDisplayIsMainFn = unsafe extern "C" fn(CGDirectDisplayId) -> c_int;
type CGDisplayIsOnlineFn = unsafe extern "C" fn(CGDirectDisplayId) -> c_int;
type CGDisplayPixelsWideFn = unsafe extern "C" fn(CGDirectDisplayId) -> usize;
type CGDisplayPixelsHighFn = unsafe extern "C" fn(CGDirectDisplayId) -> usize;
/// `CGPreflightScreenCaptureAccess`（macOS 10.15+）：只查询不弹系统权限对话框。
type CGPreflightScreenCaptureAccessFn = unsafe extern "C" fn() -> bool;

struct CG {
    get_active: CGGetActiveDisplayListFn,
    bounds: CGDisplayBoundsFn,
    is_main: CGDisplayIsMainFn,
    is_online: CGDisplayIsOnlineFn,
    pixels_wide: CGDisplayPixelsWideFn,
    pixels_high: CGDisplayPixelsHighFn,
    preflight: Option<CGPreflightScreenCaptureAccessFn>,
}

unsafe fn sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

impl CG {
    fn load() -> Option<CG> {
        const PATH: &[u8] = b"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics\0";
        let _handle = unsafe { libc::dlopen(PATH.as_ptr() as *const c_char, libc::RTLD_NOW) };
        if _handle.is_null() {
            return None;
        }
        unsafe {
            Some(CG {
                get_active: sym(_handle, b"CGGetActiveDisplayList\0")?,
                bounds: sym(_handle, b"CGDisplayBounds\0")?,
                is_main: sym(_handle, b"CGDisplayIsMain\0")?,
                is_online: sym(_handle, b"CGDisplayIsOnline\0")?,
                pixels_wide: sym(_handle, b"CGDisplayPixelsWide\0")?,
                pixels_high: sym(_handle, b"CGDisplayPixelsHigh\0")?,
                preflight: sym(_handle, b"CGPreflightScreenCaptureAccess\0"),
            })
        }
    }
}

// 只包含 dlopen 句柄与不可变函数指针，跨线程只读安全。
unsafe impl Sync for CG {}
unsafe impl Send for CG {}

fn cg_api() -> Option<&'static CG> {
    static API: OnceLock<Option<CG>> = OnceLock::new();
    API.get_or_init(CG::load).as_ref()
}

/// 屏幕录制权限（TCC）是否已授予；查询本身不会弹系统对话框。
pub fn screen_capture_allowed() -> Option<bool> {
    let api = cg_api()?;
    api.preflight.map(|f| unsafe { f() })
}

/// `CGSGetDisplayList`（SkyLight）：`CGGetActiveDisplayList` 在非交互会话里可能返回空表。
fn skylight_display_list() -> Vec<CGDirectDisplayId> {
    const PATH: &[u8] = b"/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight\0";
    let h = unsafe { libc::dlopen(PATH.as_ptr() as *const c_char, libc::RTLD_NOW) };
    if h.is_null() {
        return Vec::new();
    }
    unsafe {
        let result = (|| {
            let get_list = sym::<
                unsafe extern "C" fn(c_uint, *mut CGDirectDisplayId, *mut c_uint) -> CGError,
            >(h, b"CGSGetDisplayList\0")?;
            const MAX: c_uint = 32;
            let mut ids = [0 as CGDirectDisplayId; MAX as usize];
            let mut count: c_uint = 0;
            if get_list(MAX, ids.as_mut_ptr(), &mut count) != 0 {
                return None;
            }
            Some(ids[..count.min(MAX) as usize].to_vec())
        })();
        let _ = libc::dlclose(h);
        result.unwrap_or_default()
    }
}

/// 枚举当前在线显示器。
pub fn list_displays() -> Result<Vec<DisplayInfo>, CaptureError> {
    let api = match cg_api() {
        Some(a) => a,
        None => {
            return Err(CaptureError::Unsupported(
                "CoreGraphics.framework unavailable",
            ))
        }
    };
    const MAX: c_uint = 32;
    let mut ids = [0 as CGDirectDisplayId; MAX as usize];
    let mut count: c_uint = 0;
    let rc = unsafe { (api.get_active)(MAX, ids.as_mut_ptr(), &mut count) };
    if rc != 0 {
        return Err(CaptureError::Os(format!("CGGetActiveDisplayList rc={rc}")));
    }
    // 无人值守 / 锁屏 / 未授予 TCC 的 SSH 会话下 `CGGetActiveDisplayList` 返回空表，但
    // `CGSGetDisplayList`（SkyLight，CoreGraphics 的私有但长期稳定实现）仍能列出显示器。
    // 采集权限仍以 TCC 为准，由 `ScreenCapturer::new` 显式判定 —— 枚举本身不谎报。
    let mut ids: Vec<CGDirectDisplayId> = ids[..count.min(MAX) as usize].to_vec();
    if ids.is_empty() {
        ids = skylight_display_list();
    }
    let mut displays = Vec::new();
    for (idx, &id) in ids.iter().enumerate() {
        // 附屏/镜像宿主的 is_online 在部分会话里会返回 0，但它的 bounds 仍然有效；
        // 尺寸过滤已经足以剔除占位显示，这里不再用 is_online 一票否决。
        let _ = unsafe { (api.is_online)(id) };
        let r = unsafe { (api.bounds)(id) };
        let width = unsafe { (api.pixels_wide)(id) } as u32;
        let height = unsafe { (api.pixels_high)(id) } as u32;
        // 非活跃的占位显示（虚拟/镜像/残影）会报 1x1 之类尺寸，直接跳过。
        if width < 320 || height < 200 {
            continue;
        }
        displays.push(DisplayInfo {
            index: displays.len() as u32,
            adapter_index: 0,
            output_index: idx as u32,
            name: format!("Display {}", displays.len() + 1),
            adapter_name: "macOS".into(),
            width,
            height,
            x: r.origin.x as i32,
            y: r.origin.y as i32,
            rotation: 0,
            dpi_scale_percent: 100,
            primary: unsafe { (api.is_main)(id) } != 0,
            hdr: crate::video::HdrDisplayInfo::sdr(),
        });
    }
    if displays.is_empty() {
        return Err(CaptureError::NotInteractiveSession);
    }
    if !displays.iter().any(|d| d.primary) {
        displays[0].primary = true;
    }
    Ok(displays)
}

// ---------------------------------------------------------------------------
// 采集：CoreGraphics 逐帧抓图（与 ScreenCaptureKit 共用同一 TCC 授权）。
// ---------------------------------------------------------------------------

use std::ptr;

// CoreGraphics / CoreFoundation 与 ScreenCaptureKit 桥接（链接器参数在 build.rs 按平台加）。
unsafe extern "C" {
    fn CGDisplayCreateImageForRect(display: CGDirectDisplayId, rect: CGRect) -> *mut c_void;
    fn CGImageGetWidth(img: *mut c_void) -> usize;
    fn CGImageGetHeight(img: *mut c_void) -> usize;
    fn CGImageGetBytesPerRow(img: *mut c_void) -> usize;
    fn CGImageGetBitsPerPixel(img: *mut c_void) -> usize;
    fn CGImageGetDataProvider(img: *mut c_void) -> *mut c_void;
    fn CGDataProviderCopyData(provider: *mut c_void) -> *mut c_void;
    fn CFDataGetBytePtr(data: *mut c_void) -> *const u8;
    fn CFDataGetLength(data: *mut c_void) -> isize;
    fn CFRelease(obj: *const c_void);

    fn mrd_sck_create(
        display_id: u32,
        width: u32,
        height: u32,
        shows_cursor: c_int,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> *mut c_void;
    fn mrd_sck_next_frame(
        ctx: *mut c_void,
        timeout_ms: u32,
        dst_bgra: *mut u8,
        dst_w: u32,
        dst_h: u32,
        out_w: *mut u32,
        out_h: *mut u32,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn mrd_sck_set_shows_cursor(ctx: *mut c_void, shows_cursor: c_int);
    fn mrd_sck_destroy(ctx: *mut c_void);
    pub fn mrd_macos_pasteboard_change_count() -> u32;
}
use crate::video::{BgraFrame, FrameSource, FrameStatus};

fn c_err_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// 采样 BGRA 帧上/中/下三行的平均亮度（仅用于首次采集诊断日志）。
fn sample_row_luma(frame: &BgraFrame, y: u32) -> f32 {
    if frame.width == 0 || frame.height == 0 {
        return 0.0;
    }
    let row = y.min(frame.height - 1) as usize;
    let stride = frame.width as usize * 4;
    let step = (frame.width as usize / 64).max(1);
    let mut sum = 0.0f32;
    let mut count = 0u32;
    let mut x = 0usize;
    while x < frame.width as usize {
        let off = row * stride + x * 4;
        if off + 2 < frame.data.len() {
            let b = frame.data[off] as f32;
            let g = frame.data[off + 1] as f32;
            let r = frame.data[off + 2] as f32;
            sum += 0.2126 * r + 0.7152 * g + 0.0722 * b;
            count += 1;
        }
        x += step;
    }
    if count == 0 {
        0.0
    } else {
        sum / count as f32
    }
}

/// 回退抓图：`CGDisplayCreateImageForRect`（macOS 14+ 已废弃，仅在 ScreenCaptureKit 不可用时使用）。
/// `CFRelease(img)` 必须在像素拷贝完成后再执行，避免提前释放懒映射表面。
pub fn grab_display_cg(display: CGDirectDisplayId, w: u32, h: u32) -> Option<BgraFrame> {
    let rect = CGRect {
        origin: CGPoint { x: 0.0, y: 0.0 },
        size: CGSize {
            width: w as f64,
            height: h as f64,
        },
    };
    let img = unsafe { CGDisplayCreateImageForRect(display, rect) };
    if img.is_null() {
        return None;
    }
    let (iw, ih, bpr, bpp) = unsafe {
        (
            CGImageGetWidth(img),
            CGImageGetHeight(img),
            CGImageGetBytesPerRow(img),
            CGImageGetBitsPerPixel(img),
        )
    };
    let provider = unsafe { CGImageGetDataProvider(img) };
    let data = if provider.is_null() {
        ptr::null_mut()
    } else {
        unsafe { CGDataProviderCopyData(provider) }
    };
    if data.is_null() {
        unsafe { CFRelease(img) };
        return None;
    }
    let raw_len = unsafe { CFDataGetLength(data) };
    let ptr_ = unsafe { CFDataGetBytePtr(data) };
    if ptr_.is_null() || iw == 0 || ih == 0 {
        unsafe {
            CFRelease(data);
            CFRelease(img);
        }
        return None;
    }
    // P0-11：严格校验像素格式与行步幅，避免对 CFData 缓冲区越界读。
    let row_bytes = match iw.checked_mul(4) {
        Some(v) => v,
        None => {
            unsafe {
                CFRelease(data);
                CFRelease(img);
            }
            return None;
        }
    };
    let needed = match (ih - 1)
        .checked_mul(bpr)
        .and_then(|v| v.checked_add(row_bytes))
    {
        Some(v) => v,
        None => {
            unsafe {
                CFRelease(data);
                CFRelease(img);
            }
            return None;
        }
    };
    if bpp != 32 || bpr < row_bytes || raw_len < 0 || (raw_len as usize) < needed {
        unsafe {
            CFRelease(data);
            CFRelease(img);
        }
        return None;
    }
    let mut frame = BgraFrame::new(iw as u32, ih as u32);
    for y in 0..ih {
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr_.add(y * bpr),
                frame.data.as_mut_ptr().add(y * iw * 4),
                row_bytes,
            );
        }
    }
    unsafe {
        CFRelease(data);
        CFRelease(img);
    }
    Some(frame)
}

/// 释放 CoreFoundation / CoreGraphics 对象（`CFRelease`）。
///
/// # Safety
///
/// `obj` 必须是尚未释放的有效 CoreFoundation 对象指针，且释放后调用方不得再使用它。
pub unsafe fn cf_release(obj: *mut std::ffi::c_void) {
    CFRelease(obj);
}

struct SckHandle {
    ptr: *mut c_void,
}

// `mrd_sck_*` 内部使用 pthread_mutex + 独立串行 dispatch queue 保护状态，跨线程移动安全。
unsafe impl Send for SckHandle {}

impl Drop for SckHandle {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { mrd_sck_destroy(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

/// macOS 屏幕采集源：优先 ScreenCaptureKit `SCStream` 连续帧（合成器同步、避免部分驱动下
/// `CGDisplayCreateImageForRect` 返回上半黑屏帧），macOS < 12.3 或初始化失败时回退 CoreGraphics。
pub struct ScreenCapturer {
    display_id: CGDirectDisplayId,
    /// 抓图请求使用的逻辑点尺寸（固定不变，绝不用输出图像的物理像素尺寸回填，
    /// 否则 Retina 2× 屏幕每帧区域都会翻倍直至 OOM）。
    logical_width: u32,
    logical_height: u32,
    sck: Option<SckHandle>,
    hide_cursor: bool,
    frame: BgraFrame,
    has_frame: bool,
    first_frame_logged: bool,
}

impl ScreenCapturer {
    pub fn new(display: &DisplayInfo) -> Result<Self, CaptureError> {
        if screen_capture_allowed() == Some(false) {
            return Err(CaptureError::SecureDesktop(
                "macOS Screen Recording permission not granted (System Settings > Privacy & Security)".to_string(),
            ));
        }
        let api = match cg_api() {
            Some(a) => a,
            None => {
                return Err(CaptureError::Unsupported(
                    "CoreGraphics.framework unavailable",
                ))
            }
        };
        const MAX: c_uint = 32;
        let mut ids = [0 as CGDirectDisplayId; MAX as usize];
        let mut count: c_uint = 0;
        let rc = unsafe { (api.get_active)(MAX, ids.as_mut_ptr(), &mut count) };
        if rc != 0 {
            return Err(CaptureError::Os(format!("CGGetActiveDisplayList rc={rc}")));
        }
        let mut display_ids = ids[..count.min(MAX) as usize].to_vec();
        // 与 list_displays 一致：非交互/锁屏会话下 CoreGraphics 可能返回空表，回退 SkyLight。
        if display_ids.is_empty() {
            display_ids = skylight_display_list();
        }
        let id = display_ids
            .iter()
            .copied()
            .nth(display.output_index as usize)
            .ok_or(CaptureError::NoSuchDisplay(display.index))?;
        let (w, h) = (display.width & !1, display.height & !1);
        let mut err_buf = [0 as c_char; 256];
        let sck_ptr = unsafe { mrd_sck_create(id, w, h, 1, err_buf.as_mut_ptr(), err_buf.len()) };
        let sck = if !sck_ptr.is_null() {
            crate::log_diag(&format!(
                "[rd-mac-capture] ScreenCaptureKit active display_id={id} size={w}x{h}"
            ));
            Some(SckHandle { ptr: sck_ptr })
        } else {
            let reason = c_err_string(&err_buf);
            crate::log_diag(&format!(
                "[rd-mac-capture] ScreenCaptureKit unavailable ({reason}); falling back to CGDisplayCreateImageForRect display_id={id} size={w}x{h}"
            ));
            None
        };
        Ok(Self {
            display_id: id,
            logical_width: w,
            logical_height: h,
            sck,
            hide_cursor: false,
            frame: BgraFrame::new(w, h),
            has_frame: false,
            first_frame_logged: false,
        })
    }

    fn log_first_frame(&mut self, backend: &str) {
        if self.first_frame_logged {
            return;
        }
        self.first_frame_logged = true;
        let top = sample_row_luma(&self.frame, 8);
        let mid = sample_row_luma(&self.frame, self.frame.height / 2);
        let bot = sample_row_luma(&self.frame, self.frame.height.saturating_sub(8));
        crate::log_diag(&format!(
            "[rd-mac-capture] first frame backend={backend} {}x{} luma(top={top:.1},mid={mid:.1},bot={bot:.1})",
            self.frame.width, self.frame.height
        ));
    }
}

impl FrameSource for ScreenCapturer {
    fn set_hide_video_cursor(&mut self, hide: bool) {
        if self.hide_cursor == hide {
            return;
        }
        self.hide_cursor = hide;
        if let Some(sck) = &self.sck {
            unsafe { mrd_sck_set_shows_cursor(sck.ptr, if hide { 0 } else { 1 }) };
        }
    }

    fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
        if let Some(sck) = &self.sck {
            let mut err_buf = [0 as c_char; 256];
            let mut out_w: u32 = 0;
            let mut out_h: u32 = 0;
            for attempt in 0..2 {
                let rc = unsafe {
                    mrd_sck_next_frame(
                        sck.ptr,
                        if attempt == 0 { timeout_ms } else { 0 },
                        self.frame.data.as_mut_ptr(),
                        self.frame.width,
                        self.frame.height,
                        &mut out_w,
                        &mut out_h,
                        err_buf.as_mut_ptr(),
                        err_buf.len(),
                    )
                };
                match rc {
                    1 => {
                        self.has_frame = true;
                        self.log_first_frame("sck");
                        return Ok(FrameStatus::Fresh);
                    }
                    0 => return Ok(FrameStatus::Unchanged),
                    2 if attempt == 0 && out_w >= 2 && out_h >= 2 => {
                        self.frame = BgraFrame::new(out_w, out_h);
                    }
                    _ => {
                        if screen_capture_allowed() == Some(false) {
                            return Err(CaptureError::SecureDesktop(
                                "macOS Screen Recording permission revoked".to_string(),
                            ));
                        }
                        let reason = c_err_string(&err_buf);
                        crate::log_diag(&format!(
                            "[rd-mac-capture] ScreenCaptureKit stream error rc={rc}: {reason}"
                        ));
                        return Err(CaptureError::AccessLost);
                    }
                }
            }
            return Ok(FrameStatus::Unchanged);
        }

        let grab = grab_display_cg(self.display_id, self.logical_width, self.logical_height);
        match grab {
            Some(f) => {
                self.frame = f;
                self.has_frame = true;
                self.log_first_frame("cg");
                Ok(FrameStatus::Fresh)
            }
            None => {
                if screen_capture_allowed() == Some(false) {
                    return Err(CaptureError::SecureDesktop(
                        "macOS Screen Recording permission revoked".to_string(),
                    ));
                }
                Err(CaptureError::AccessLost)
            }
        }
    }

    fn frame(&self) -> &BgraFrame {
        &self.frame
    }

    fn has_frame(&self) -> bool {
        self.has_frame
    }
}
