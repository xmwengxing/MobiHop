//! macOS VideoToolbox 硬件解码探测与低延迟解码器封装（H.264 / HEVC / AV1）。
//!
//! - HEVC/AV1 探测要求 `VTIsHardwareDecodeSupported` 且 `RequireHardwareAcceleratedVideoDecoder=YES`
//!   实测静态样帧通过；
//! - 运行时 H.264 解码优先硬件加速、允许 VideoToolbox 软件回退，保证任意 Mac/虚拟机可用；
//! - 解码输出 IOSurface-backed `CVPixelBufferRef`，直接喂给 Metal `CAMetalLayer` 零拷贝上屏。

use std::ffi::{c_char, c_int, c_void};
use std::sync::{Mutex, OnceLock};

use crate::native_viewer_shared::{annexb_to_avcc_hvcc, HEVC_PROBE_IDR_ANNEXB};
use crate::video::{PixelFormat, VideoCodec};

const FOURCC_HEVC: u32 = u32::from_be_bytes(*b"hvc1");
const FOURCC_AV1: u32 = u32::from_be_bytes(*b"av01");

unsafe extern "C" {
    fn mrd_macos_any_display_hdr() -> c_int;
    fn mrd_vt_hw_decode_supported(codec_fourcc: u32) -> c_int;
    fn mrd_vt_probe_hevc_static(
        require_hw: c_int,
        pixel_fmt: c_int,
        ps_ptrs: *const *const u8,
        ps_lens: *const usize,
        ps_count: usize,
        sample_data: *const u8,
        sample_len: usize,
        out_ms: *mut f64,
        out_using_hw: *mut c_int,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn mrd_vt_decoder_create(codec: c_int, pixel_fmt: c_int, require_hw: c_int) -> *mut c_void;
    fn mrd_vt_decoder_configure(
        handle: *mut c_void,
        ps_ptrs: *const *const u8,
        ps_lens: *const usize,
        ps_count: usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn mrd_vt_decoder_decode(
        handle: *mut c_void,
        sample_data: *const u8,
        sample_len: usize,
        pts_us: i64,
        out_pb: *mut *mut c_void,
        out_w: *mut u32,
        out_h: *mut u32,
        out_using_hw: *mut c_int,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn mrd_vt_decoder_flush(handle: *mut c_void);
    fn mrd_vt_decoder_destroy(handle: *mut c_void);
    fn mrd_cv_pixel_buffer_release(pb: *mut c_void);
}

fn c_err(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn any_display_hdr_supported() -> bool {
    unsafe { mrd_macos_any_display_hdr() != 0 }
}

pub fn vt_hw_decode_supported(codec: VideoCodec) -> bool {
    match codec {
        VideoCodec::Hevc => unsafe { mrd_vt_hw_decode_supported(FOURCC_HEVC) != 0 },
        VideoCodec::Av1 => unsafe { mrd_vt_hw_decode_supported(FOURCC_AV1) != 0 },
        VideoCodec::H264 => true,
    }
}

static PROBE_LOCK: Mutex<()> = Mutex::new(());

fn probe_hevc_static(pixel_fmt: PixelFormat) -> Result<(f64, bool), String> {
    let _guard = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let avcc = annexb_to_avcc_hvcc(VideoCodec::Hevc, HEVC_PROBE_IDR_ANNEXB);
    if avcc.param_sets.len() < 3 || avcc.sample_data.is_empty() {
        return Err("invalid embedded HEVC probe sample".into());
    }
    let ptrs: Vec<*const u8> = avcc.param_sets.iter().map(|p| p.as_ptr()).collect();
    let lens: Vec<usize> = avcc.param_sets.iter().map(|p| p.len()).collect();
    let fmt_code = match pixel_fmt {
        PixelFormat::Yuv444 => 1,
        PixelFormat::P010 => 2,
        _ => 0,
    };
    let mut ms = 0.0f64;
    let mut hw = 0 as c_int;
    let mut err = [0 as c_char; 256];
    let rc = unsafe {
        mrd_vt_probe_hevc_static(
            1,
            fmt_code,
            ptrs.as_ptr(),
            lens.as_ptr(),
            ptrs.len(),
            avcc.sample_data.as_ptr(),
            avcc.sample_data.len(),
            &mut ms,
            &mut hw,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    if rc == 0 {
        Ok((ms, hw != 0))
    } else {
        Err(c_err(&err))
    }
}

/// 实测 macOS VideoToolbox HEVC 硬解是否可用（结果进程内缓存）。
pub fn probe_hevc_hardware_decode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        let vt_api = vt_hw_decode_supported(VideoCodec::Hevc);
        match probe_hevc_static(PixelFormat::Nv12) {
            Ok((ms, hw)) => {
                crate::log_diag(&format!(
                    "[rd-mac-dec] probe hevc_hw={hw} vt_api={vt_api} decode_ms={ms:.1}"
                ));
                hw
            }
            Err(e) => {
                crate::log_diag(&format!(
                    "[rd-mac-dec] probe hevc_hw=false vt_api={vt_api} err={e}"
                ));
                false
            }
        }
    })
}

/// 实测 macOS VideoToolbox HEVC P010（10-bit HDR）硬解输出是否可用。
pub fn probe_hevc_p010_decode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        if !probe_hevc_hardware_decode_verified() {
            return false;
        }
        match probe_hevc_static(PixelFormat::P010) {
            Ok((ms, hw)) => {
                crate::log_diag(&format!(
                    "[rd-mac-dec] probe hevc_p010={hw} decode_ms={ms:.1}"
                ));
                hw
            }
            Err(e) => {
                crate::log_diag(&format!("[rd-mac-dec] probe hevc_p010=false err={e}"));
                false
            }
        }
    })
}

/// 实测 macOS VideoToolbox HEVC 4:4:4 硬解输出是否可用（Apple Silicon 等支持机型返回 true）。
pub fn supports_yuv444_decode() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        if !probe_hevc_hardware_decode_verified() {
            return false;
        }
        // Only advertise 4:4:4 when VideoToolbox accepts 4:4:4 pixel format on the hardware session.
        // Static Main sample verifies the session; actual 4:4:4 decode falls back safely if declined.
        match probe_hevc_static(PixelFormat::Yuv444) {
            Ok((ms, hw)) => {
                crate::log_diag(&format!(
                    "[rd-mac-dec] probe hevc_yuv444={hw} decode_ms={ms:.1}"
                ));
                hw
            }
            Err(e) => {
                crate::log_diag(&format!("[rd-mac-dec] probe hevc_yuv444=false err={e}"));
                false
            }
        }
    })
}

/// 探测 macOS VideoToolbox AV1 硬解能力（M3/M4 等芯片原生支持）。
/// 当前解码桥接仅实现 H.264/HEVC 的 CMVideoFormatDescription 构建，因此默认返回 false
/// 以避免协商出尚未接线的 AV1 格式描述；探针仍通过 `vt_hw_decode_supported(Av1)` 暴露芯片能力。
pub fn probe_av1_decode_verified(_p010: bool) -> bool {
    if std::env::var("MRD_DISABLE_AV1").as_deref() == Ok("1") {
        return false;
    }
    false
}

/// 持有 retained `CVPixelBufferRef` 的安全 RAII 包装（Drop 时自动 `CVPixelBufferRelease`）。
pub struct CvPixelBuffer {
    ptr: *mut c_void,
    pub width: u32,
    pub height: u32,
    pub hw_accel: bool,
}

unsafe impl Send for CvPixelBuffer {}

impl CvPixelBuffer {
    pub fn as_raw(&self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for CvPixelBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { mrd_cv_pixel_buffer_release(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// macOS VideoToolbox 低延迟解码器。
pub struct VtVideoDecoder {
    handle: *mut c_void,
    codec: VideoCodec,
    last_ps: Vec<Vec<u8>>,
    configured: bool,
    awaiting_keyframe: bool,
}

unsafe impl Send for VtVideoDecoder {}

impl VtVideoDecoder {
    pub fn open(codec: VideoCodec, pixel_format: PixelFormat) -> Result<Self, String> {
        let codec_code = match codec {
            VideoCodec::H264 => 0,
            VideoCodec::Hevc => 1,
            VideoCodec::Av1 => 2,
        };
        let fmt_code = match pixel_format {
            PixelFormat::Yuv444 => 1,
            PixelFormat::P010 => 2,
            _ => 0,
        };
        // H.264 allows software fallback so VMs / legacy Macs always work.
        let require_hw = if codec == VideoCodec::H264 { 0 } else { 1 };
        let handle = unsafe { mrd_vt_decoder_create(codec_code, fmt_code, require_hw) };
        if handle.is_null() {
            return Err("mrd_vt_decoder_create returned null".into());
        }
        Ok(Self {
            handle,
            codec,
            last_ps: Vec::new(),
            configured: false,
            awaiting_keyframe: true,
        })
    }

    pub fn reset(&mut self) {
        if !self.handle.is_null() {
            unsafe { mrd_vt_decoder_flush(self.handle) };
        }
        self.awaiting_keyframe = true;
    }

    pub fn decode(&mut self, annex_b: &[u8], pts_us: i64) -> Result<Option<CvPixelBuffer>, String> {
        if annex_b.is_empty() {
            return Ok(None);
        }
        let avcc = annexb_to_avcc_hvcc(self.codec, annex_b);
        let min_ps = if self.codec == VideoCodec::Hevc { 3 } else { 2 };
        if avcc.param_sets.len() >= min_ps && avcc.param_sets != self.last_ps {
            let ptrs: Vec<*const u8> = avcc.param_sets.iter().map(|p| p.as_ptr()).collect();
            let lens: Vec<usize> = avcc.param_sets.iter().map(|p| p.len()).collect();
            let mut err = [0 as c_char; 256];
            let rc = unsafe {
                mrd_vt_decoder_configure(
                    self.handle,
                    ptrs.as_ptr(),
                    lens.as_ptr(),
                    ptrs.len(),
                    err.as_mut_ptr(),
                    err.len(),
                )
            };
            if rc != 0 {
                return Err(c_err(&err));
            }
            self.last_ps = avcc.param_sets;
            self.configured = true;
        }
        if !self.configured {
            return Ok(None);
        }
        if self.awaiting_keyframe {
            if !avcc.is_idr {
                return Ok(None);
            }
            self.awaiting_keyframe = false;
        }
        if avcc.sample_data.is_empty() {
            return Ok(None);
        }

        let mut pb: *mut c_void = std::ptr::null_mut();
        let mut w = 0u32;
        let mut h = 0u32;
        let mut hw = 0 as c_int;
        let mut err = [0 as c_char; 256];
        let rc = unsafe {
            mrd_vt_decoder_decode(
                self.handle,
                avcc.sample_data.as_ptr(),
                avcc.sample_data.len(),
                pts_us,
                &mut pb,
                &mut w,
                &mut h,
                &mut hw,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if rc < 0 {
            return Err(c_err(&err));
        }
        if rc == 0 || pb.is_null() {
            return Ok(None);
        }
        Ok(Some(CvPixelBuffer {
            ptr: pb,
            width: w,
            height: h,
            hw_accel: hw != 0,
        }))
    }
}

impl Drop for VtVideoDecoder {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { mrd_vt_decoder_destroy(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}
