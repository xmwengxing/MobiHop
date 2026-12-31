//! Linux GStreamer 进程内视频解码器（H.264 / HEVC，运行时 `dlopen` 零编译期头文件依赖）。
//!
//! - 通过 `libc::dlopen` 动态加载 `libgstreamer-1.0.so.0` 与 `libgstapp-1.0.so.0`；
//! - 硬件解码优先（`vah264dec` / `vaapih264dec` / `nvh264dec` / `vah265dec` / `vaapih265dec` / `nvh265dec`），
//!   自动回退软解（`avdec_h264` / `openh264dec` / `avdec_h265` / `libde265dec`）；
//! - 输出 `BGRx`（小端 `[B, G, R, X]`），与 `CAIRO_FORMAT_RGB24` 内存布局逐字节一致，零像素重排。

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::{Mutex, OnceLock};

use crate::native_viewer_shared::HEVC_PROBE_IDR_ANNEXB;
use crate::video::VideoCodec;

const GST_STATE_NULL: c_int = 1;
const GST_STATE_PLAYING: c_int = 4;
const GST_MAP_READ: c_int = 1;

#[repr(C)]
struct GstMapInfo {
    memory: *mut c_void,
    flags: c_int,
    data: *mut u8,
    size: usize,
    maxsize: usize,
    user_data: [*mut c_void; 4],
    _gst_reserved: [*mut c_void; 4],
}

#[repr(C)]
struct GError {
    domain: u32,
    code: c_int,
    message: *mut c_char,
}

type GstInitCheckFn =
    unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut GError) -> c_int;
type GstElementFactoryFindFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type GstObjectUnrefFn = unsafe extern "C" fn(*mut c_void);
type GstMiniObjectUnrefFn = unsafe extern "C" fn(*mut c_void);
type GstParseLaunchFn = unsafe extern "C" fn(*const c_char, *mut *mut GError) -> *mut c_void;
type GstBinGetByNameFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type GstElementSetStateFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type GstBufferNewAllocateFn = unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> *mut c_void;
type GstBufferFillFn = unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize) -> usize;
type GstBufferMapFn = unsafe extern "C" fn(*mut c_void, *mut GstMapInfo, c_int) -> c_int;
type GstBufferUnmapFn = unsafe extern "C" fn(*mut c_void, *mut GstMapInfo);
type GstAppSrcPushBufferFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
type GstAppSinkTryPullSampleFn = unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void;
type GstSampleGetBufferFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type GstSampleGetCapsFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type GstCapsGetStructureFn = unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void;
type GstStructureGetIntFn = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_int) -> c_int;

struct GstApi {
    element_factory_find: GstElementFactoryFindFn,
    object_unref: GstObjectUnrefFn,
    mini_object_unref: GstMiniObjectUnrefFn,
    parse_launch: GstParseLaunchFn,
    bin_get_by_name: GstBinGetByNameFn,
    element_set_state: GstElementSetStateFn,
    buffer_new_allocate: GstBufferNewAllocateFn,
    buffer_fill: GstBufferFillFn,
    buffer_map: GstBufferMapFn,
    buffer_unmap: GstBufferUnmapFn,
    app_src_push_buffer: GstAppSrcPushBufferFn,
    app_sink_try_pull_sample: GstAppSinkTryPullSampleFn,
    sample_get_buffer: GstSampleGetBufferFn,
    sample_get_caps: GstSampleGetCapsFn,
    caps_get_structure: GstCapsGetStructureFn,
    structure_get_int: GstStructureGetIntFn,
}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn gst_api() -> Option<&'static GstApi> {
    static API: OnceLock<Option<GstApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let gst = libc::dlopen(
            c"libgstreamer-1.0.so.0".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        let app = libc::dlopen(
            c"libgstapp-1.0.so.0".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        if gst.is_null() || app.is_null() {
            return None;
        }
        let init_check: GstInitCheckFn = dl_sym(gst, b"gst_init_check\0")?;
        let mut err: *mut GError = ptr::null_mut();
        if init_check(ptr::null_mut(), ptr::null_mut(), &mut err) == 0 {
            return None;
        }
        Some(GstApi {
            element_factory_find: dl_sym(gst, b"gst_element_factory_find\0")?,
            object_unref: dl_sym(gst, b"gst_object_unref\0")?,
            mini_object_unref: dl_sym(gst, b"gst_mini_object_unref\0")?,
            parse_launch: dl_sym(gst, b"gst_parse_launch\0")?,
            bin_get_by_name: dl_sym(gst, b"gst_bin_get_by_name\0")?,
            element_set_state: dl_sym(gst, b"gst_element_set_state\0")?,
            buffer_new_allocate: dl_sym(gst, b"gst_buffer_new_allocate\0")?,
            buffer_fill: dl_sym(gst, b"gst_buffer_fill\0")?,
            buffer_map: dl_sym(gst, b"gst_buffer_map\0")?,
            buffer_unmap: dl_sym(gst, b"gst_buffer_unmap\0")?,
            app_src_push_buffer: dl_sym(app, b"gst_app_src_push_buffer\0")?,
            app_sink_try_pull_sample: dl_sym(app, b"gst_app_sink_try_pull_sample\0")?,
            sample_get_buffer: dl_sym(gst, b"gst_sample_get_buffer\0")?,
            sample_get_caps: dl_sym(gst, b"gst_sample_get_caps\0")?,
            caps_get_structure: dl_sym(gst, b"gst_caps_get_structure\0")?,
            structure_get_int: dl_sym(gst, b"gst_structure_get_int\0")?,
        })
    })
    .as_ref()
}

/// 候选解码器描述（硬解优先，软解兜底）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecoderCandidate {
    pub element: &'static str,
    pub codec: VideoCodec,
    pub hw: bool,
}

pub const H264_DECODER_CANDIDATES: &[DecoderCandidate] = &[
    DecoderCandidate {
        element: "vah264dec",
        codec: VideoCodec::H264,
        hw: true,
    },
    DecoderCandidate {
        element: "vaapih264dec",
        codec: VideoCodec::H264,
        hw: true,
    },
    DecoderCandidate {
        element: "nvh264dec",
        codec: VideoCodec::H264,
        hw: true,
    },
    DecoderCandidate {
        element: "avdec_h264",
        codec: VideoCodec::H264,
        hw: false,
    },
    DecoderCandidate {
        element: "openh264dec",
        codec: VideoCodec::H264,
        hw: false,
    },
];

pub const HEVC_DECODER_CANDIDATES: &[DecoderCandidate] = &[
    DecoderCandidate {
        element: "vah265dec",
        codec: VideoCodec::Hevc,
        hw: true,
    },
    DecoderCandidate {
        element: "vaapih265dec",
        codec: VideoCodec::Hevc,
        hw: true,
    },
    DecoderCandidate {
        element: "nvh265dec",
        codec: VideoCodec::Hevc,
        hw: true,
    },
    DecoderCandidate {
        element: "avdec_h265",
        codec: VideoCodec::Hevc,
        hw: false,
    },
    DecoderCandidate {
        element: "libde265dec",
        codec: VideoCodec::Hevc,
        hw: false,
    },
];

/// Probe whether GStreamer 1.0 runtime libraries can be loaded via `dlopen`.
pub fn gst_available() -> bool {
    gst_api().is_some()
}

pub fn candidates_for(codec: VideoCodec) -> &'static [DecoderCandidate] {
    match codec {
        VideoCodec::H264 => H264_DECODER_CANDIDATES,
        VideoCodec::Hevc => HEVC_DECODER_CANDIDATES,
        VideoCodec::Av1 => &[],
    }
}

fn factory_exists(api: &GstApi, name: &str) -> bool {
    let Ok(c) = CString::new(name) else {
        return false;
    };
    let f = unsafe { (api.element_factory_find)(c.as_ptr()) };
    if !f.is_null() {
        unsafe { (api.object_unref)(f) };
        true
    } else {
        false
    }
}

/// 枚举当前 Linux 宿主 GStreamer 可用的 H.264 / HEVC 解码器（硬解优先）。
pub fn enumerate_decoders() -> Vec<DecoderCandidate> {
    let Some(api) = gst_api() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cand in H264_DECODER_CANDIDATES
        .iter()
        .chain(HEVC_DECODER_CANDIDATES.iter())
    {
        if factory_exists(api, cand.element) {
            out.push(*cand);
        }
    }
    out
}

pub fn pick_best_decoder(codec: VideoCodec) -> Option<DecoderCandidate> {
    let api = gst_api()?;
    candidates_for(codec)
        .iter()
        .copied()
        .find(|c| factory_exists(api, c.element))
}

/// 进程内 GStreamer 解码输出的 BGRx 帧（与 `CAIRO_FORMAT_RGB24` 内存布局一致）。
pub struct DecodedBgraFrame {
    pub width: u32,
    pub height: u32,
    pub hw_accel: bool,
    pub element: &'static str,
    pub data: Vec<u8>,
}

/// Linux GStreamer 进程内视频解码器。
pub struct GstVideoDecoder {
    pipeline: *mut c_void,
    appsrc: *mut c_void,
    appsink: *mut c_void,
    codec: VideoCodec,
    element: &'static str,
    hw_accel: bool,
    last_w: u32,
    last_h: u32,
}

unsafe impl Send for GstVideoDecoder {}

fn build_pipeline_desc(codec: VideoCodec, element: &str) -> Result<String, String> {
    let (caps, parser) = match codec {
        VideoCodec::H264 => (
            "video/x-h264,stream-format=byte-stream,alignment=au",
            "h264parse",
        ),
        VideoCodec::Hevc => (
            "video/x-h265,stream-format=byte-stream,alignment=au",
            "h265parse",
        ),
        VideoCodec::Av1 => return Err("AV1 decoder pipeline is not implemented on Linux".into()),
    };
    Ok(format!(
        "appsrc name=src is-live=true do-timestamp=true format=time caps=\"{caps}\" \
         ! {parser} ! {element} ! videoconvert ! video/x-raw,format=BGRx \
         ! appsink name=sink sync=false emit-signals=false max-buffers=2 drop=true"
    ))
}

impl GstVideoDecoder {
    pub fn open(codec: VideoCodec) -> Result<Self, String> {
        let cand = pick_best_decoder(codec)
            .ok_or_else(|| format!("no GStreamer decoder available for {}", codec.as_str()))?;
        Self::open_with_candidate(cand)
    }

    pub fn open_with_candidate(cand: DecoderCandidate) -> Result<Self, String> {
        let api = gst_api()
            .ok_or_else(|| "libgstreamer-1.0.so.0 / libgstapp-1.0.so.0 unavailable".to_string())?;
        let desc = build_pipeline_desc(cand.codec, cand.element)?;
        let cdesc = CString::new(desc).map_err(|_| "invalid pipeline description".to_string())?;
        let mut err: *mut GError = ptr::null_mut();
        let pipeline = unsafe { (api.parse_launch)(cdesc.as_ptr(), &mut err) };
        if pipeline.is_null() {
            let msg = if !err.is_null() && !unsafe { (*err).message }.is_null() {
                unsafe { CStr::from_ptr((*err).message) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                "gst_parse_launch returned null".into()
            };
            return Err(format!("open {} failed: {msg}", cand.element));
        }
        let appsrc = unsafe { (api.bin_get_by_name)(pipeline, c"src".as_ptr()) };
        let appsink = unsafe { (api.bin_get_by_name)(pipeline, c"sink".as_ptr()) };
        if appsrc.is_null() || appsink.is_null() {
            unsafe {
                if !appsrc.is_null() {
                    (api.object_unref)(appsrc);
                }
                if !appsink.is_null() {
                    (api.object_unref)(appsink);
                }
                (api.element_set_state)(pipeline, GST_STATE_NULL);
                (api.object_unref)(pipeline);
            }
            return Err(format!("pipeline {} missing appsrc/appsink", cand.element));
        }
        let rc = unsafe { (api.element_set_state)(pipeline, GST_STATE_PLAYING) };
        if rc == 0 {
            unsafe {
                (api.object_unref)(appsrc);
                (api.object_unref)(appsink);
                (api.element_set_state)(pipeline, GST_STATE_NULL);
                (api.object_unref)(pipeline);
            }
            return Err(format!("pipeline {} failed to enter PLAYING", cand.element));
        }
        Ok(Self {
            pipeline,
            appsrc,
            appsink,
            codec: cand.codec,
            element: cand.element,
            hw_accel: cand.hw,
            last_w: 0,
            last_h: 0,
        })
    }

    pub fn element_name(&self) -> &'static str {
        self.element
    }

    pub fn hw_accel(&self) -> bool {
        self.hw_accel
    }

    pub fn reset(&mut self) {
        if let Ok(reopened) = Self::open_with_candidate(DecoderCandidate {
            element: self.element,
            codec: self.codec,
            hw: self.hw_accel,
        }) {
            *self = reopened;
        }
    }

    pub fn decode(
        &mut self,
        annex_b: &[u8],
        _pts_us: i64,
    ) -> Result<Option<DecodedBgraFrame>, String> {
        if annex_b.is_empty() {
            return Ok(None);
        }
        let api = gst_api().ok_or_else(|| "gstreamer unavailable".to_string())?;
        let buf =
            unsafe { (api.buffer_new_allocate)(ptr::null_mut(), annex_b.len(), ptr::null_mut()) };
        if buf.is_null() {
            return Err("gst_buffer_new_allocate returned null".into());
        }
        let filled =
            unsafe { (api.buffer_fill)(buf, 0, annex_b.as_ptr() as *const c_void, annex_b.len()) };
        if filled != annex_b.len() {
            unsafe { (api.mini_object_unref)(buf) };
            return Err("gst_buffer_fill short write".into());
        }
        // gst_app_src_push_buffer takes ownership of `buf`.
        let push_rc = unsafe { (api.app_src_push_buffer)(self.appsrc, buf) };
        if push_rc != 0 {
            return Err(format!("gst_app_src_push_buffer rc={push_rc}"));
        }

        // Wait briefly (up to 40ms) for a decoded frame, keeping only the latest if queued.
        let mut latest_sample: *mut c_void = ptr::null_mut();
        let mut sample = unsafe { (api.app_sink_try_pull_sample)(self.appsink, 40_000_000) };
        while !sample.is_null() {
            if !latest_sample.is_null() {
                unsafe { (api.mini_object_unref)(latest_sample) };
            }
            latest_sample = sample;
            sample = unsafe { (api.app_sink_try_pull_sample)(self.appsink, 0) };
        }
        if latest_sample.is_null() {
            return Ok(None);
        }

        let caps = unsafe { (api.sample_get_caps)(latest_sample) };
        let mut w = self.last_w as c_int;
        let mut h = self.last_h as c_int;
        if !caps.is_null() {
            let st = unsafe { (api.caps_get_structure)(caps, 0) };
            if !st.is_null() {
                let mut cw = 0;
                let mut ch = 0;
                if unsafe { (api.structure_get_int)(st, c"width".as_ptr(), &mut cw) } != 0 {
                    w = cw;
                }
                if unsafe { (api.structure_get_int)(st, c"height".as_ptr(), &mut ch) } != 0 {
                    h = ch;
                }
            }
        }
        let sbuf = unsafe { (api.sample_get_buffer)(latest_sample) };
        if sbuf.is_null() || w <= 0 || h <= 0 {
            unsafe { (api.mini_object_unref)(latest_sample) };
            return Ok(None);
        }
        let (wu, hu) = (w as u32, h as u32);
        self.last_w = wu;
        self.last_h = hu;
        let expected = (wu as usize)
            .checked_mul(hu as usize)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| "frame dimensions overflow".to_string())?;
        let mut map = GstMapInfo {
            memory: ptr::null_mut(),
            flags: 0,
            data: ptr::null_mut(),
            size: 0,
            maxsize: 0,
            user_data: [ptr::null_mut(); 4],
            _gst_reserved: [ptr::null_mut(); 4],
        };
        let mapped = unsafe { (api.buffer_map)(sbuf, &mut map, GST_MAP_READ) };
        let result = if mapped != 0 && !map.data.is_null() && map.size >= expected {
            let bytes = unsafe { std::slice::from_raw_parts(map.data, expected) }.to_vec();
            unsafe { (api.buffer_unmap)(sbuf, &mut map) };
            Ok(Some(DecodedBgraFrame {
                width: wu,
                height: hu,
                hw_accel: self.hw_accel,
                element: self.element,
                data: bytes,
            }))
        } else {
            if mapped != 0 {
                unsafe { (api.buffer_unmap)(sbuf, &mut map) };
            }
            Ok(None)
        };
        unsafe { (api.mini_object_unref)(latest_sample) };
        result
    }
}

impl Drop for GstVideoDecoder {
    fn drop(&mut self) {
        if let Some(api) = gst_api() {
            unsafe {
                if !self.pipeline.is_null() {
                    let _ = (api.element_set_state)(self.pipeline, GST_STATE_NULL);
                }
                if !self.appsrc.is_null() {
                    (api.object_unref)(self.appsrc);
                }
                if !self.appsink.is_null() {
                    (api.object_unref)(self.appsink);
                }
                if !self.pipeline.is_null() {
                    (api.object_unref)(self.pipeline);
                }
            }
        }
        self.pipeline = ptr::null_mut();
        self.appsrc = ptr::null_mut();
        self.appsink = ptr::null_mut();
    }
}

static PROBE_LOCK: Mutex<()> = Mutex::new(());

/// 实测 Linux GStreamer HEVC 硬解是否可用（仅硬件解码器通过静态样帧验证时返回 `true`）。
pub fn probe_hevc_hardware_decode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        let _guard = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let hw_cands: Vec<DecoderCandidate> = enumerate_decoders()
            .into_iter()
            .filter(|c| c.codec == VideoCodec::Hevc && c.hw)
            .collect();
        for cand in hw_cands {
            match GstVideoDecoder::open_with_candidate(cand) {
                Ok(mut dec) => {
                    if let Ok(Some(frame)) = dec.decode(HEVC_PROBE_IDR_ANNEXB, 0) {
                        crate::log_diag(&format!(
                            "[rd-linux-dec] probe hevc_hw=true element={} size={}x{}",
                            cand.element, frame.width, frame.height
                        ));
                        return true;
                    }
                }
                Err(e) => {
                    crate::log_diag(&format!(
                        "[rd-linux-dec] probe hevc_hw candidate {} failed: {e}",
                        cand.element
                    ));
                }
            }
        }
        false
    })
}

pub fn supports_yuv444_decode() -> bool {
    false
}

pub fn probe_hevc_p010_decode_verified() -> bool {
    false
}

pub fn probe_av1_decode_verified(_p010: bool) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_candidates_prioritize_hardware_before_software() {
        for codec in [VideoCodec::H264, VideoCodec::Hevc] {
            let list = candidates_for(codec);
            assert!(!list.is_empty());
            let first_sw = list.iter().position(|c| !c.hw).unwrap();
            assert!(list[..first_sw].iter().all(|c| c.hw));
            assert!(list[first_sw..].iter().all(|c| !c.hw));
        }
        assert!(candidates_for(VideoCodec::Av1).is_empty());
    }

    #[test]
    fn build_pipeline_rejects_av1_and_outputs_bgrx() {
        let p = build_pipeline_desc(VideoCodec::H264, "avdec_h264").unwrap();
        assert!(p.contains("h264parse"));
        assert!(p.contains("format=BGRx"));
        assert!(p.contains("appsink"));
        assert!(build_pipeline_desc(VideoCodec::Av1, "dav1ddec").is_err());
    }
}
