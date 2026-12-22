//! macOS H.264 编码：VideoToolbox（`VTCompressionSession`，系统自带硬编）。
//!
//! 设计取舍：不引入 objc2/block2 依赖，只用 `libc` 声明所需的 C 符号，输出走
//! `VTCompressionOutputCallback`。系统框架（CoreFoundation / CoreMedia / CoreVideo /
//! VideoToolbox）在 `build.rs` 里按平台链接。
//!
//! 输入是 NV12 紧凑布局（`pixel_format()` 默认值）。RD17 的 4:4:4 清晰文字模式在 macOS 上
//! 暂未启用：`probe_sps_format` 返回 `None`，流水线按 4:2:0 走。
//!
//! macOS 完整版修复：
//! - `CMTime` 必须按值传 24 字节结构体（此前误写成 `i64` / `i32`，x86_64/arm64 ABI 错位，
//!   导致 `VTCompressionSessionEncodeFrame` 之后回调 `status=-17283`、无数据缓冲）；
//! - 输出从 `CMFormatDescription` 取 SPS/PPS 并随关键帧带内发送（与 Windows MFT 同契约）；
//! - `request_keyframe` 真正通过 `kVTEncodeFrameOptionKey_ForceKeyFrame` 生效；
//! - 关闭帧重排（`AllowFrameReordering=false`）并开启 `RealTime`，保证低延迟、无 B 帧。

use std::ffi::{c_int, c_void};
use std::sync::{Arc, Mutex};

use crate::video::{EncodeError, EncodedFrame, Encoder, EncoderConfig, EncoderKind};

type VTCompressionSessionRef = *mut c_void;
type OSStatus = i32;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFTypeRef = *const c_void;
type CFIndex = isize;

/// CoreMedia `CMTime`（24 字节，按值传递）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

const CM_TIME_FLAGS_VALID: u32 = 1;
/// `kCMTimeInvalid`。
const CM_TIME_INVALID: CMTime = CMTime {
    value: 0,
    timescale: 0,
    flags: 0,
    epoch: 0,
};

/// 输入帧 PTS 以 100ns 为单位；用 10 MHz 时基直接映射，不丢精度。
fn cm_time_from_100ns(pts_100ns: i64) -> CMTime {
    CMTime {
        value: pts_100ns,
        timescale: 10_000_000,
        flags: CM_TIME_FLAGS_VALID,
        epoch: 0,
    }
}

/// `kCMVideoCodecType_H264` = `avc1`（FourCC 大端序）。
const CM_VIDEO_CODEC_TYPE_H264: u32 = u32::from_be_bytes(*b"avc1");

/// `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange` = `'420v'`。
const PIXEL_FORMAT_420_VIDEO: u32 = u32::from_be_bytes(*b"420v");

const START_CODE: [u8; 4] = [0, 0, 0, 1];

unsafe extern "C" {
    fn VTCompressionSessionCreate(
        allocator: *mut c_void,
        width: c_int,
        height: c_int,
        codec_type: u32,
        encoder_specification: *mut c_void,
        source_image_buffer_attributes: *mut c_void,
        compressed_data_allocator: *mut c_void,
        output_callback: *mut c_void,
        output_callback_ref_con: *mut c_void,
        session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: *mut c_void,
        presentation_timestamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut c_void,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_presentation_timestamp: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
    fn VTSessionSetProperty(
        session: VTCompressionSessionRef,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;

    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;
    static kCFBooleanTrue: CFTypeRef;
    static kCFBooleanFalse: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFRelease(obj: *const c_void);
    fn CFNumberCreate(
        allocator: *const c_void,
        the_type: c_int,
        value_ptr: *const c_void,
    ) -> CFTypeRef;
    fn CMSampleBufferGetOutputPresentationTimeStamp(sbuf: *mut c_void) -> CMTime;
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: CFIndex,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFDictionaryRef;

    fn CVPixelBufferCreate(
        allocator: *mut c_void,
        width: usize,
        height: usize,
        pixel_format_type: u32,
        pixel_buffer_attributes: *mut c_void,
        pixel_buffer_out: *mut *mut c_void,
    ) -> OSStatus;
    fn CVPixelBufferLockBaseAddress(buffer: *mut c_void, flags: u64) -> OSStatus;
    fn CVPixelBufferUnlockBaseAddress(buffer: *mut c_void, flags: u64) -> OSStatus;
    fn CVPixelBufferGetBaseAddressOfPlane(buffer: *mut c_void, plane: usize) -> *mut u8;
    fn CVPixelBufferGetBytesPerRowOfPlane(buffer: *mut c_void, plane: usize) -> usize;

    fn CMSampleBufferGetDataBuffer(sbuf: *mut c_void) -> *mut c_void;
    fn CMSampleBufferGetFormatDescription(sbuf: *mut c_void) -> *mut c_void;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        format_description: *const c_void,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut c_int,
    ) -> OSStatus;
    fn CMBlockBufferGetDataLength(bbuf: *mut c_void) -> usize;
    fn CMBlockBufferCopyDataBytes(
        bbuf: *mut c_void,
        offset_to_data: usize,
        data_length: usize,
        destination: *mut u8,
    ) -> OSStatus;
}

/// 从样本的 `CMFormatDescription` 取 H.264 参数集 `(SPS, PPS)`（不含起始码）。
unsafe fn extract_parameter_sets(format: *mut c_void) -> Option<(Vec<u8>, Vec<u8>)> {
    if format.is_null() {
        return None;
    }
    let read = |index: usize| -> Option<Vec<u8>> {
        let mut ptr: *const u8 = std::ptr::null();
        let mut len = 0usize;
        let mut count = 0usize;
        let mut nal_len = 0i32;
        let rc = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            format,
            index,
            &mut ptr,
            &mut len,
            &mut count,
            &mut nal_len,
        );
        if rc != 0 || ptr.is_null() || len == 0 || count <= index {
            return None;
        }
        Some(std::slice::from_raw_parts(ptr, len).to_vec())
    };
    Some((read(0)?, read(1)?))
}

/// 一次 VT 输出回调的原始结果。
#[derive(Default)]
struct CallbackSink {
    frames: Vec<EncodedFrame>,
    error: Option<String>,
    /// 最近一次从 `CMFormatDescription` 读到的参数集 `(SPS, PPS)`（无起始码）。
    parameter_sets: Option<(Vec<u8>, Vec<u8>)>,
}

struct CallbackCtx {
    sink: Arc<Mutex<CallbackSink>>,
    sps: Arc<Mutex<Option<(u8, u32)>>>,
}

extern "C" fn output_callback(
    ref_con: *mut c_void,
    _source: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    sample_buffer: *mut c_void,
) {
    // 回调的 `refCon` 是我们传入的 `*mut VtEncoder`。用裸指针而不是借用，
    // 避免与 `&mut self`（encode 内部）形成别名 UB。
    if ref_con.is_null() {
        return;
    }
    // P1-22：refCon 指向 Arc 堆上的 CallbackCtx，而不是可移动的 VtEncoder 本身，
    // 避免 `Box<VtEncoder>` 移动后回调访问悬空指针造成 UB。
    let ctx = unsafe { &*(ref_con as *const CallbackCtx) };
    let Ok(mut sink) = ctx.sink.lock() else {
        return;
    };
    if status != 0 {
        sink.error = Some(format!("VideoToolbox encode callback status={status}"));
        sink.frames.clear();
        return;
    }
    if sample_buffer.is_null() {
        sink.error = Some("VideoToolbox returned no sample buffer".into());
        return;
    }

    // 参数集（SPS/PPS）由 VT 通过 CMFormatDescription 下发；Annex-B 查看端要求
    // 参数集随关键帧带内到达（与 Windows MFT 后端「关键帧保证带 SPS/PPS」一致）。
    let format = unsafe { CMSampleBufferGetFormatDescription(sample_buffer) };
    if let Some((sps, pps)) = unsafe { extract_parameter_sets(format) } {
        let changed = sink
            .parameter_sets
            .as_ref()
            .map(|(old_sps, old_pps)| old_sps != &sps || old_pps != &pps)
            .unwrap_or(true);
        if changed {
            if let Some((profile, chroma)) = crate::annexb::sps_facts(&sps) {
                if let Ok(mut guard) = ctx.sps.lock() {
                    *guard = Some((profile, chroma));
                }
            }
            sink.parameter_sets = Some((sps, pps));
        }
    }

    let data = unsafe { CMSampleBufferGetDataBuffer(sample_buffer) };
    if data.is_null() {
        // 没有 VCL 数据的样本（仅参数集变更通知）：不产生输出帧，也不当作错误。
        return;
    }
    let len = unsafe { CMBlockBufferGetDataLength(data) };
    if len == 0 {
        return;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe { CMBlockBufferCopyDataBytes(data, 0, len, buf.as_mut_ptr()) };
    if rc != 0 {
        sink.error = Some(format!("CMBlockBufferCopyDataBytes rc={rc}"));
        return;
    }
    // VT 输出为 AVCC（4 字节长度前缀）；Host 侧按 Annex-B 消费，这里就地转起始码。
    let mut annexb = Vec::with_capacity(buf.len() + 32 * 4);
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let n = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
        i += 4;
        if n == 0 || i + n > buf.len() {
            break;
        }
        annexb.extend_from_slice(&START_CODE);
        annexb.extend_from_slice(&buf[i..i + n]);
        i += n;
    }
    if annexb.is_empty() {
        if buf.starts_with(&START_CODE) {
            annexb = buf;
        } else {
            annexb.extend_from_slice(&START_CODE);
            annexb.extend_from_slice(&buf);
        }
    }
    let info = crate::annexb::inspect(&annexb);
    let keyframe = info.has_idr;
    if keyframe && !(info.has_sps && info.has_pps) {
        if let Some((sps, pps)) = &sink.parameter_sets {
            let mut with_params =
                Vec::with_capacity(annexb.len() + sps.len() + pps.len() + 2 * START_CODE.len());
            with_params.extend_from_slice(&START_CODE);
            with_params.extend_from_slice(sps);
            with_params.extend_from_slice(&START_CODE);
            with_params.extend_from_slice(pps);
            with_params.extend_from_slice(&annexb);
            annexb = with_params;
        }
    }
    sink.frames.push(EncodedFrame {
        data: annexb,
        keyframe,
        pts_100ns: {
            let t = unsafe { CMSampleBufferGetOutputPresentationTimeStamp(sample_buffer) };
            if t.timescale > 0 && t.flags & CM_TIME_FLAGS_VALID != 0 {
                (t.value as i128 * 10_000_000 / t.timescale as i128) as i64
            } else {
                0
            }
        },
    });
}

/// VideoToolbox 会话封装。
pub struct VtEncoder {
    session: VTCompressionSessionRef,
    width: c_int,
    height: c_int,
    sink: Arc<Mutex<CallbackSink>>,
    /// 从真实 SPS 解析出的 `(profile_idc, chroma_format_idc)`，首帧编码后可用。
    sps: Arc<Mutex<Option<(u8, u32)>>>,
    callback_ctx: Arc<CallbackCtx>,
    force_keyframe: bool,
}

// 会话句柄只在单线程编码循环内使用（Host 侧同线程创建与送入帧）。
unsafe impl Send for VtEncoder {}

impl Encoder for VtEncoder {
    fn kind(&self) -> EncoderKind {
        EncoderKind::Hardware
    }

    fn name(&self) -> &str {
        "VideoToolbox H.264"
    }

    fn sps_profile(&self) -> Option<u8> {
        self.sps.lock().ok().and_then(|guard| guard.map(|(p, _)| p))
    }

    fn sps_chroma_format(&self) -> Option<u32> {
        self.sps.lock().ok().and_then(|guard| guard.map(|(_, c)| c))
    }

    fn encode(&mut self, frame: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        let (w, h) = (self.width as usize, self.height as usize);
        let need = w * h * 3 / 2;
        if frame.len() < need {
            return Err(EncodeError::InvalidConfig(format!(
                "NV12 frame too small: {} < {need} for {w}x{h}",
                frame.len()
            )));
        }
        let mut pixbuf: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            CVPixelBufferCreate(
                std::ptr::null_mut(),
                w,
                h,
                PIXEL_FORMAT_420_VIDEO,
                std::ptr::null_mut(),
                &mut pixbuf,
            )
        };
        if rc != 0 || pixbuf.is_null() {
            return Err(EncodeError::Os(format!("CVPixelBufferCreate rc={rc}")));
        }
        unsafe { CVPixelBufferLockBaseAddress(pixbuf, 0) };
        {
            let y = unsafe { CVPixelBufferGetBaseAddressOfPlane(pixbuf, 0) };
            let y_stride = unsafe { CVPixelBufferGetBytesPerRowOfPlane(pixbuf, 0) };
            let uv = unsafe { CVPixelBufferGetBaseAddressOfPlane(pixbuf, 1) };
            let uv_stride = unsafe { CVPixelBufferGetBytesPerRowOfPlane(pixbuf, 1) };
            if y.is_null() || uv.is_null() {
                unsafe {
                    CVPixelBufferUnlockBaseAddress(pixbuf, 0);
                    CFRelease(pixbuf);
                }
                return Err(EncodeError::Os("CVPixelBuffer plane is null".into()));
            }
            for row in 0..h {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        frame.as_ptr().add(row * w),
                        y.add(row * y_stride),
                        w,
                    );
                }
            }
            for row in 0..h / 2 {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        frame.as_ptr().add(w * h + row * w),
                        uv.add(row * uv_stride),
                        w,
                    );
                }
            }
        }
        {
            let mut sink = self
                .sink
                .lock()
                .map_err(|_| EncodeError::Os("sink poisoned".into()))?;
            sink.frames.clear();
            sink.error = None;
        }
        let force_keyframe = std::mem::take(&mut self.force_keyframe);
        let frame_properties = if force_keyframe {
            unsafe {
                let key: *const c_void = kVTEncodeFrameOptionKey_ForceKeyFrame;
                let value: *const c_void = kCFBooleanTrue;
                CFDictionaryCreate(
                    std::ptr::null(),
                    &key,
                    &value,
                    1,
                    &kCFTypeDictionaryKeyCallBacks as *const c_void,
                    &kCFTypeDictionaryValueCallBacks as *const c_void,
                )
            }
        } else {
            std::ptr::null()
        };
        // P1-22：先解锁像素缓冲再送入编码器，避免 VT 异步读取期间仍处于写锁状态。
        unsafe { CVPixelBufferUnlockBaseAddress(pixbuf, 0) };
        // 回调上下文 = Arc<CallbackCtx> 稳定堆地址（不会随 Box 移动而失效）。
        let ref_con: *mut c_void = Arc::as_ptr(&self.callback_ctx).cast_mut().cast();
        let status = unsafe {
            VTCompressionSessionEncodeFrame(
                self.session,
                pixbuf,
                cm_time_from_100ns(pts_100ns),
                CM_TIME_INVALID,
                frame_properties,
                ref_con,
                std::ptr::null_mut(),
            )
        };
        if !frame_properties.is_null() {
            unsafe { CFRelease(frame_properties) };
        }
        // VT 在调用返回前已 retain 像素缓冲，这里释放本地引用。
        unsafe { CFRelease(pixbuf) };
        if status != 0 {
            return Err(EncodeError::Os(format!(
                "VTCompressionSessionEncodeFrame status={status}"
            )));
        }
        // VT 异步：这里等本帧编码完成，才能同步返回输出帧。
        unsafe { VTCompressionSessionCompleteFrames(self.session, CM_TIME_INVALID) };
        let mut sink = self
            .sink
            .lock()
            .map_err(|_| EncodeError::Os("sink poisoned".into()))?;
        if let Some(e) = sink.error.take() {
            return Err(EncodeError::Os(e));
        }
        Ok(std::mem::take(&mut sink.frames))
    }

    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        self.force_keyframe = true;
        Ok(())
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.session.is_null() {
            return Ok(Vec::new());
        }
        unsafe { VTCompressionSessionCompleteFrames(self.session, CM_TIME_INVALID) };
        let mut sink = self
            .sink
            .lock()
            .map_err(|_| EncodeError::Os("sink poisoned".into()))?;
        Ok(std::mem::take(&mut sink.frames))
    }
}

impl Drop for VtEncoder {
    fn drop(&mut self) {
        if self.session.is_null() {
            return;
        }
        // 先清空未完成的回调，再销毁会话：避免回调打到已释放的编码器。
        unsafe {
            VTCompressionSessionCompleteFrames(self.session, CM_TIME_INVALID);
            VTCompressionSessionInvalidate(self.session);
            CFRelease(self.session);
        }
    }
}

/// VideoToolbox 是否可用（真机判定用）。
pub fn available() -> bool {
    true
}

/// RD17：macOS 侧暂不探测 4:4:4；返回 `None` 让流水线按 4:2:0 走。
pub fn probe_sps_format(_config: &EncoderConfig) -> Option<(u8, u32)> {
    None
}

/// 打开 VideoToolbox 编码器；会话创建失败时返回明确错误（不回落到第三方库）。
pub fn open_encoder(config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> {
    config
        .validate()
        .map_err(|e| EncodeError::InvalidConfig(e.to_string()))?;
    let sink = Arc::new(Mutex::new(CallbackSink::default()));
    let sps = Arc::new(Mutex::new(None));
    let callback_ctx = Arc::new(CallbackCtx {
        sink: sink.clone(),
        sps: sps.clone(),
    });
    let mut enc = Box::new(VtEncoder {
        session: std::ptr::null_mut(),
        width: config.width as c_int,
        height: config.height as c_int,
        sink,
        sps,
        callback_ctx: callback_ctx.clone(),
        force_keyframe: false,
    });
    let ref_con: *mut c_void = Arc::as_ptr(&callback_ctx).cast_mut().cast();
    let mut session: VTCompressionSessionRef = std::ptr::null_mut();
    let status = unsafe {
        VTCompressionSessionCreate(
            std::ptr::null_mut(),
            config.width as c_int,
            config.height as c_int,
            CM_VIDEO_CODEC_TYPE_H264,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            output_callback as *mut c_void,
            ref_con,
            &mut session,
        )
    };
    if status != 0 || session.is_null() {
        return Err(EncodeError::Os(format!(
            "VTCompressionSessionCreate status={status}",
        )));
    }
    // 低延迟直播约束：实时模式、禁止帧重排（无 B 帧）；属性设置失败不致命。
    unsafe {
        let _ = VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
        let _ = VTSessionSetProperty(
            session,
            kVTCompressionPropertyKey_AllowFrameReordering,
            kCFBooleanFalse,
        );
        // P1-22：真正下发码率/帧率/GOP 约束，而不是完全依赖 VideoToolbox 默认值。
        let set_i32 = |key: CFStringRef, val: i32| unsafe {
            let num = CFNumberCreate(std::ptr::null(), 9, (&val as *const i32).cast::<c_void>());
            if !num.is_null() {
                let _ = VTSessionSetProperty(session, key, num);
                CFRelease(num);
            }
        };
        set_i32(
            kVTCompressionPropertyKey_AverageBitRate,
            config.bitrate_bps as i32,
        );
        set_i32(
            kVTCompressionPropertyKey_ExpectedFrameRate,
            config.fps as i32,
        );
        set_i32(
            kVTCompressionPropertyKey_MaxKeyFrameInterval,
            config.gop as i32,
        );
    }
    enc.session = session;
    Ok(enc as Box<dyn Encoder>)
}
