//! Windows Media Foundation H.264 硬件解码器（DXVA / D3D11 直出 NV12 纹理）。
//!
//! 接收 Annex-B H.264 压缩帧，经 `IMFDXGIDeviceManager` 绑定同适配器 D3D11 设备后，
//! 由 GPU 媒体单元直接解码到 D3D11 `ID3D11Texture2D`（NV12），零 CPU 像素拷贝送入
//! `ID3D11VideoProcessor` 渲染到 DXGI SwapChain。

use std::sync::OnceLock;

use windows::core::{Interface, GUID};
use windows::Win32::Foundation::{HMODULE, VARIANT_BOOL, VARIANT_TRUE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11Multithread, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Media::MediaFoundation::{
    CODECAPI_AVDecVideoAcceleration_H264, CODECAPI_AVLowLatencyMode, IMFActivate, IMFDXGIBuffer,
    IMFDXGIDeviceManager, IMFMediaType, IMFSample, IMFTransform, MFCreateDXGIDeviceManager,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFTEnumEx,
    MFVideoFormat_H264, MFVideoFormat_HEVC, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
    MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
    MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_COMMAND_DRAIN, MFT_MESSAGE_COMMAND_FLUSH,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MF_E_NOTACCEPTING, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_SUBTYPE, MF_SA_D3D11_AWARE,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL};

use crate::annexb;
use crate::video::{EncoderConfig, EncoderPreference, PixelFormat, VideoCodec};
use crate::win::mf::MfRuntime;

/// 解码后驻留在 GPU 显存中的单帧 NV12 纹理。
///
/// `_sample` 必须与 `texture` 同生命周期：Media Foundation 解码器依赖 `IMFSample`
/// 引用计数归零才回收对应显存表面。
pub struct DecodedSurface {
    pub texture: ID3D11Texture2D,
    pub subresource: u32,
    pub width: u32,
    pub height: u32,
    pub hw_d3d11: bool,
    _sample: IMFSample,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MfVideoArea {
    offset_x: u32, // MFOffset (fract: u16, value: i16)
    offset_y: u32,
    area_cx: i32,
    area_cy: i32,
}

pub struct MfH264Decoder {
    _runtime: MfRuntime,
    codec: VideoCodec,
    transform: IMFTransform,
    _manager: IMFDXGIDeviceManager,
    width: u32,
    height: u32,
    visible_width: u32,
    visible_height: u32,
    provides_samples: bool,
    awaiting_keyframe: bool,
}

impl MfH264Decoder {
    /// 在指定 D3D11 设备上创建支持 DXVA 硬解的 H.264 Media Foundation 解码器。
    pub fn open(device: &ID3D11Device, width: u32, height: u32) -> Result<Self, String> {
        Self::open_with_codec(device, VideoCodec::H264, width, height)
    }

    /// 在指定 D3D11 设备上创建支持 DXVA 硬解的 H.264 / HEVC Media Foundation 解码器。
    pub fn open_with_codec(
        device: &ID3D11Device,
        codec: VideoCodec,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        let runtime = MfRuntime::init().map_err(|e| format!("mf_init: {e}"))?;

        let mut token = 0u32;
        let mut manager = None;
        unsafe { MFCreateDXGIDeviceManager(&mut token, &mut manager) }
            .map_err(|e| format!("MFCreateDXGIDeviceManager: {e}"))?;
        let manager =
            manager.ok_or_else(|| "MFCreateDXGIDeviceManager returned null".to_string())?;
        unsafe { manager.ResetDevice(device, token) }
            .map_err(|e| format!("IMFDXGIDeviceManager::ResetDevice: {e}"))?;

        let activates = enumerate_decoders(codec)?;
        if activates.is_empty() {
            return Err(format!(
                "no_{}_decoder: no Media Foundation {} decoder found",
                codec.as_str(),
                codec.display_label()
            ));
        }

        let mut errors = Vec::new();
        for activate in activates {
            match Self::try_open_activate(&runtime, codec, activate, &manager, width, height) {
                Ok(dec) => return Ok(dec),
                Err(e) => errors.push(e),
            }
        }
        Err(format!(
            "{}_decoder_open_failed: {}",
            codec.as_str(),
            errors.join("; ")
        ))
    }

    fn try_open_activate(
        _runtime: &MfRuntime,
        codec: VideoCodec,
        activate: IMFActivate,
        manager: &IMFDXGIDeviceManager,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        let transform: IMFTransform =
            unsafe { activate.ActivateObject() }.map_err(|e| format!("ActivateObject: {e}"))?;

        // 配置低延迟 + DXVA 加速，并确认支持 D3D11 设备管理器。
        if let Ok(attrs) = unsafe { transform.GetAttributes() } {
            let d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE) }.unwrap_or(0);
            if d3d11_aware == 0 {
                return Err("decoder is not MF_SA_D3D11_AWARE".into());
            }
            let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1) };
            if codec == VideoCodec::H264 {
                let _ = unsafe { attrs.SetUINT32(&CODECAPI_AVDecVideoAcceleration_H264, 1) };
            }
        }
        // 同时尝试 ICodecAPI 属性（部分驱动只认 ICodecAPI）。
        if let Ok(codec_api) = transform.cast::<windows::Win32::Media::MediaFoundation::ICodecAPI>()
        {
            let v_true = VARIANT {
                Anonymous: VARIANT_0 {
                    Anonymous: std::mem::ManuallyDrop::new(VARIANT_0_0 {
                        vt: VT_BOOL,
                        wReserved1: 0,
                        wReserved2: 0,
                        wReserved3: 0,
                        Anonymous: VARIANT_0_0_0 {
                            boolVal: VARIANT_TRUE,
                        },
                    }),
                },
            };
            let _ = unsafe { codec_api.SetValue(&CODECAPI_AVLowLatencyMode, &v_true) };
            if codec == VideoCodec::H264 {
                let _ =
                    unsafe { codec_api.SetValue(&CODECAPI_AVDecVideoAcceleration_H264, &v_true) };
            }
            let _ = VARIANT_BOOL(0);
        }

        unsafe { transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize) }
            .map_err(|e| format!("MFT_MESSAGE_SET_D3D_MANAGER: {e}"))?;

        let init_w = width.max(64);
        let init_h = height.max(64);
        let in_subtype = match codec {
            VideoCodec::H264 => &MFVideoFormat_H264,
            VideoCodec::Hevc => &MFVideoFormat_HEVC,
        };
        let in_type = make_video_type(in_subtype, init_w, init_h)?;
        unsafe { transform.SetInputType(0, &in_type, 0) }
            .map_err(|e| format!("SetInputType({}): {e}", codec.display_label()))?;

        let (out_w, out_h, vis_w, vis_h) = negotiate_nv12_output(&transform, init_w, init_h)?;

        let out_info = unsafe { transform.GetOutputStreamInfo(0) }
            .map_err(|e| format!("GetOutputStreamInfo: {e}"))?;
        let provides_samples =
            (out_info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32)) != 0;

        unsafe {
            let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        }

        let runtime = MfRuntime::init().map_err(|e| format!("mf_init_clone: {e}"))?;
        Ok(Self {
            _runtime: runtime,
            codec,
            transform,
            _manager: manager.clone(),
            width: out_w,
            height: out_h,
            visible_width: vis_w,
            visible_height: vis_h,
            provides_samples,
            awaiting_keyframe: true,
        })
    }

    /// 丢弃内部参考缓冲，等待下一个 IDR 关键帧重新同步。
    pub fn reset(&mut self) {
        unsafe {
            let _ = self.transform.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
        }
        self.awaiting_keyframe = true;
    }

    pub fn visible_size(&self) -> (u32, u32) {
        (self.visible_width, self.visible_height)
    }

    /// 提交一帧 Annex-B H.264 数据并取出已解码的 D3D11 NV12 表面（低延迟下通常立即产出 1 帧）。
    pub fn decode(
        &mut self,
        annex_b: &[u8],
        pts_100ns: i64,
    ) -> Result<Vec<DecodedSurface>, String> {
        if annex_b.is_empty() {
            return Ok(Vec::new());
        }
        let info = annexb::inspect_for_codec(self.codec, annex_b);
        if self.awaiting_keyframe {
            if !info.has_idr {
                return Ok(Vec::new());
            }
            self.awaiting_keyframe = false;
        }

        let sample = make_input_sample(annex_b, pts_100ns)?;
        let mut out = Vec::new();

        match unsafe { self.transform.ProcessInput(0, &sample, 0) } {
            Ok(()) => {}
            Err(e) if e.code() == MF_E_NOTACCEPTING => {
                self.drain_outputs(&mut out)?;
                unsafe { self.transform.ProcessInput(0, &sample, 0) }
                    .map_err(|e| format!("ProcessInput(retry): {e}"))?;
            }
            Err(e) => return Err(format!("ProcessInput: {e}")),
        }

        self.drain_outputs(&mut out)?;
        Ok(out)
    }

    /// 排空解码器尾帧（用于测试或关闭前收尾）。
    pub fn drain(&mut self) -> Result<Vec<DecodedSurface>, String> {
        unsafe {
            let _ = self.transform.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
        }
        let mut out = Vec::new();
        self.drain_outputs(&mut out)?;
        Ok(out)
    }

    fn drain_outputs(&mut self, out: &mut Vec<DecodedSurface>) -> Result<(), String> {
        for _ in 0..16 {
            let mut buf = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: std::mem::ManuallyDrop::new(None),
                dwStatus: 0,
                pEvents: std::mem::ManuallyDrop::new(None),
            };
            if !self.provides_samples {
                let info = unsafe { self.transform.GetOutputStreamInfo(0) }
                    .map_err(|e| format!("GetOutputStreamInfo: {e}"))?;
                let sample =
                    unsafe { MFCreateSample() }.map_err(|e| format!("MFCreateSample(out): {e}"))?;
                let mem = unsafe { MFCreateMemoryBuffer(info.cbSize.max(64)) }
                    .map_err(|e| format!("MFCreateMemoryBuffer(out): {e}"))?;
                unsafe { sample.AddBuffer(&mem) }.map_err(|e| format!("AddBuffer(out): {e}"))?;
                buf.pSample = std::mem::ManuallyDrop::new(Some(sample));
            }

            let mut status = 0u32;
            let res = unsafe {
                self.transform
                    .ProcessOutput(0, std::slice::from_mut(&mut buf), &mut status)
            };
            let sample = unsafe { std::mem::ManuallyDrop::take(&mut buf.pSample) };
            let _events = unsafe { std::mem::ManuallyDrop::take(&mut buf.pEvents) };

            match res {
                Ok(()) => {
                    if let Some(sample) = sample {
                        let surface = self.extract_surface(sample)?;
                        out.push(surface);
                    }
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    let (w, h, vw, vh) =
                        negotiate_nv12_output(&self.transform, self.width, self.height)?;
                    self.width = w;
                    self.height = h;
                    self.visible_width = vw;
                    self.visible_height = vh;
                    let info = unsafe { self.transform.GetOutputStreamInfo(0) }
                        .map_err(|e| format!("GetOutputStreamInfo(change): {e}"))?;
                    self.provides_samples =
                        (info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32)) != 0;
                }
                Err(e) => return Err(format!("ProcessOutput: {e}")),
            }
        }
        Ok(())
    }

    fn extract_surface(&self, sample: IMFSample) -> Result<DecodedSurface, String> {
        let buffer = unsafe { sample.GetBufferByIndex(0) }
            .map_err(|e| format!("GetBufferByIndex(0): {e}"))?;
        let dxgi_buf: IMFDXGIBuffer = buffer
            .cast()
            .map_err(|e| format!("decoded sample is not IMFDXGIBuffer (non-D3D11): {e}"))?;
        let mut raw = std::ptr::null_mut();
        unsafe { dxgi_buf.GetResource(&ID3D11Texture2D::IID, &mut raw) }
            .map_err(|e| format!("IMFDXGIBuffer::GetResource: {e}"))?;
        let texture = unsafe { ID3D11Texture2D::from_raw(raw) };
        let subresource = unsafe { dxgi_buf.GetSubresourceIndex() }
            .map_err(|e| format!("IMFDXGIBuffer::GetSubresourceIndex: {e}"))?;

        Ok(DecodedSurface {
            texture,
            subresource,
            width: self.visible_width,
            height: self.visible_height,
            hw_d3d11: true,
            _sample: sample,
        })
    }
}

/// Phase 5：实测本机 D3D11 + Media Foundation HEVC DXVA 硬解是否可用（含样帧实测，结果进程内缓存）。
///
/// 默认需显式设置 `MRD_ENABLE_HEVC=1` 启用，避免在缺 HEVC 扩展或驱动异常的机器上阻塞/崩溃握手。
pub fn probe_hevc_hardware_decode_verified() -> bool {
    if std::env::var("MRD_ENABLE_HEVC").as_deref() != Ok("1")
        || std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1")
    {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        let mut device = None;
        let mut context = None;
        let ok = unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .is_ok()
        };
        if !ok {
            return false;
        }
        let (Some(device), Some(context)) = (device, context) else {
            return false;
        };
        if let Ok(mt) = context.cast::<ID3D11Multithread>() {
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }
        let Ok(mut decoder) = MfH264Decoder::open_with_codec(&device, VideoCodec::Hevc, 640, 360)
        else {
            return false;
        };
        // 若本机同时具备 HEVC 硬件编码器，用真实 HEVC 样帧跑一次真解码闭环校验；
        // 否则仅确认 D3D11_AWARE 的 HEVC 解码器成功激活并协商 NV12 输出（允许纯硬解设备作为 Viewer）。
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::Hevc,
        };
        if let Ok(mut enc) = crate::win::mf::open_encoder(&cfg) {
            let blank = vec![16u8; PixelFormat::Nv12.frame_len(640, 360)];
            for i in 0..4i64 {
                if let Ok(frames) = enc.encode(&blank, i * 333_333) {
                    for f in frames {
                        if let Ok(surfaces) = decoder.decode(&f.data, f.pts_100ns) {
                            if surfaces.iter().any(|s| s.hw_d3d11) {
                                return true;
                            }
                        }
                    }
                }
            }
            if let Ok(frames) = enc.flush() {
                for f in frames {
                    if let Ok(surfaces) = decoder.decode(&f.data, f.pts_100ns) {
                        if surfaces.iter().any(|s| s.hw_d3d11) {
                            return true;
                        }
                    }
                }
            }
            if let Ok(surfaces) = decoder.drain() {
                if surfaces.iter().any(|s| s.hw_d3d11) {
                    return true;
                }
            }
            return false;
        }
        true
    })
}

fn enumerate_decoders(codec: VideoCodec) -> Result<Vec<IMFActivate>, String> {
    let input = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: match codec {
            VideoCodec::H264 => MFVideoFormat_H264,
            VideoCodec::Hevc => MFVideoFormat_HEVC,
        },
    };
    let output = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: MFVideoFormat_NV12,
    };

    let mut out = Vec::new();
    for flags in [
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
    ] {
        out.extend(enum_decoders_with_flags(flags, &input, &output)?);
    }
    Ok(out)
}

fn enum_decoders_with_flags(
    flags: MFT_ENUM_FLAG,
    input: &MFT_REGISTER_TYPE_INFO,
    output: &MFT_REGISTER_TYPE_INFO,
) -> Result<Vec<IMFActivate>, String> {
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count = 0u32;
    unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_DECODER,
            flags,
            Some(input),
            Some(output),
            &mut activates,
            &mut count,
        )
    }
    .map_err(|e| format!("MFTEnumEx(decoder): {e}"))?;

    let mut list = Vec::new();
    if !activates.is_null() && count > 0 {
        unsafe {
            let slice = std::slice::from_raw_parts_mut(activates, count as usize);
            for slot in slice {
                if let Some(act) = slot.take() {
                    list.push(act);
                }
            }
            CoTaskMemFree(Some(activates as *const _));
        }
    }
    Ok(list)
}

fn make_video_type(subtype: &GUID, width: u32, height: u32) -> Result<IMFMediaType, String> {
    let ty = unsafe { MFCreateMediaType() }.map_err(|e| format!("MFCreateMediaType: {e}"))?;
    unsafe {
        ty.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| format!("SetGUID(major): {e}"))?;
        ty.SetGUID(&MF_MT_SUBTYPE, subtype)
            .map_err(|e| format!("SetGUID(sub): {e}"))?;
        ty.SetUINT64(&MF_MT_FRAME_SIZE, ((width as u64) << 32) | (height as u64))
            .map_err(|e| format!("SetUINT64(size): {e}"))?;
        ty.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| format!("SetUINT32(interlace): {e}"))?;
    }
    Ok(ty)
}

fn negotiate_nv12_output(
    transform: &IMFTransform,
    fallback_w: u32,
    fallback_h: u32,
) -> Result<(u32, u32, u32, u32), String> {
    let mut idx = 0u32;
    loop {
        let ty = match unsafe { transform.GetOutputAvailableType(0, idx) } {
            Ok(t) => t,
            Err(_) => {
                return Err("decoder does not expose NV12 output type".into());
            }
        };
        idx += 1;
        let sub = unsafe { ty.GetGUID(&MF_MT_SUBTYPE) }.ok();
        if sub != Some(MFVideoFormat_NV12) {
            continue;
        }
        unsafe { transform.SetOutputType(0, &ty, 0) }
            .map_err(|e| format!("SetOutputType(NV12): {e}"))?;

        let (mut w, mut h) = unsafe { ty.GetUINT64(&MF_MT_FRAME_SIZE) }
            .map(|packed| ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32))
            .unwrap_or((fallback_w, fallback_h));
        if w == 0 || h == 0 {
            w = fallback_w;
            h = fallback_h;
        }
        let (mut vis_w, mut vis_h) = (w, h);
        let mut blob = [0u8; std::mem::size_of::<MfVideoArea>()];
        if unsafe { ty.GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut blob, None) }.is_ok() {
            let area: MfVideoArea =
                unsafe { std::ptr::read_unaligned(blob.as_ptr().cast::<MfVideoArea>()) };
            if area.area_cx > 0 && area.area_cy > 0 {
                vis_w = (area.area_cx as u32).min(w);
                vis_h = (area.area_cy as u32).min(h);
            }
        }
        return Ok((w, h, vis_w, vis_h));
    }
}

fn make_input_sample(annex_b: &[u8], pts_100ns: i64) -> Result<IMFSample, String> {
    let sample = unsafe { MFCreateSample() }.map_err(|e| format!("MFCreateSample: {e}"))?;
    let buf = unsafe { MFCreateMemoryBuffer(annex_b.len() as u32) }
        .map_err(|e| format!("MFCreateMemoryBuffer: {e}"))?;
    unsafe {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        buf.Lock(&mut ptr, None, None)
            .map_err(|e| format!("IMFMediaBuffer::Lock: {e}"))?;
        std::ptr::copy_nonoverlapping(annex_b.as_ptr(), ptr, annex_b.len());
        buf.Unlock()
            .map_err(|e| format!("IMFMediaBuffer::Unlock: {e}"))?;
        buf.SetCurrentLength(annex_b.len() as u32)
            .map_err(|e| format!("SetCurrentLength: {e}"))?;
        sample
            .AddBuffer(&buf)
            .map_err(|e| format!("AddBuffer: {e}"))?;
        sample
            .SetSampleTime(pts_100ns)
            .map_err(|e| format!("SetSampleTime: {e}"))?;
    }
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{EncoderConfig, EncoderPreference, PixelFormat};
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Multithread, D3D11_BIND_RENDER_TARGET,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
        D3D11_SUBRESOURCE_DATA, D3D11_TEXTURE2D_DESC,
    };
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};

    #[test]
    #[ignore = "requires a D3D11 GPU and Windows Media Foundation H.264 HW encoder + decoder"]
    fn hardware_encode_decode_d3d11_roundtrip() {
        let mut device = None;
        let mut context = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .unwrap();
        }
        let device = device.unwrap();
        let context = context.unwrap();
        unsafe {
            let _ = context
                .cast::<ID3D11Multithread>()
                .unwrap()
                .SetMultithreadProtected(true);
        }

        let mut texture = None;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: 1920,
            Height: 1080,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            MipLevels: 1,
            ArraySize: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            ..Default::default()
        };
        let pixels = vec![0xff2266aau32; 1920 * 1080];
        let data = D3D11_SUBRESOURCE_DATA {
            pSysMem: pixels.as_ptr().cast(),
            SysMemPitch: 1920 * 4,
            SysMemSlicePitch: 0,
        };
        unsafe {
            device
                .CreateTexture2D(&desc, Some(&data), Some(&mut texture))
                .unwrap();
        }
        let texture = texture.unwrap();

        let enc_cfg = EncoderConfig {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 12_000_000,
            gop: 60,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::H264,
        };
        let mut encoder = crate::win::mf::open_gpu(&enc_cfg, &texture).unwrap();
        let mut decoder = MfH264Decoder::open(&device, 1920, 1080).unwrap();

        let mut encoded_count = 0usize;
        let mut decoded_count = 0usize;
        for i in 0..60i64 {
            let frames = encoder
                .encode_texture(&texture, i * 10_000_000 / 60)
                .unwrap();
            for f in frames {
                encoded_count += 1;
                let surfaces = decoder.decode(&f.data, f.pts_100ns).unwrap();
                for s in surfaces {
                    assert!(s.hw_d3d11);
                    assert_eq!((s.width, s.height), (1920, 1080));
                    decoded_count += 1;
                }
            }
        }
        let before_flush_decoded = decoded_count;
        for f in encoder.flush().unwrap() {
            encoded_count += 1;
            decoded_count += decoder.decode(&f.data, f.pts_100ns).unwrap().len();
        }
        decoded_count += decoder.drain().unwrap().len();
        eprintln!(
            "HW roundtrip: encoded={encoded_count}, decoded_d3d11={decoded_count}, before_flush_decoded={before_flush_decoded}"
        );
        assert!(encoded_count >= 55 && decoded_count >= 55);
        assert!(
            before_flush_decoded >= 57,
            "MF_LOW_LATENCY=1 下编解码管线滞留应 ≤3 帧，实测 flush 前仅解出 {before_flush_decoded}/60 帧"
        );
    }

    #[test]
    #[ignore = "requires a D3D11 GPU and Windows Media Foundation HEVC HW encoder + decoder"]
    fn hardware_hevc_encode_decode_d3d11_roundtrip() {
        let mut device = None;
        let mut context = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .unwrap();
        }
        let device = device.unwrap();
        let context = context.unwrap();
        unsafe {
            let _ = context
                .cast::<ID3D11Multithread>()
                .unwrap()
                .SetMultithreadProtected(true);
        }

        let mut texture = None;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: 1920,
            Height: 1080,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            MipLevels: 1,
            ArraySize: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            ..Default::default()
        };
        let pixels = vec![0xff3388ccu32; 1920 * 1080];
        let data = D3D11_SUBRESOURCE_DATA {
            pSysMem: pixels.as_ptr().cast(),
            SysMemPitch: 1920 * 4,
            SysMemSlicePitch: 0,
        };
        unsafe {
            device
                .CreateTexture2D(&desc, Some(&data), Some(&mut texture))
                .unwrap();
        }
        let texture = texture.unwrap();

        let enc_cfg = EncoderConfig {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 12_000_000,
            gop: 60,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::Hevc,
        };
        let mut encoder = crate::win::mf::open_gpu(&enc_cfg, &texture).unwrap();
        let mut decoder =
            MfH264Decoder::open_with_codec(&device, VideoCodec::Hevc, 1920, 1080).unwrap();

        let mut encoded_count = 0usize;
        let mut decoded_count = 0usize;
        for i in 0..60i64 {
            let frames = encoder
                .encode_texture(&texture, i * 10_000_000 / 60)
                .unwrap();
            for f in frames {
                encoded_count += 1;
                let surfaces = decoder.decode(&f.data, f.pts_100ns).unwrap();
                for s in surfaces {
                    assert!(s.hw_d3d11);
                    assert_eq!((s.width, s.height), (1920, 1080));
                    decoded_count += 1;
                }
            }
        }
        let before_flush_decoded = decoded_count;
        for f in encoder.flush().unwrap() {
            encoded_count += 1;
            decoded_count += decoder.decode(&f.data, f.pts_100ns).unwrap().len();
        }
        decoded_count += decoder.drain().unwrap().len();
        eprintln!(
            "HW HEVC roundtrip: encoded={encoded_count}, decoded_d3d11={decoded_count}, before_flush_decoded={before_flush_decoded}"
        );
        assert!(encoded_count >= 55 && decoded_count >= 55);
        assert!(
            before_flush_decoded >= 55,
            "HEVC MF_LOW_LATENCY=1 下编解码管线滞留应 ≤5 帧，实测 flush 前仅解出 {before_flush_decoded}/60 帧"
        );
    }
}
