//! Windows Media Foundation H.264 硬件解码器（DXVA / D3D11 直出 NV12 纹理）。
//!
//! 接收 Annex-B H.264 压缩帧，经 `IMFDXGIDeviceManager` 绑定同适配器 D3D11 设备后，
//! 由 GPU 媒体单元直接解码到 D3D11 `ID3D11Texture2D`（NV12），零 CPU 像素拷贝送入
//! `ID3D11VideoProcessor` 渲染到 DXGI SwapChain。

use std::sync::OnceLock;

use windows::core::{Interface, GUID, PWSTR};
use windows::Win32::Foundation::{HMODULE, VARIANT_BOOL, VARIANT_TRUE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11Multithread, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Media::MediaFoundation::{
    eAVEncAV1VProfile_Main_420_10, eAVEncH265VProfile_Main_420_10, eAVEncH265VProfile_Main_444_8,
    CODECAPI_AVDecVideoAcceleration_H264, CODECAPI_AVLowLatencyMode, IMFActivate, IMFDXGIBuffer,
    IMFDXGIDeviceManager, IMFMediaType, IMFSample, IMFTransform, MFCreateDXGIDeviceManager,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFTEnumEx,
    MFT_FRIENDLY_NAME_Attribute, MFVideoFormat_AV1, MFVideoFormat_AYUV, MFVideoFormat_H264,
    MFVideoFormat_HEVC, MFVideoFormat_NV12, MFVideoFormat_P010, MFVideoInterlace_Progressive,
    MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
    MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_COMMAND_DRAIN, MFT_MESSAGE_COMMAND_FLUSH,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MF_E_NOTACCEPTING, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE,
    MF_SA_D3D11_AWARE,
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
    /// Phase 1：解码输出纹理的实际像素格式（NV12 或 P010）。
    pub pixel_format: crate::video::PixelFormat,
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
    pixel_format: crate::video::PixelFormat,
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
        Self::open_with_codec_and_format(
            device,
            codec,
            crate::video::PixelFormat::Nv12,
            width,
            height,
        )
    }

    /// Phase 1：按请求的输出像素格式（NV12 / P010）打开 D3D11 硬件解码器。
    /// P010 只允许与 HEVC 组合；协商不到时直接报错，由调用方显式回退 NV12。
    pub fn open_with_codec_and_format(
        device: &ID3D11Device,
        codec: VideoCodec,
        pixel_format: crate::video::PixelFormat,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        if pixel_format == crate::video::PixelFormat::P010
            && !matches!(codec, VideoCodec::Hevc | VideoCodec::Av1)
        {
            return Err("p010 decoder output requires hevc or av1".into());
        }
        if pixel_format == crate::video::PixelFormat::Yuv444 && codec != VideoCodec::Hevc {
            return Err("yuv444 decoder output is only supported through hevc".into());
        }
        let runtime = MfRuntime::init().map_err(|e| format!("mf_init: {e}"))?;

        let mut token = 0u32;
        let mut manager = None;
        unsafe { MFCreateDXGIDeviceManager(&mut token, &mut manager) }
            .map_err(|e| format!("MFCreateDXGIDeviceManager: {e}"))?;
        let manager =
            manager.ok_or_else(|| "MFCreateDXGIDeviceManager returned null".to_string())?;
        unsafe { manager.ResetDevice(device, token) }
            .map_err(|e| format!("IMFDXGIDeviceManager::ResetDevice: {e}"))?;

        let mut activates = enumerate_decoders(codec, pixel_format)?;
        if pixel_format == crate::video::PixelFormat::P010 {
            // 部分硬件解码器按 NV12 枚举可见但支持 P010 输出，追加候选兜底尝试。
            if let Ok(extra) = enumerate_decoders(codec, crate::video::PixelFormat::Nv12) {
                activates.extend(extra);
            }
        }
        if activates.is_empty() {
            return Err(format!(
                "no_{}_decoder: no Media Foundation {} decoder found for {}",
                codec.as_str(),
                codec.display_label(),
                pixel_format.as_str()
            ));
        }

        let mut errors = Vec::new();
        for activate in activates {
            match Self::try_open_activate(
                &runtime,
                codec,
                pixel_format,
                activate,
                &manager,
                width,
                height,
            ) {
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
        pixel_format: crate::video::PixelFormat,
        activate: IMFActivate,
        manager: &IMFDXGIDeviceManager,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        let transform: IMFTransform =
            unsafe { activate.ActivateObject() }.map_err(|e| format!("ActivateObject: {e}"))?;
        let friendly_name = {
            let mut buf = PWSTR::null();
            let mut len = 0u32;
            unsafe {
                activate
                    .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, &mut len)
                    .ok()
                    .map(|_| {
                        let s = String::from_utf16_lossy(std::slice::from_raw_parts(
                            buf.0,
                            len as usize,
                        ));
                        CoTaskMemFree(Some(buf.0 as *const _));
                        s
                    })
                    .unwrap_or_default()
            }
        };
        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
            eprintln!(
                "[rd-dec] candidate={friendly_name} codec={} requested={}",
                codec.as_str(),
                pixel_format.as_str()
            );
        }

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
            VideoCodec::Av1 => &MFVideoFormat_AV1,
        };
        let in_type = make_video_type(in_subtype, init_w, init_h)?;
        if codec == VideoCodec::Hevc && pixel_format == PixelFormat::P010 {
            // 10 位 Main10 必须显式声明，否则 Windows HEVC 扩展默认按 Main 只给出 NV12。
            let profile = eAVEncH265VProfile_Main_420_10.0 as u32;
            unsafe { in_type.SetUINT32(&MF_MT_MPEG2_PROFILE, profile) }
                .map_err(|e| format!("SetUINT32(hevc profile): {e}"))?;
        } else if codec == VideoCodec::Hevc && pixel_format == PixelFormat::Yuv444 {
            // Windows HEVC 解码器对有损/无损 4:4:4 只通过 RExt 输入类型协商 AYUV 输出。
            let profile = eAVEncH265VProfile_Main_444_8.0 as u32;
            unsafe { in_type.SetUINT32(&MF_MT_MPEG2_PROFILE, profile) }
                .map_err(|e| format!("SetUINT32(hevc 444 profile): {e}"))?;
        } else if codec == VideoCodec::Av1 && pixel_format == PixelFormat::P010 {
            // AV1 Main10 可能需要显式 profile，部分解码器则只从码流 Sequence Header 推断。
            let profile = eAVEncAV1VProfile_Main_420_10.0 as u32;
            if unsafe { in_type.SetUINT32(&MF_MT_MPEG2_PROFILE, profile) }.is_err() {
                crate::log_diag("[rd-mf] AV1 Main10 profile attribute unsupported, falling back");
            }
        }
        if let Err(first) = unsafe { transform.SetInputType(0, &in_type, 0) } {
            if codec == VideoCodec::Av1 && pixel_format == PixelFormat::P010 {
                // 某些驱动不接受带 Main10 profile 的输入类型：去掉 profile 再试，
                // 让解码器从码流 Sequence Header OBU 推断 10 位配置。
                let fallback = make_video_type(in_subtype, init_w, init_h)?;
                unsafe { transform.SetInputType(0, &fallback, 0) }.map_err(|e| {
                    format!("SetInputType(AV1 Main10 fallback): {e} (initial: {first})")
                })?;
            } else {
                return Err(format!("SetInputType({}): {first}", codec.display_label()));
            }
        }

        let (out_w, out_h, vis_w, vis_h) =
            negotiate_output(&transform, pixel_format, init_w, init_h)?;

        let out_info = unsafe { transform.GetOutputStreamInfo(0) }
            .map_err(|e| format!("GetOutputStreamInfo: {e}"))?;
        let provides_samples =
            (out_info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32)) != 0;

        unsafe {
            let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        }

        let runtime = MfRuntime::init().map_err(|e| format!("mf_init_clone: {e}"))?;
        crate::log_diag(&format!(
            "[rd-dec] opened name={friendly_name} codec={} fmt={} out={}x{} vis={}x{} provides_samples={provides_samples}",
            codec.as_str(),
            pixel_format.as_str(),
            out_w,
            out_h,
            vis_w,
            vis_h
        ));
        Ok(Self {
            _runtime: runtime,
            codec,
            pixel_format,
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
                    let (w, h, vw, vh) = negotiate_output(
                        &self.transform,
                        self.pixel_format,
                        self.width,
                        self.height,
                    )?;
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
            pixel_format: self.pixel_format,
            _sample: sample,
        })
    }
}

/// DXVA2 / D3D11 硬件解码 Profile GUID（Microsoft 官方规范）。
pub const DXVA_HEVC_VLD_MAIN: GUID = GUID::from_u128(0x5b11d51b_2f4c_4452_bcc3_09f2a1160cc0);
pub const DXVA_HEVC_VLD_MAIN10: GUID = GUID::from_u128(0x107af0e0_ef1a_4d19_aba8_67a163073d13);
pub const DXVA_AV1_VLD_PROFILE0: GUID = GUID::from_u128(0xb8be4ccb_cf53_46ba_8d59_d6b8a6da5d2a);

/// 读取 D3D11 设备对应的 DXGI 适配器信息 `(vendor_id, device_id, description)`。
pub fn adapter_info(device: &ID3D11Device) -> Option<(u32, u32, String)> {
    let dxgi_device: IDXGIDevice = device.cast().ok()?;
    let adapter = unsafe { dxgi_device.GetAdapter() }.ok()?;
    let desc = unsafe { adapter.GetDesc() }.ok()?;
    let end = desc
        .Description
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(desc.Description.len());
    let name = String::from_utf16_lossy(&desc.Description[..end]);
    Some((desc.VendorId, desc.DeviceId, name))
}

/// 查询默认硬件 D3D11 设备对应的 DXGI 适配器信息（供探针诊断）。
pub fn default_adapter_info() -> Option<(u32, u32, String)> {
    let mut device = None;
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
            None,
        )
        .is_ok()
    };
    if !ok {
        return None;
    }
    device.as_ref().and_then(adapter_info)
}

/// 识别老旧/混合 HEVC 解码 GPU（无固定功能 HEVC 硬解或易在混合 DXVA 路径触发崩溃/高延迟）。
pub fn is_legacy_hybrid_hevc_adapter(vendor_id: u32, device_id: u32) -> bool {
    if vendor_id == 0x1414 {
        // Microsoft Basic Render Driver / WARP
        return true;
    }
    if vendor_id == 0x8086 {
        // Intel Sandy/Ivy Bridge (0x01xx)、Haswell (0x04xx/0x0Axx/0x0Cxx/0x0Dxx)、Broadwell (0x16xx)
        if matches!(
            device_id & 0xFF00,
            0x0100 | 0x0400 | 0x0A00 | 0x0C00 | 0x0D00 | 0x1600
        ) {
            return true;
        }
        // Valleyview / Cherryview
        if matches!(device_id, 0x0F30..=0x0F33 | 0x22B0..=0x22B3) {
            return true;
        }
    }
    false
}

/// 内置合成 HEVC Main 256×144 Annex-B 样帧（VPS+SPS+PPS+IDR，375 B）。
/// 用于在无 HEVC 硬件编码器的纯硬解主控端也能实测 D3D11 DXVA 真硬解闭环。
const HEVC_PROBE_IDR_ANNEXB: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
    0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x3c, 0xac, 0x09, 0x00, 0x00, 0x00, 0x01, 0x42,
    0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x3c, 0xa0, 0x08, 0x08, 0x0a, 0x1f, 0x13, 0x96, 0xb4, 0xa4, 0x25, 0x92, 0xe3, 0x01, 0x6a, 0x02,
    0x02, 0x02, 0x08, 0x00, 0x00, 0x03, 0x00, 0x08, 0x00, 0x00, 0x03, 0x00, 0xf0, 0x40, 0x00, 0x00,
    0x00, 0x01, 0x44, 0x01, 0xc0, 0xf7, 0xc0, 0xcc, 0x90, 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf,
    0x0c, 0xe0, 0x2c, 0xdd, 0x37, 0xff, 0x78, 0x5e, 0x7f, 0x81, 0xe0, 0xb7, 0x80, 0x83, 0x65, 0x6b,
    0x36, 0x63, 0xff, 0xc1, 0xa6, 0xff, 0x56, 0x07, 0xb9, 0x59, 0x14, 0xf3, 0xb7, 0x68, 0x91, 0x8a,
    0x49, 0x0c, 0xbc, 0x1b, 0x96, 0x9f, 0x84, 0xa0, 0x42, 0xa9, 0xc1, 0x7b, 0xed, 0xfa, 0x9d, 0xfe,
    0x59, 0xdf, 0xfa, 0xff, 0xa9, 0x61, 0x81, 0x69, 0xbd, 0xf0, 0xf4, 0x2a, 0x4f, 0xaa, 0x0e, 0xa0,
    0x58, 0x6f, 0x68, 0xde, 0xaf, 0xcc, 0xab, 0x8f, 0x24, 0xa6, 0xeb, 0xcb, 0x1c, 0xa9, 0x41, 0x3a,
    0x9b, 0x73, 0x46, 0x0a, 0xf2, 0x22, 0xd8, 0x07, 0x75, 0xcf, 0x85, 0x42, 0x0f, 0xa3, 0x93, 0x32,
    0x70, 0x9b, 0xd9, 0x7d, 0x59, 0xe8, 0x1b, 0xe8, 0xb4, 0xb3, 0x83, 0x0f, 0x81, 0x35, 0x42, 0xc9,
    0x2e, 0xd3, 0x06, 0x3e, 0xb9, 0x76, 0x8c, 0x0f, 0x36, 0x41, 0x35, 0x5c, 0x80, 0x88, 0x79, 0x50,
    0x44, 0x7d, 0xe9, 0xf1, 0x95, 0xb1, 0x18, 0x95, 0xf7, 0xc1, 0x4b, 0xa4, 0xc3, 0xfc, 0x83, 0x3a,
    0xd0, 0x90, 0x6e, 0xdc, 0x68, 0x6e, 0x75, 0xd4, 0x8f, 0xdc, 0xbe, 0xa8, 0xa7, 0xe8, 0xfd, 0x5a,
    0xcd, 0xde, 0x82, 0x30, 0xa9, 0x34, 0xfe, 0x01, 0x0a, 0x17, 0x41, 0x8e, 0x5e, 0xaa, 0x92, 0x96,
    0xf9, 0x2a, 0x31, 0xd4, 0xa5, 0xbd, 0xa6, 0xd8, 0x44, 0x2d, 0x84, 0xcb, 0x9d, 0xc7, 0x47, 0x2d,
    0x9e, 0x78, 0x64, 0x85, 0x3c, 0xd7, 0x3e, 0x08, 0x18, 0x40, 0x24, 0xd7, 0xa2, 0x0a, 0x04, 0xd1,
    0xf5, 0xa8, 0xa7, 0xf4, 0x85, 0x8b, 0x81, 0x74, 0xca, 0xb4, 0x05, 0xc2, 0xbe, 0xb1, 0xa7, 0xee,
    0x56, 0xa7, 0xfa, 0x88, 0xaa, 0x18, 0xa6, 0x3a, 0xb7, 0xd3, 0xea, 0xa4, 0x31, 0x13, 0xb8, 0x4f,
    0x5a, 0xac, 0x04, 0x4b, 0x93, 0x25, 0x43, 0x3f, 0x54, 0x65, 0xff, 0x60, 0x00, 0x1d, 0x23, 0x18,
    0x95, 0x3d, 0xd3, 0xe1, 0x0f, 0x6e, 0x12, 0x00, 0x00, 0x03, 0x00, 0x01, 0xd3, 0x03, 0x01, 0x7e,
    0x6f, 0x16, 0x8f, 0x78, 0x00, 0xe3, 0x80,
];

/// 查询当前 D3D11 硬件设备驱动是否真实暴露指定的 DXVA 解码 Profile。
pub fn device_has_dxva_profile(device: &ID3D11Device, profile: &GUID) -> bool {
    use windows::Win32::Graphics::Direct3D11::ID3D11VideoDevice;
    let Ok(video_device) = device.cast::<ID3D11VideoDevice>() else {
        return false;
    };
    let count = unsafe { video_device.GetVideoDecoderProfileCount() };
    for idx in 0..count {
        if let Ok(p) = unsafe { video_device.GetVideoDecoderProfile(idx) } {
            if p == *profile {
                return true;
            }
        }
    }
    false
}

/// 便捷查询默认硬件 D3D11 设备是否暴露指定的 DXVA 解码 Profile（供探针诊断）。
pub fn dxva_profile_supported(profile: &GUID) -> bool {
    let mut device = None;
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
            None,
        )
        .is_ok()
    };
    if !ok {
        return false;
    }
    device
        .as_ref()
        .is_some_and(|d| device_has_dxva_profile(d, profile))
}

/// Windows 桌面 Viewer 当前是否具备 4:4:4 解码与呈现能力。
///
/// Windows 的 Media Foundation HEVC 解码器通过 `AYUV` 输出 HEVC RExt 4:4:4；
/// H.264 解码器不提供 I444/AYUV 输出，因此 4:4:4 只允许与 HEVC 会话搭配。
/// 这里同时验证 HEVC 硬解可用、解码器能协商 AYUV 输出、D3D11 VideoProcessor 能接受 AYUV 输入，
/// 缺一即返回 `false`，由 Host/Viewer 能力门禁降级为 4:2:0，避免黑屏回归。
pub fn supports_yuv444_decode() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        use windows::Win32::Graphics::Direct3D11::{
            ID3D11VideoDevice, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
        };
        use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_AYUV, DXGI_RATIONAL};

        if !probe_hevc_hardware_decode_verified() {
            crate::log_diag("[rd-dec] probe hevc_yuv444=false reason=hevc_hw_unavailable");
            return false;
        }
        let mut device = None;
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
                None,
            )
            .is_ok()
        };
        if !ok {
            crate::log_diag("[rd-dec] probe hevc_yuv444=false reason=d3d11_create_failed");
            return false;
        }
        let Some(device) = device else {
            return false;
        };
        if let Err(e) = MfH264Decoder::open_with_codec_and_format(
            &device,
            VideoCodec::Hevc,
            PixelFormat::Yuv444,
            640,
            360,
        ) {
            crate::log_diag(&format!(
                "[rd-dec] probe hevc_yuv444=false reason=open_failed err={e}"
            ));
            return false;
        }
        let Ok(video_device) = device.cast::<ID3D11VideoDevice>() else {
            crate::log_diag("[rd-dec] probe hevc_yuv444=false reason=no_video_device");
            return false;
        };
        let rate = DXGI_RATIONAL {
            Numerator: 60,
            Denominator: 1,
        };
        let content = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
            InputFrameFormat:
                windows::Win32::Graphics::Direct3D11::D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            InputFrameRate: rate,
            InputWidth: 640,
            InputHeight: 360,
            OutputFrameRate: rate,
            OutputWidth: 640,
            OutputHeight: 360,
            Usage: windows::Win32::Graphics::Direct3D11::D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
        };
        let Ok(enumerator) = (unsafe { video_device.CreateVideoProcessorEnumerator(&content) })
        else {
            crate::log_diag("[rd-dec] probe hevc_yuv444=false reason=vp_enum_failed");
            return false;
        };
        // D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_INPUT = 1
        let supported = unsafe { enumerator.CheckVideoProcessorFormat(DXGI_FORMAT_AYUV) }
            .map(|flags| flags & 1 != 0)
            .unwrap_or(false);
        crate::log_diag(&format!("[rd-dec] probe hevc_yuv444={supported}"));
        supported
    })
}

/// Phase 1：实测本机 HEVC 解码器是否能以 P010 输出打开（HDR10/HLG 10 位呈现前置条件）。
///
/// 仅确认 NV12 输出可用还不够：部分 Windows 11 机器的 HEVC 解码器（如应用商店扩展）
/// 只暴露 NV12，且老显卡可能无 `DXVA_HEVC_VLD_MAIN10` 硬解 Profile。
pub fn probe_hevc_p010_decode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        if !probe_hevc_hardware_decode_verified() {
            crate::log_diag("[rd-dec] probe hevc_p010=false reason=hevc_hw_unavailable");
            return false;
        }
        let mut device = None;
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
                None,
            )
            .is_ok()
        };
        if !ok {
            crate::log_diag("[rd-dec] probe hevc_p010=false reason=d3d11_create_failed");
            return false;
        }
        let Some(device) = device else {
            return false;
        };
        if !device_has_dxva_profile(&device, &DXVA_HEVC_VLD_MAIN10) {
            crate::log_diag("[rd-dec] probe hevc_p010=false reason=no_dxva_hevc_main10_profile");
            return false;
        }
        match MfH264Decoder::open_with_codec_and_format(
            &device,
            VideoCodec::Hevc,
            PixelFormat::P010,
            640,
            360,
        ) {
            Ok(_) => {
                crate::log_diag("[rd-dec] probe hevc_p010=true");
                true
            }
            Err(e) => {
                crate::log_diag(&format!(
                    "[rd-dec] probe hevc_p010=false reason=open_failed err={e}"
                ));
                false
            }
        }
    })
}

/// Phase 2：探测本机 Media Foundation AV1 解码器（NV12/P010）是否具备真 DXVA 硬解并能以 D3D11 路径打开。
pub fn probe_av1_decode_verified(p010: bool) -> bool {
    if std::env::var("MRD_DISABLE_AV1").as_deref() == Ok("1") {
        return false;
    }
    static NV12: OnceLock<bool> = OnceLock::new();
    static P010: OnceLock<bool> = OnceLock::new();
    let cell = if p010 { &P010 } else { &NV12 };
    *cell.get_or_init(|| {
        let mut device = None;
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
                None,
            )
            .is_ok()
        };
        if !ok {
            crate::log_diag("[rd-dec] probe av1_hw=false reason=d3d11_create_failed");
            return false;
        }
        let Some(device) = device else {
            return false;
        };
        if !device_has_dxva_profile(&device, &DXVA_AV1_VLD_PROFILE0) {
            crate::log_diag(&format!(
                "[rd-dec] probe av1_hw=false p010={p010} reason=no_dxva_av1_profile"
            ));
            return false;
        }
        let format = if p010 {
            PixelFormat::P010
        } else {
            PixelFormat::Nv12
        };
        match MfH264Decoder::open_with_codec_and_format(&device, VideoCodec::Av1, format, 640, 360)
        {
            Ok(_) => {
                crate::log_diag(&format!("[rd-dec] probe av1_hw=true p010={p010}"));
                true
            }
            Err(e) => {
                crate::log_diag(&format!(
                    "[rd-dec] probe av1_hw=false p010={p010} reason=open_failed err={e}"
                ));
                false
            }
        }
    })
}

/// 实测本机 D3D11 + Media Foundation HEVC DXVA 硬解是否可用（DXVA Profile + 真实样帧校验，结果进程内缓存）。
pub fn probe_hevc_hardware_decode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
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
            crate::log_diag("[rd-dec] probe hevc_hw=false reason=d3d11_create_failed");
            return false;
        }
        let (Some(device), Some(context)) = (device, context) else {
            return false;
        };
        let adapter = adapter_info(&device);
        let adapter_label = adapter
            .as_ref()
            .map(|(vid, did, name)| format!("{name} (vid=0x{vid:04x} did=0x{did:04x})"))
            .unwrap_or_else(|| "unknown".into());
        if let Some((vid, did, _)) = &adapter {
            if is_legacy_hybrid_hevc_adapter(*vid, *did) {
                crate::log_diag(&format!(
                    "[rd-dec] probe hevc_hw=false reason=legacy_hybrid_gpu adapter={adapter_label}"
                ));
                return false;
            }
        }
        if !device_has_dxva_profile(&device, &DXVA_HEVC_VLD_MAIN) {
            crate::log_diag(&format!(
                "[rd-dec] probe hevc_hw=false reason=no_dxva_hevc_profile adapter={adapter_label}"
            ));
            return false;
        }
        // 现代固定功能 HEVC 硬解器（Intel Gen9.5+、NVIDIA GM206/Pascal+、AMD Polaris+）均暴露 Main10；
        // 老旧混合/着色器 HEVC 驱动仅暴露 8-bit Main，易触发高延迟与进程异常退出。
        if std::env::var("MRD_ALLOW_HEVC_8BIT_ONLY").as_deref() != Ok("1")
            && !device_has_dxva_profile(&device, &DXVA_HEVC_VLD_MAIN10)
        {
            crate::log_diag(&format!(
                "[rd-dec] probe hevc_hw=false reason=no_dxva_hevc_main10_profile adapter={adapter_label}"
            ));
            return false;
        }
        if let Ok(mt) = context.cast::<ID3D11Multithread>() {
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }
        // 1) 优先用内置 256×144 HEVC Main IDR 样帧实测 D3D11 硬解，不依赖本机具备 HEVC 硬件编码器。
        if let Ok(mut decoder) = MfH264Decoder::open_with_codec(&device, VideoCodec::Hevc, 256, 144)
        {
            let started = std::time::Instant::now();
            if let Ok(surfaces) = decoder.decode(HEVC_PROBE_IDR_ANNEXB, 0) {
                if surfaces.iter().any(|s| s.hw_d3d11) {
                    crate::log_diag(&format!(
                        "[rd-dec] probe hevc_hw=true reason=static_sample_decoded adapter={adapter_label} decode_ms={:.1}",
                        started.elapsed().as_secs_f64() * 1000.0
                    ));
                    return true;
                }
            }
            if let Ok(surfaces) = decoder.drain() {
                if surfaces.iter().any(|s| s.hw_d3d11) {
                    crate::log_diag(&format!(
                        "[rd-dec] probe hevc_hw=true reason=static_sample_decoded_drain adapter={adapter_label} decode_ms={:.1}",
                        started.elapsed().as_secs_f64() * 1000.0
                    ));
                    return true;
                }
            }
        }
        // 2) 回退：若静态样帧未产出（如驱动要求更大初始尺寸），再走本机 640×360 编解码闭环检查。
        let Ok(mut decoder) = MfH264Decoder::open_with_codec(&device, VideoCodec::Hevc, 640, 360)
        else {
            crate::log_diag("[rd-dec] probe hevc_hw=false reason=no_hw_decoder");
            return false;
        };
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::Hevc,
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        let Ok(mut enc) = crate::win::mf::open_encoder(&cfg) else {
            crate::log_diag("[rd-dec] probe hevc_hw=false reason=no_hw_encoder_for_sample_verify");
            return false;
        };
        let blank = vec![16u8; PixelFormat::Nv12.frame_len(640, 360)];
        for i in 0..4i64 {
            if let Ok(frames) = enc.encode(&blank, i * 333_333) {
                for f in frames {
                    if let Ok(surfaces) = decoder.decode(&f.data, f.pts_100ns) {
                        if surfaces.iter().any(|s| s.hw_d3d11) {
                            crate::log_diag("[rd-dec] probe hevc_hw=true reason=sample_decoded");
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
                        crate::log_diag("[rd-dec] probe hevc_hw=true reason=sample_decoded_flush");
                        return true;
                    }
                }
            }
        }
        if let Ok(surfaces) = decoder.drain() {
            if surfaces.iter().any(|s| s.hw_d3d11) {
                crate::log_diag("[rd-dec] probe hevc_hw=true reason=sample_decoded_drain");
                return true;
            }
        }
        crate::log_diag("[rd-dec] probe hevc_hw=false reason=sample_decode_no_hw_surface");
        false
    })
}

fn decoder_enum_flags(codec: VideoCodec) -> Vec<MFT_ENUM_FLAG> {
    let _ = codec;
    // 微软商店官方 HEVC/AV1 视频扩展以 SYNCMFT + MF_SA_D3D11_AWARE=1 注册，绑定 DXGI 设备后走 DXVA 硬解；
    // 必须优先 HARDWARE、次选 SYNCMFT，同时由上游 DXVA Profile + MF_SA_D3D11_AWARE + IMFDXGIBuffer 严格拦住纯软解。
    vec![
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
    ]
}

fn enumerate_decoders(
    codec: VideoCodec,
    pixel_format: crate::video::PixelFormat,
) -> Result<Vec<IMFActivate>, String> {
    let input = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: match codec {
            VideoCodec::H264 => MFVideoFormat_H264,
            VideoCodec::Hevc => MFVideoFormat_HEVC,
            VideoCodec::Av1 => MFVideoFormat_AV1,
        },
    };
    let output = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: match pixel_format {
            crate::video::PixelFormat::P010 => MFVideoFormat_P010,
            crate::video::PixelFormat::Yuv444 => MFVideoFormat_AYUV,
            _ => MFVideoFormat_NV12,
        },
    };

    let mut out = Vec::new();
    for flags in decoder_enum_flags(codec) {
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

fn negotiate_output(
    transform: &IMFTransform,
    pixel_format: crate::video::PixelFormat,
    fallback_w: u32,
    fallback_h: u32,
) -> Result<(u32, u32, u32, u32), String> {
    let wanted = match pixel_format {
        crate::video::PixelFormat::P010 => MFVideoFormat_P010,
        crate::video::PixelFormat::Yuv444 => MFVideoFormat_AYUV,
        _ => MFVideoFormat_NV12,
    };
    let label = pixel_format.as_str().to_ascii_uppercase();
    let mut idx = 0u32;
    loop {
        let ty = match unsafe { transform.GetOutputAvailableType(0, idx) } {
            Ok(t) => t,
            Err(_) => {
                return Err(format!("decoder does not expose {label} output type"));
            }
        };
        idx += 1;
        let sub = unsafe { ty.GetGUID(&MF_MT_SUBTYPE) }.ok();
        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
            let kind = if sub == Some(MFVideoFormat_P010) {
                "P010"
            } else if sub == Some(MFVideoFormat_AYUV) {
                "AYUV"
            } else if sub == Some(MFVideoFormat_NV12) {
                "NV12"
            } else {
                "other"
            };
            eprintln!("[rd-dec] output[{idx}] subtype={kind} raw={sub:?}");
        }
        if sub != Some(wanted) {
            continue;
        }
        unsafe { transform.SetOutputType(0, &ty, 0) }
            .map_err(|e| format!("SetOutputType({label}): {e}"))?;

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
    fn decoder_enum_flags_prefers_hardware_then_sync_mft() {
        let hw = MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER;
        let sw = MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER;
        assert_eq!(decoder_enum_flags(VideoCodec::Hevc), vec![hw, sw]);
        assert_eq!(decoder_enum_flags(VideoCodec::Av1), vec![hw, sw]);
        assert_eq!(decoder_enum_flags(VideoCodec::H264), vec![hw, sw]);
    }

    #[test]
    fn embedded_hevc_probe_idr_has_vps_sps_pps_and_idr() {
        let types: Vec<u8> = annexb::nal_units(HEVC_PROBE_IDR_ANNEXB)
            .into_iter()
            .map(|r| (HEVC_PROBE_IDR_ANNEXB[r.start] >> 1) & 0x3f)
            .collect();
        assert_eq!(types, vec![32, 33, 34, 19]);
    }

    #[test]
    fn legacy_hybrid_hevc_adapter_rejects_old_intel_and_warp() {
        // Intel Haswell / Broadwell / Valleyview / Cherryview
        assert!(is_legacy_hybrid_hevc_adapter(0x8086, 0x0416));
        assert!(is_legacy_hybrid_hevc_adapter(0x8086, 0x0A16));
        assert!(is_legacy_hybrid_hevc_adapter(0x8086, 0x1616));
        assert!(is_legacy_hybrid_hevc_adapter(0x8086, 0x0F31));
        assert!(is_legacy_hybrid_hevc_adapter(0x8086, 0x22B1));
        // Microsoft Basic Render Driver / WARP
        assert!(is_legacy_hybrid_hevc_adapter(0x1414, 0x008C));

        // Modern Intel Gen9.5+ / Xe / Arc, NVIDIA, AMD
        assert!(!is_legacy_hybrid_hevc_adapter(0x8086, 0x5912));
        assert!(!is_legacy_hybrid_hevc_adapter(0x8086, 0x9A49));
        assert!(!is_legacy_hybrid_hevc_adapter(0x8086, 0x56A0));
        assert!(!is_legacy_hybrid_hevc_adapter(0x10DE, 0x1B06));
        assert!(!is_legacy_hybrid_hevc_adapter(0x10DE, 0x2206));
        assert!(!is_legacy_hybrid_hevc_adapter(0x1002, 0x67DF));
        assert!(!is_legacy_hybrid_hevc_adapter(0x1002, 0x73DF));
    }

    #[test]
    #[ignore = "requires a D3D11 GPU with DXVA HEVC Main support"]
    fn probe_hevc_static_sample_succeeds_on_gpu() {
        assert!(dxva_profile_supported(&DXVA_HEVC_VLD_MAIN));
        assert!(probe_hevc_hardware_decode_verified());
    }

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
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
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
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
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
    #[test]
    #[ignore = "requires NVIDIA NVENC + Windows HEVC 4:4:4 AYUV decoder + D3D11 VideoProcessor"]
    fn hevc_yuv444_decodes_ayuv_and_blits_to_bgra() {
        use windows::Win32::Graphics::Direct3D11::{
            ID3D11VideoContext, ID3D11VideoContext1, ID3D11VideoDevice, D3D11_CPU_ACCESS_READ,
            D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_TEX2D_VPIV, D3D11_TEXTURE2D_DESC,
            D3D11_USAGE_STAGING, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            D3D11_VIDEO_PROCESSOR_CONTENT_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC,
            D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_STREAM,
            D3D11_VIDEO_USAGE_PLAYBACK_NORMAL, D3D11_VPIV_DIMENSION_TEXTURE2D,
            D3D11_VPOV_DIMENSION_TEXTURE2D,
        };
        use windows::Win32::Graphics::Dxgi::Common::{
            DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
            DXGI_FORMAT_AYUV, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
        };

        let w = 256u32;
        let h = 144u32;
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

        let cfg = EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 4_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Yuv444,
            codec: VideoCodec::Hevc,
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        let mut enc = crate::win::native_enc::open_native(&cfg).unwrap();
        assert_eq!(enc.pixel_format(), PixelFormat::Yuv444);

        let mut plane = vec![0u8; (w * h * 3) as usize];
        let px = (w * h) as usize;
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = y * w as usize + x;
                let on = ((x / 8) + (y / 8)) % 2 == 0;
                plane[i] = if on { 235 } else { 16 };
                plane[px + i] = if on { 240 } else { 16 };
                plane[px * 2 + i] = if on { 16 } else { 240 };
            }
        }
        let mut decoder = MfH264Decoder::open_with_codec_and_format(
            &device,
            VideoCodec::Hevc,
            PixelFormat::Yuv444,
            w,
            h,
        )
        .unwrap();
        let mut decoded = Vec::new();
        for i in 0..4i64 {
            for f in enc.encode(&plane, i * 333_333).unwrap() {
                decoded.extend(decoder.decode(&f.data, f.pts_100ns).unwrap());
            }
        }
        if decoded.is_empty() {
            decoded.extend(decoder.drain().unwrap());
        }
        assert!(!decoded.is_empty(), "HEVC 4:4:4 decoder produced no frame");
        let surf = &decoded[0];
        assert_eq!(surf.pixel_format, PixelFormat::Yuv444);
        assert!(surf.hw_d3d11);
        let mut tex_desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { surf.texture.GetDesc(&mut tex_desc) };
        assert_eq!(tex_desc.Format, DXGI_FORMAT_AYUV);
        let video_device: ID3D11VideoDevice = device.cast().unwrap();
        let video_context: ID3D11VideoContext = context.cast().unwrap();
        let rate = DXGI_RATIONAL {
            Numerator: 30,
            Denominator: 1,
        };
        let enumerator = unsafe {
            video_device
                .CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: rate,
                    InputWidth: w,
                    InputHeight: h,
                    OutputFrameRate: rate,
                    OutputWidth: w,
                    OutputHeight: h,
                    Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                })
                .unwrap()
        };
        let flags = unsafe { enumerator.CheckVideoProcessorFormat(DXGI_FORMAT_AYUV) }.unwrap();
        assert_ne!(flags & 1, 0, "VideoProcessor does not accept AYUV input");
        let processor = unsafe { video_device.CreateVideoProcessor(&enumerator, 0) }.unwrap();

        let in_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Anonymous:
                windows::Win32::Graphics::Direct3D11::D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPIV {
                        MipSlice: 0,
                        ArraySlice: surf.subresource,
                    },
                },
        };
        let mut input_view = None;
        unsafe {
            video_device
                .CreateVideoProcessorInputView(
                    &surf.texture,
                    &enumerator,
                    &in_desc,
                    Some(&mut input_view),
                )
                .unwrap();
        }

        let mut out_tex = None;
        let out_desc_tex = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            MipLevels: 1,
            ArraySize: 1,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: windows::Win32::Graphics::Direct3D11::D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            ..Default::default()
        };
        unsafe {
            device
                .CreateTexture2D(&out_desc_tex, None, Some(&mut out_tex))
                .unwrap()
        };
        let out_tex = out_tex.unwrap();
        let mut output_view = None;
        unsafe {
            video_device
                .CreateVideoProcessorOutputView(
                    &out_tex,
                    &enumerator,
                    &D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                        ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                        ..Default::default()
                    },
                    Some(&mut output_view),
                )
                .unwrap();
        }
        let vc1: ID3D11VideoContext1 = video_context.cast().unwrap();
        unsafe {
            vc1.VideoProcessorSetStreamColorSpace1(
                &processor,
                0,
                DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
            );
            vc1.VideoProcessorSetOutputColorSpace1(
                &processor,
                DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
            );
        }
        let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
            Enable: true.into(),
            pInputSurface: std::mem::ManuallyDrop::new(input_view),
            ..Default::default()
        };
        unsafe {
            video_context
                .VideoProcessorBlt(
                    &processor,
                    output_view.as_ref().unwrap(),
                    0,
                    std::slice::from_ref(&stream),
                )
                .unwrap();
            std::mem::ManuallyDrop::drop(&mut stream.pInputSurface);
        }

        let mut staging = None;
        let mut staging_desc = out_desc_tex;
        staging_desc.BindFlags = 0;
        staging_desc.Usage = D3D11_USAGE_STAGING;
        staging_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        unsafe {
            device
                .CreateTexture2D(&staging_desc, None, Some(&mut staging))
                .unwrap()
        };
        let staging = staging.unwrap();
        unsafe {
            context.CopyResource(&staging, &out_tex);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .unwrap();
            let base = mapped.pData as *const u8;
            let pitch = mapped.RowPitch as usize;
            let p = |x: usize, y: usize| {
                let row = std::slice::from_raw_parts(base.add(y * pitch), pitch);
                let o = x * 4;
                (row[o], row[o + 1], row[o + 2])
            };
            // on=(Y=235,U=240,V=16) 对应蓝色；off=(Y=16,U=16,V=240) 对应红色。
            let blue = p(4, 4);
            let red = p(12, 4);
            // BT.709 limited 下 on=(235,240,16) 为高亮青蓝，off=(16,16,240) 为红。
            assert!(
                blue.0 > 200 && blue.1 > 200 && blue.2 < 120,
                "on tile not cyan-blue: {blue:?} red={red:?}"
            );
            assert!(
                red.0 < 50 && red.1 < 50 && red.2 > 150,
                "off tile not red: {red:?} blue={blue:?}"
            );
            context.Unmap(&staging, 0);
        }
        assert!(supports_yuv444_decode());
    }
}
