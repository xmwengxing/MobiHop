//! Phase 2：原生硬件编码器（运行时动态加载 NVENC / AMF 驱动 DLL，失败回退 MF）。
//!
//! - NVENC：`rusty_nvenc` 运行时加载 `nvEncodeAPI64.dll`，支持 H.264 / HEVC Main10
//!   （P010）、热改码率（`reconfigure`）、强制 IDR、动态 SEI 注入；
//! - AMF：`amffi` 运行时加载 `amfrt64.dll`，这里执行可用性探测，编码主路径当前由
//!   NVENC 承担，AMD 平台探测到 AMF 但未实现编码时会安全回退到 Media Foundation；
//! - YUV 4:4:4：通过本地补丁的 `rusty_nvenc` 支持两条路径：
//!   - CPU 平面输入：`NV_ENC_BUFFER_FORMAT_YUV444`（H.264 High 4:4:4 / HEVC RExt）；
//!   - D3D11 纹理直输：BGRA/scRGB 经 Compute Shader 转为 `DXGI_FORMAT_AYUV` 后，
//!     以 `NV_ENC_BUFFER_FORMAT_AYUV` 直接送入 NVENC，无 CPU 回读与平面转换。
//!
//!   GPU 不支持时回退 CPU 路径或 MF 降级。

use std::ffi::c_void;
use windows::core::Interface;

use crate::video::{
    EncodeError, EncodedFrame, Encoder, EncoderConfig, EncoderKind, PixelFormat, VideoCodec,
};
use rusty_nvenc::{
    Bitrate, Config as NvConfig, D3d11Device, D3d11Texture, Encoder as NvEncoder, Frame as NvFrame,
    PixelFormat as NvPixelFormat, Preset, RateControl, TextureFrame, Tuning,
};

/// AMF 运行时可用性探测（动态加载 `amfrt64.dll`，不静态链接任何 AMD 专有库）。
pub fn amf_runtime_available() -> bool {
    amffi::amf_init().is_ok()
}

/// 原生编码器是否对当前配置可用（4:4:4 仅 H.264/HEVC，且必须 SDR）。
pub fn supports_config(config: &EncoderConfig) -> bool {
    let color_ok = match config.pixel_format {
        PixelFormat::Yuv444 => {
            matches!(config.codec, VideoCodec::H264 | VideoCodec::Hevc)
                && config.hdr_transfer == crate::video::HdrTransfer::Sdr
        }
        _ => matches!(
            config.codec,
            VideoCodec::H264 | VideoCodec::Hevc | VideoCodec::Av1
        ),
    };
    color_ok && config.hdr_transfer != crate::video::HdrTransfer::Hlg
}

/// NVENC AV1 硬件可用性探测（需要 RTX 40 系或更新显卡；旧卡返回 UnsupportedConfig）。
pub fn av1_hardware_supported() -> bool {
    // 握手/重连期间会多次查询；缓存首次探测结果，避免反复初始化 CUDA 干扰 Optimus 采集。
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        use windows::Win32::Foundation::HMODULE;
        use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
        use windows::Win32::Graphics::Direct3D11::{
            D3D11CreateDevice, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION,
        };
        // 用 D3D11 + NVENC 探测，不初始化 CUDA，避免双显卡笔记本拉起独显影响核显采集。
        let mut device = None;
        let created = unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                None,
            )
        }
        .is_ok();
        let Some(device) = device.filter(|_| created) else {
            return false;
        };
        let Ok(d3d) = (unsafe { D3d11Device::from_raw(device.as_raw()) }) else {
            return false;
        };
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: crate::video::EncoderPreference::Hardware,
            pixel_format: PixelFormat::P010,
            codec: VideoCodec::Av1,
            hdr_transfer: crate::video::HdrTransfer::Pq,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        nv_config(&cfg, NvPixelFormat::P010).validate().is_ok()
            && NvEncoder::with_d3d11(&nv_config(&cfg, NvPixelFormat::P010), &d3d).is_ok()
    })
}

/// GPU 直输状态：第一次拿到采集纹理时，在采集纹理所属的 D3D11 设备上建立
/// NVENC D3D11 编码会话；SDR BGRA 输入零拷贝直送 NVENC，HDR/FP16 输入先由
/// Compute Shader 在同一设备内转为 NV12/P010 纹理再送入编码器。
struct GpuNvencState {
    encoder: NvEncoder,
    _device: D3d11Device,
    converter: Option<crate::win::gpu::Converter>,
    direct_bgra: bool,
    hist: crate::win::gpu::HistogramCache,
}

// SAFETY: NVENC D3D11 会话只在持有 Encoder 的编码线程内串行使用；COM 设备对象
// 在多线程间转移由调用方串行化（与捕获/编码流水线一致）。
unsafe impl Send for GpuNvencState {}

fn inject_pending_hdr(mut data: Vec<u8>, codec: VideoCodec, pending: &[Vec<u8>]) -> Vec<u8> {
    match codec {
        VideoCodec::Hevc => {
            for sei in pending {
                data = crate::hdr_meta::insert_hevc_prefix_sei(&data, sei);
            }
        }
        VideoCodec::Av1 => {
            for sei in pending {
                if let Some(obu) = crate::hdr_meta::hevc_sei_to_av1_metadata_obu(sei) {
                    data = crate::hdr_meta::insert_av1_metadata_obu(&data, &obu);
                }
            }
        }
        VideoCodec::H264 => {}
    }
    data
}

/// 低延迟峰值受限 VBR 码控（`MRD_NVENC_RC=cbr` 可一键回退对照）。
/// - 将 VBV 限制在约 3 帧码量（240 Kb – 1.6 Mb，即 30 KB – 200 KB），彻底消除默认 ~1s VBV 产出的 650 KB+ 巨型 IDR；
/// - `max = 1.25× average`，兼顾拖动窗口突发清晰度与公网隧道防洪。
fn nv_rate_control(bitrate_bps: u32, fps: u32) -> RateControl {
    let average = bitrate_bps.max(500_000);
    let vbv_bits = ((average as u64) * 3 / fps.max(1) as u64).clamp(240_000, 1_600_000) as u32;
    let use_cbr = std::env::var("MRD_NVENC_RC")
        .map(|v| v.trim().eq_ignore_ascii_case("cbr"))
        .unwrap_or(false);
    let mut b = Bitrate::new(average);
    b.vbv_buffer_size = Some(vbv_bits);
    b.vbv_initial_delay = Some(vbv_bits);
    if use_cbr {
        RateControl::Cbr(b)
    } else {
        b.max = Some(((average as u64) * 125 / 100).clamp(average as u64, 100_000_000) as u32);
        RateControl::Vbr(b)
    }
}

fn nv_config(config: &EncoderConfig, pixel_format: NvPixelFormat) -> NvConfig {
    let mut c = match config.codec {
        VideoCodec::Hevc => NvConfig::hevc(config.width, config.height),
        VideoCodec::Av1 => NvConfig::av1(config.width, config.height),
        VideoCodec::H264 => NvConfig::h264(config.width, config.height),
    };
    c.pixel_format = pixel_format;
    if config.codec == VideoCodec::Av1
        && pixel_format == NvPixelFormat::P010
        && config.hdr_transfer == crate::video::HdrTransfer::Pq
    {
        // BT.2020 / PQ / BT.2020 matrix，limited range；AV1 无 HEVC 风格 prefix SEI，
        // 静态 HDR10 通过 sequence header 颜色描述告知解码端。
        c.av1.color = Some(rusty_nvenc::Av1Color::new(9, 16, 9, false));
    }
    c.frame_rate = (config.fps.max(1), 1);
    c.preset = Preset::P4;
    c.tuning = Tuning::UltraLowLatency;
    c.b_frames = Some(0);
    c.zero_reorder_delay = Some(true);
    c.gop_length = None;
    c.rate_control = nv_rate_control(config.bitrate_bps, config.fps);
    c.spatial_aq = Some(8);
    c
}

pub struct NvencEncoder {
    /// CPU（CUDA）输入编码器；使用 D3D11 纹理直输时为空，只保留 `gpu` 会话。
    inner: Option<NvEncoder>,
    gpu: Option<GpuNvencState>,
    width: u32,
    height: u32,
    pixel_format: PixelFormat,
    hdr_transfer: crate::video::HdrTransfer,
    sdr_white_nits: f32,
    max_display_nits: f32,
    fps: u32,
    codec: VideoCodec,
    bitrate_bps: u32,
    force_keyframe: bool,
    pending_sei: Vec<Vec<u8>>,
    dynamic_hdr_enabled: bool,
    hdr_target_peak_nits: u32,
    sps_profile: Option<u8>,
    sps_chroma_format: Option<u32>,
    drained: bool,
}

/// 从 `nvEncGetSequenceParams` 返回的 Annex-B 参数集读取真实 SPS 信息。
fn parse_sps_info(codec: VideoCodec, bytes: &[u8]) -> (Option<u8>, Option<u32>) {
    for range in crate::annexb::nal_units(bytes) {
        let nal = &bytes[range];
        match codec {
            VideoCodec::H264 if crate::annexb::nal_type(nal) == Some(0x07) => {
                return crate::annexb::sps_facts(nal)
                    .map(|(p, c)| (Some(p), Some(c)))
                    .unwrap_or((None, None));
            }
            VideoCodec::Hevc if crate::annexb::hevc_nal_type(nal) == Some(33) => {
                let profile = crate::annexb::hevc_sps_facts(nal).map(|(p, _)| p);
                let chroma = crate::annexb::hevc_sps_chroma_format(nal);
                return (profile, chroma);
            }
            _ => {}
        }
    }
    (None, None)
}

impl NvencEncoder {
    pub fn open(config: &EncoderConfig) -> Result<Self, EncodeError> {
        config.validate()?;
        if !supports_config(config) {
            return Err(EncodeError::InvalidConfig(
                "native NVENC does not support this pixel format/codec".into(),
            ));
        }
        let nv_pf = match config.pixel_format {
            PixelFormat::P010 => NvPixelFormat::P010,
            PixelFormat::Yuv444 => NvPixelFormat::Yuv444,
            _ => NvPixelFormat::Nv12,
        };
        let c = nv_config(config, nv_pf);
        let inner = NvEncoder::new(&c)
            .map_err(|e| EncodeError::NoEncoder(format!("NVENC unavailable: {e}")))?;
        let parameter_sets = inner.parameter_sets().unwrap_or_default();
        let (sps_profile, sps_chroma_format) = parse_sps_info(config.codec, &parameter_sets);
        Ok(Self {
            inner: Some(inner),
            gpu: None,
            width: config.width,
            height: config.height,
            pixel_format: config.pixel_format,
            hdr_transfer: config.hdr_transfer,
            sdr_white_nits: config.sdr_white_nits,
            max_display_nits: config.max_display_nits,
            fps: config.fps.max(1),
            codec: config.codec,
            bitrate_bps: config.bitrate_bps.max(500_000),
            force_keyframe: false,
            pending_sei: Vec::new(),
            dynamic_hdr_enabled: false,
            hdr_target_peak_nits: 0,
            sps_profile,
            sps_chroma_format,
            drained: false,
        })
    }

    /// 直接在采集纹理所属的 D3D11 设备上建立 NVENC 会话（不创建 CUDA 会话）。
    /// 4:4:4 由 Compute Shader 转为 AYUV 纹理后经 `NV_ENC_BUFFER_FORMAT_AYUV` 直输。
    pub fn open_texture(
        config: &EncoderConfig,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Result<Self, EncodeError> {
        config.validate()?;
        if !supports_config(config) {
            return Err(EncodeError::InvalidConfig(
                "native NVENC does not support this pixel format/codec".into(),
            ));
        }
        let gpu = Self::create_gpu_state(config, texture)?;
        let parameter_sets = gpu.encoder.parameter_sets().unwrap_or_default();
        let (sps_profile, sps_chroma_format) = parse_sps_info(config.codec, &parameter_sets);
        Ok(Self {
            inner: None,
            gpu: Some(gpu),
            width: config.width,
            height: config.height,
            pixel_format: config.pixel_format,
            hdr_transfer: config.hdr_transfer,
            sdr_white_nits: config.sdr_white_nits,
            max_display_nits: config.max_display_nits,
            fps: config.fps.max(1),
            codec: config.codec,
            bitrate_bps: config.bitrate_bps.max(500_000),
            force_keyframe: false,
            pending_sei: Vec::new(),
            dynamic_hdr_enabled: false,
            hdr_target_peak_nits: 0,
            sps_profile,
            sps_chroma_format,
            drained: false,
        })
    }

    fn packet_to_frame(&self, pkt: rusty_nvenc::Packet) -> EncodedFrame {
        let data = inject_pending_hdr(pkt.data, self.codec, &self.pending_sei);
        EncodedFrame {
            data,
            keyframe: pkt.keyframe,
            pts_100ns: pkt.pts as i64,
        }
    }

    fn create_gpu_state(
        config: &EncoderConfig,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Result<GpuNvencState, EncodeError> {
        use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
        let mut td = windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut td) };
        let is_bgra = td.Format == DXGI_FORMAT_B8G8R8A8_UNORM;
        let size_matches = td.Width == config.width && td.Height == config.height;
        let (nv_pf, direct_bgra) = if config.pixel_format == PixelFormat::P010 {
            (NvPixelFormat::P010, false)
        } else if config.pixel_format == PixelFormat::Yuv444 {
            (NvPixelFormat::Yuv444, false)
        } else if is_bgra && size_matches {
            (NvPixelFormat::Bgra8, true)
        } else {
            (NvPixelFormat::Nv12, false)
        };
        let device = unsafe { texture.GetDevice() }
            .map_err(|e| EncodeError::Os(format!("NVENC GetDevice: {e}")))?;
        let nv_device = unsafe { D3d11Device::from_raw(device.as_raw().cast::<c_void>()) }
            .map_err(|e| EncodeError::NoEncoder(format!("NVENC D3D11 device: {e}")))?;
        let converter = if direct_bgra {
            None
        } else {
            Some(
                crate::win::gpu::Converter::bind_surface(texture, config)
                    .map_err(|e| EncodeError::Os(format!("NVENC GPU converter: {e}")))?,
            )
        };
        let encoder = NvEncoder::with_d3d11(&nv_config(config, nv_pf), &nv_device)
            .map_err(|e| EncodeError::NoEncoder(format!("NVENC D3D11 unavailable: {e}")))?;
        Ok(GpuNvencState {
            encoder,
            _device: nv_device,
            converter,
            direct_bgra,
            hist: crate::win::gpu::HistogramCache::new(),
        })
    }

    fn gpu_packets(
        state: &mut GpuNvencState,
        codec: VideoCodec,
        pending_sei: &[Vec<u8>],
        force_keyframe: &mut bool,
        pts_100ns: i64,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Result<Vec<EncodedFrame>, EncodeError> {
        let source_tex = if state.direct_bgra {
            texture.clone()
        } else {
            let converted = state
                .converter
                .as_ref()
                .ok_or_else(|| EncodeError::Os("missing NVENC GPU converter".into()))?
                .convert_surface(texture)
                .map_err(|e| EncodeError::Os(format!("NVENC GPU convert: {e}")))?;
            converted
        };
        let nv_texture = unsafe { D3d11Texture::from_raw(source_tex.as_raw().cast::<c_void>()) }
            .map_err(|e| EncodeError::Os(format!("NVENC texture wrap: {e}")))?;
        // NVENC 的 PTS 是任意时钟刻度；收发两端保持同一刻度，直接返回输入 pts_100ns。
        let pts = pts_100ns.max(0) as u64;
        let mut tf = TextureFrame::new(&nv_texture, pts);
        tf.duration = 1;
        tf.force_keyframe = *force_keyframe;
        state
            .encoder
            .send_texture(&tf)
            .map_err(|e| EncodeError::InvalidConfig(format!("NVENC send_texture: {e}")))?;
        *force_keyframe = false;
        let ps = if codec == VideoCodec::Hevc {
            state
                .encoder
                .parameter_sets()
                .ok()
                .filter(|p| !p.is_empty())
        } else {
            None
        };
        let packet_to_frame = |pkt: rusty_nvenc::Packet| -> EncodedFrame {
            let mut data = inject_pending_hdr(pkt.data, codec, pending_sei);
            if codec == VideoCodec::Hevc {
                if let Some(ps) = ps.as_ref() {
                    let info = crate::annexb::inspect_hevc(&data);
                    if info.has_idr && !info.has_sps {
                        let mut merged = Vec::with_capacity(ps.len() + data.len());
                        merged.extend_from_slice(ps);
                        merged.extend_from_slice(&data);
                        data = merged;
                    }
                }
            }
            EncodedFrame {
                data,
                keyframe: pkt.keyframe,
                pts_100ns: pkt.pts as i64,
            }
        };
        let mut out = Vec::new();
        while let Ok(Some(pkt)) = state.encoder.receive_packet() {
            out.push(packet_to_frame(pkt));
        }
        Ok(out)
    }

    fn inject_parameter_sets(&self, mut data: Vec<u8>) -> Vec<u8> {
        if self.codec == VideoCodec::Hevc {
            if let Some(inner) = self.inner.as_ref() {
                if let Ok(ps) = inner.parameter_sets() {
                    if !ps.is_empty() {
                        let info = crate::annexb::inspect_hevc(&data);
                        if info.has_idr && !info.has_sps {
                            let mut out = Vec::with_capacity(ps.len() + data.len());
                            out.extend_from_slice(&ps);
                            out.append(&mut data);
                            return out;
                        }
                    }
                }
            }
        }
        data
    }
}

impl Encoder for NvencEncoder {
    fn kind(&self) -> EncoderKind {
        EncoderKind::Hardware
    }

    fn name(&self) -> &str {
        "NVENC (native, dynamic nvEncodeAPI)"
    }

    fn pixel_format(&self) -> PixelFormat {
        self.pixel_format
    }

    fn encode(&mut self, frame: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.gpu.is_some() {
            return Err(EncodeError::InvalidConfig(
                "NVENC opened for D3D11 texture input".into(),
            ));
        }
        if self.drained {
            return Err(EncodeError::InvalidConfig("NVENC already flushed".into()));
        }
        let expected = self.pixel_format.frame_len(self.width, self.height);
        if frame.len() < expected {
            return Err(EncodeError::InvalidConfig(format!(
                "NVENC input buffer {} bytes, expected at least {expected}",
                frame.len()
            )));
        }
        let pts = pts_100ns.max(0) as u64;
        let inner = self.inner.as_mut().ok_or_else(|| {
            EncodeError::InvalidConfig("NVENC opened for D3D11 texture input".into())
        })?;
        let result = if self.pixel_format == PixelFormat::P010 {
            let mut buf = Vec::with_capacity(frame.len() / 2);
            for c in frame[..expected].as_chunks::<2>().0 {
                buf.push(u16::from_le_bytes([c[0], c[1]]));
            }
            let mut f = NvFrame::from_p010(&buf, self.width, self.height, pts)
                .map_err(|e| EncodeError::InvalidConfig(format!("NVENC P010 frame: {e}")))?;
            f.force_keyframe = self.force_keyframe;
            inner.encode(&f)
        } else if self.pixel_format == PixelFormat::Yuv444 {
            let mut f = NvFrame::from_yuv444(&frame[..expected], self.width, self.height, pts)
                .map_err(|e| EncodeError::InvalidConfig(format!("NVENC YUV444 frame: {e}")))?;
            f.force_keyframe = self.force_keyframe;
            inner.encode(&f)
        } else {
            let mut f = NvFrame::from_nv12(&frame[..expected], self.width, self.height, pts)
                .map_err(|e| EncodeError::InvalidConfig(format!("NVENC NV12 frame: {e}")))?;
            f.force_keyframe = self.force_keyframe;
            inner.encode(&f)
        };
        self.force_keyframe = false;
        match result {
            Ok(Some(pkt)) => {
                let mut encoded = self.packet_to_frame(pkt);
                encoded.data = self.inject_parameter_sets(encoded.data);
                self.pending_sei.clear();
                Ok(vec![encoded])
            }
            Ok(None) => Ok(Vec::new()),
            Err(e) => Err(EncodeError::InvalidConfig(format!("NVENC encode: {e}"))),
        }
    }

    fn sps_profile(&self) -> Option<u8> {
        self.sps_profile
    }

    fn sps_chroma_format(&self) -> Option<u32> {
        self.sps_chroma_format
    }

    fn analyze_texture(
        &mut self,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Option<crate::hdr_meta::HistogramStats> {
        if let Some(state) = self.gpu.as_mut() {
            state.hist.analyze(texture)
        } else {
            crate::win::gpu::analyze_texture(texture)
        }
    }

    fn encode_texture(
        &mut self,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        pts_100ns: i64,
    ) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.drained {
            return Err(EncodeError::InvalidConfig("NVENC already flushed".into()));
        }
        if self.gpu.is_none() {
            let cfg = EncoderConfig {
                width: self.width,
                height: self.height,
                fps: self.fps,
                bitrate_bps: self.bitrate_bps,
                gop: 0,
                preference: crate::video::EncoderPreference::Hardware,
                pixel_format: self.pixel_format,
                codec: self.codec,
                hdr_transfer: self.hdr_transfer,
                sdr_white_nits: self.sdr_white_nits,
                max_display_nits: self.max_display_nits,
            };
            self.gpu = Some(Self::create_gpu_state(&cfg, texture)?);
        }
        let codec = self.codec;
        let pending = self.pending_sei.clone();
        let force = &mut self.force_keyframe;
        let state = self.gpu.as_mut().unwrap();
        let out = Self::gpu_packets(state, codec, &pending, force, pts_100ns, texture)?;
        if !out.is_empty() {
            self.pending_sei.clear();
        }
        Ok(out)
    }

    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        self.force_keyframe = true;
        Ok(())
    }

    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), EncodeError> {
        let rate = bitrate_bps.max(500_000);
        let rc = nv_rate_control(rate, self.fps);
        let fallback_rc = RateControl::cbr(rate);
        if let Some(inner) = self.inner.as_mut() {
            if let Err(e) = inner.reconfigure(rc) {
                crate::log_diag(&format!(
                    "[rd-nvenc] reconfigure VBR/VBV rejected ({e}), falling back to CBR"
                ));
                inner
                    .reconfigure(fallback_rc)
                    .map_err(|e2| EncodeError::InvalidConfig(format!("NVENC reconfigure: {e2}")))?;
            }
        }
        if let Some(state) = self.gpu.as_mut() {
            if let Err(e) = state.encoder.reconfigure(rc) {
                crate::log_diag(&format!(
                    "[rd-nvenc] GPU reconfigure VBR/VBV rejected ({e}), falling back to CBR"
                ));
                state.encoder.reconfigure(fallback_rc).map_err(|e2| {
                    EncodeError::InvalidConfig(format!("NVENC GPU reconfigure: {e2}"))
                })?;
            }
        }
        self.bitrate_bps = rate;
        Ok(())
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.drained {
            return Ok(Vec::new());
        }
        self.drained = true;
        let mut out = Vec::new();
        if let Some(mut state) = self.gpu.take() {
            let _ = state.encoder.finish();
            let ps = if self.codec == VideoCodec::Hevc {
                state
                    .encoder
                    .parameter_sets()
                    .ok()
                    .filter(|p| !p.is_empty())
            } else {
                None
            };
            while let Ok(Some(pkt)) = state.encoder.receive_packet() {
                let mut encoded = self.packet_to_frame(pkt);
                encoded.data = self.inject_parameter_sets(encoded.data);
                if self.codec == VideoCodec::Hevc {
                    if let Some(ps) = ps.as_ref() {
                        let info = crate::annexb::inspect_hevc(&encoded.data);
                        if info.has_idr && !info.has_sps {
                            let mut merged = Vec::with_capacity(ps.len() + encoded.data.len());
                            merged.extend_from_slice(ps);
                            merged.extend_from_slice(&encoded.data);
                            encoded.data = merged;
                        }
                    }
                }
                out.push(encoded);
            }
        }
        if let Some(mut inner) = self.inner.take() {
            let ps = if self.codec == VideoCodec::Hevc {
                inner.parameter_sets().ok().filter(|p| !p.is_empty())
            } else {
                None
            };
            let _ = inner.finish();
            while let Ok(Some(pkt)) = inner.receive_packet() {
                let mut encoded = self.packet_to_frame(pkt);
                if self.codec == VideoCodec::Hevc {
                    if let Some(ps) = ps.as_ref() {
                        let info = crate::annexb::inspect_hevc(&encoded.data);
                        if info.has_idr && !info.has_sps {
                            let mut merged = Vec::with_capacity(ps.len() + encoded.data.len());
                            merged.extend_from_slice(ps);
                            merged.extend_from_slice(&encoded.data);
                            encoded.data = merged;
                        }
                    }
                }
                out.push(encoded);
            }
        }
        self.pending_sei.clear();
        Ok(out)
    }

    fn configure_dynamic_hdr(&mut self, enabled: bool, target_peak_nits: u32) {
        self.dynamic_hdr_enabled = enabled;
        self.hdr_target_peak_nits = target_peak_nits;
    }

    fn push_sei(&mut self, sei_nal: Vec<u8>) {
        if sei_nal.len() <= 4096 {
            self.pending_sei.push(sei_nal);
            if self.pending_sei.len() > 4 {
                self.pending_sei.remove(0);
            }
        }
    }
}

/// AMF 原生编码器（运行时加载 `amfrt64.dll`，CPU NV12/P010 表面输入）。
///
/// 覆盖 AMD 平台的实际编码主路径；与 NVENC 一样支持热改码率、强制 IDR 与
/// HEVC Main10（P010）+ 动态 HDR SEI 注入。
pub struct AmfEncoder {
    component: amffi::components::component::AMFComponent,
    context: amffi::core::context::AMFContext,
    width: u32,
    height: u32,
    pixel_format: PixelFormat,
    codec: VideoCodec,
    bitrate_bps: u32,
    force_keyframe: bool,
    pending_sei: Vec<Vec<u8>>,
    drained: bool,
}

// SAFETY: AMF 组件与上下文只在持有它的编码线程内串行调用。
unsafe impl Send for AmfEncoder {}

impl Drop for AmfEncoder {
    fn drop(&mut self) {
        let _ = self.component.terminate();
        let _ = self.context.terminate();
    }
}

impl AmfEncoder {
    pub fn open(config: &EncoderConfig) -> Result<Self, EncodeError> {
        use amffi::components::video_encoder_hevc::*;
        use amffi::components::video_encoder_vce::*;
        use amffi::core::platform::{AMFRate, AMFSize};
        use amffi::core::surface::AMFSurfaceFormat;
        config.validate()?;
        if !supports_config(config)
            || config.codec == VideoCodec::Av1
            || config.pixel_format == PixelFormat::Yuv444
        {
            return Err(EncodeError::InvalidConfig("AMF unsupported config".into()));
        }
        let err = |step: &str, e: amffi::core::result::AMFError| {
            EncodeError::NoEncoder(format!("AMF {step}: {e:?}"))
        };
        let library =
            amffi::amf_init().map_err(|e| EncodeError::NoEncoder(format!("AMF load: {e}")))?;
        let version = library
            .query_version()
            .map_err(|e| EncodeError::NoEncoder(format!("AMF version: {e:?}")))?;
        let factory = library
            .init_factory(version)
            .map_err(|e| EncodeError::NoEncoder(format!("AMF factory: {e:?}")))?;
        let context = factory.create_context().map_err(|e| err("context", e))?;
        // AMD 硬件编码上下文要求先初始化 DX11；无显式设备时由 AMF 自行创建。
        let _ = context.init_dx11_default(amffi::core::data::AMFDXVersion::DX11_1);
        let is_hevc = config.codec == VideoCodec::Hevc;
        let component = factory
            .create_component(
                &context,
                if is_hevc {
                    AMF_VIDEO_ENCODER_HEVC
                } else {
                    AMF_VIDEO_ENCODER_VCE_AVC
                },
            )
            .map_err(|e| err("component", e))?;
        let bitrate = config.bitrate_bps.max(500_000) as i64;
        let size = AMFSize::new(config.width as i32, config.height as i32);
        let rate = AMFRate::new(config.fps.max(1), 1);
        if is_hevc {
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_HEVC_USAGE,
                AMFVideoEncoderHevcUsage::UltraLowLatency as i64,
            );
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_HEVC_PROFILE,
                if config.pixel_format == PixelFormat::P010 {
                    AMFVideoEncoderHevcProfile::Main10 as i64
                } else {
                    AMFVideoEncoderHevcProfile::Main as i64
                },
            );
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_FRAMESIZE, size);
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_FRAMERATE, rate);
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_TARGET_BITRATE, bitrate);
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_HEVC_RATE_CONTROL_METHOD,
                AMFVideoEncoderHevcRateControlMethod::Cbr as i64,
            );
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_LOWLATENCY_MODE, 1i64);
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_GOP_SIZE, 0i64);
            let _ = component.set_property(AMF_VIDEO_ENCODER_HEVC_NUM_GOPS_PER_IDR, 0i64);
        } else {
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_USAGE,
                AMFVideoEncoderUsage::UltraLowLatency as i64,
            );
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_PROFILE,
                AMFVideoEncoderProfile::Main as i64,
            );
            let _ = component.set_property(AMF_VIDEO_ENCODER_FRAMESIZE, size);
            let _ = component.set_property(AMF_VIDEO_ENCODER_FRAMERATE, rate);
            let _ = component.set_property(AMF_VIDEO_ENCODER_TARGET_BITRATE, bitrate);
            let _ = component.set_property(
                AMF_VIDEO_ENCODER_RATE_CONTROL_METHOD,
                AMFVideoEncoderRateControlMethod::Cbr as i64,
            );
            let _ = component.set_property(AMF_VIDEO_ENCODER_LOWLATENCY_MODE, 1i64);
            let _ = component.set_property(AMF_VIDEO_ENCODER_MAX_NUM_REFRAMES, 1i64);
            let _ = component.set_property(AMF_VIDEO_ENCODER_IDR_PERIOD, 0i64);
        }
        let surface_format = if config.pixel_format == PixelFormat::P010 {
            AMFSurfaceFormat::P010
        } else {
            AMFSurfaceFormat::Nv12
        };
        component
            .init(surface_format, config.width as i32, config.height as i32)
            .map_err(|e| err("init", e))?;
        Ok(Self {
            component,
            context,
            width: config.width,
            height: config.height,
            pixel_format: config.pixel_format,
            codec: config.codec,
            bitrate_bps: bitrate as u32,
            force_keyframe: false,
            pending_sei: Vec::new(),
            drained: false,
        })
    }

    fn convert(&self, pkt: &amffi::core::data::AMFData, pts: i64, seq: u64) -> EncodedFrame {
        use amffi::core::buffer::AMFBuffer;
        use amffi::core::interface::Interface as _;
        let buffer: AMFBuffer = match pkt.cast() {
            Ok(b) => b,
            Err(_) => {
                return EncodedFrame {
                    data: Vec::new(),
                    keyframe: false,
                    pts_100ns: pts,
                }
            }
        };
        let mut data = unsafe {
            std::slice::from_raw_parts(buffer.get_native() as *const u8, buffer.get_size() as usize)
                .to_vec()
        };
        let keyframe = if self.codec == VideoCodec::Hevc {
            for sei in &self.pending_sei {
                data = crate::hdr_meta::insert_hevc_prefix_sei(&data, sei);
            }
            crate::annexb::inspect_hevc(&data).has_idr
        } else {
            data.windows(4)
                .any(|w| w[0] == 0 && w[1] == 0 && w[2] == 1 && (w[3] & 0x1f) == 5)
        };
        let _ = seq;
        EncodedFrame {
            data,
            keyframe,
            pts_100ns: pts,
        }
    }

    fn drain_outputs(&mut self, pts: i64, out: &mut Vec<EncodedFrame>) {
        while let Ok(data) = self.component.query_output() {
            out.push(self.convert(&data, pts, 0));
        }
        if !out.is_empty() {
            self.pending_sei.clear();
        }
    }
}

impl Encoder for AmfEncoder {
    fn kind(&self) -> EncoderKind {
        EncoderKind::Hardware
    }
    fn name(&self) -> &str {
        "AMF (native, dynamic amfrt)"
    }
    fn pixel_format(&self) -> PixelFormat {
        self.pixel_format
    }
    fn encode(&mut self, frame: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        use amffi::components::video_encoder_hevc::{
            AMFVideoEncoderHevcPictureType, AMF_VIDEO_ENCODER_HEVC_FORCE_PICTURE_TYPE,
        };
        if self.drained {
            return Err(EncodeError::InvalidConfig("AMF already flushed".into()));
        }
        let expected = self.pixel_format.frame_len(self.width, self.height);
        if frame.len() < expected {
            return Err(EncodeError::InvalidConfig(format!(
                "AMF input {} bytes, expected {expected}",
                frame.len()
            )));
        }
        let surface_format = if self.pixel_format == PixelFormat::P010 {
            amffi::core::surface::AMFSurfaceFormat::P010
        } else {
            amffi::core::surface::AMFSurfaceFormat::Nv12
        };
        let surface = self
            .context
            .alloc_surface(
                amffi::core::data::AMFMemoryType::Host,
                surface_format,
                self.width as i32,
                self.height as i32,
            )
            .map_err(|e| EncodeError::Os(format!("AMF alloc_surface: {e:?}")))?;
        let planes = surface.get_plane_count();
        if planes <= 0 {
            return Err(EncodeError::Os("AMF surface has no planes".into()));
        }
        let sample = if self.pixel_format == PixelFormat::P010 {
            2
        } else {
            1
        };
        let copy_plane = |dst: *mut u8, pitch: usize, rows: usize, row_bytes: usize, src: &[u8]| {
            for y in 0..rows {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        src.as_ptr().add(y * row_bytes),
                        dst.add(y * pitch),
                        row_bytes,
                    );
                }
            }
        };
        let p0 = surface.get_plane_at(0);
        let y_rows_bytes = self.width as usize * sample;
        copy_plane(
            p0.get_native().cast::<u8>(),
            p0.get_h_pitch().max(0) as usize,
            self.height as usize,
            y_rows_bytes,
            &frame[..y_rows_bytes * self.height as usize],
        );
        let chroma_rows = (self.height as usize / 2).max(1);
        let chroma_bytes = (self.width as usize * sample).max(2);
        if planes >= 2 {
            let p1 = surface.get_plane_at(1);
            copy_plane(
                p1.get_native().cast::<u8>(),
                p1.get_h_pitch().max(0) as usize,
                chroma_rows,
                chroma_bytes,
                &frame[y_rows_bytes * self.height as usize..],
            );
        }
        if self.force_keyframe {
            // AMF 强制关键帧必须设置在输入表面上，并按 H.264/HEVC 使用各自的属性名。
            let set_res = if self.codec == VideoCodec::Hevc {
                surface.set_property(
                    AMF_VIDEO_ENCODER_HEVC_FORCE_PICTURE_TYPE,
                    AMFVideoEncoderHevcPictureType::Idr as i64,
                )
            } else {
                use amffi::components::video_encoder_vce::{
                    AMFVideoEncoderPictureType, AMF_VIDEO_ENCODER_FORCE_PICTURE_TYPE,
                };
                surface.set_property(
                    AMF_VIDEO_ENCODER_FORCE_PICTURE_TYPE,
                    AMFVideoEncoderPictureType::Idr as i64,
                )
            };
            if let Err(e) = set_res {
                return Err(EncodeError::Os(format!("AMF force IDR: {e:?}")));
            }
            self.force_keyframe = false;
        }
        self.component
            .submit_input(&surface)
            .map_err(|e| EncodeError::Os(format!("AMF submit_input: {e:?}")))?;
        let mut out = Vec::new();
        self.drain_outputs(pts_100ns, &mut out);
        Ok(out)
    }
    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        self.force_keyframe = true;
        Ok(())
    }
    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), EncodeError> {
        use amffi::components::video_encoder_hevc::AMF_VIDEO_ENCODER_HEVC_TARGET_BITRATE;
        use amffi::components::video_encoder_vce::AMF_VIDEO_ENCODER_TARGET_BITRATE;
        let rate = bitrate_bps.clamp(500_000, 100_000_000);
        let res = if self.codec == VideoCodec::Hevc {
            self.component
                .set_property(AMF_VIDEO_ENCODER_HEVC_TARGET_BITRATE, rate as i64)
        } else {
            self.component
                .set_property(AMF_VIDEO_ENCODER_TARGET_BITRATE, rate as i64)
        };
        res.map_err(|e| EncodeError::Os(format!("AMF set bitrate: {e:?}")))?;
        self.bitrate_bps = rate;
        Ok(())
    }
    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.drained {
            return Ok(Vec::new());
        }
        self.drained = true;
        let _ = self.component.drain();
        let mut out = Vec::new();
        // drain 后立即排空已产出的包；后续帧不需要继续等待。
        self.drain_outputs(0, &mut out);
        Ok(out)
    }
    fn push_sei(&mut self, sei_nal: Vec<u8>) {
        if sei_nal.len() <= 4096 {
            self.pending_sei.push(sei_nal);
            if self.pending_sei.len() > 4 {
                self.pending_sei.remove(0);
            }
        }
    }
}

/// 直接在采集 D3D11 纹理上打开原生 NVENC（当前用于 4:4:4 AYUV 纹理直输）。
pub fn open_native_gpu(
    config: &EncoderConfig,
    texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
) -> Result<Box<dyn Encoder>, EncodeError> {
    if !supports_config(config) {
        return Err(EncodeError::InvalidConfig(
            "native GPU encoder does not support this codec/pixel format/HLG".into(),
        ));
    }
    NvencEncoder::open_texture(config, texture).map(|e| Box::new(e) as Box<dyn Encoder>)
}

/// 尝试打开原生硬件编码器；无驱动或配置不支持时返回错误，由调用方回退 MF。
pub fn open_native(config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> {
    if !supports_config(config) {
        return Err(EncodeError::InvalidConfig(
            "native encoder does not support this codec/pixel format/HLG".into(),
        ));
    }
    match NvencEncoder::open(config) {
        Ok(enc) => Ok(Box::new(enc)),
        Err(nv_err) => {
            if config.codec == VideoCodec::Av1 || config.pixel_format == PixelFormat::Yuv444 {
                return Err(nv_err);
            }
            if amf_runtime_available() {
                match AmfEncoder::open(config) {
                    Ok(enc) => Ok(Box::new(enc)),
                    Err(amf_err) => Err(EncodeError::NoEncoder(format!(
                        "NVENC unavailable ({nv_err}); AMF failed ({amf_err})"
                    ))),
                }
            } else {
                Err(nv_err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{EncoderPreference, HdrTransfer};

    fn cfg(pixel: PixelFormat) -> EncoderConfig {
        EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: pixel,
            codec: VideoCodec::Hevc,
            hdr_transfer: if pixel == PixelFormat::P010 {
                HdrTransfer::Pq
            } else {
                HdrTransfer::Sdr
            },
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        }
    }

    #[test]
    fn yuv444_only_accepts_sdr_h264_or_hevc() {
        assert!(supports_config(&cfg(PixelFormat::Yuv444)));
        assert!(supports_config(&cfg(PixelFormat::Nv12)));
        assert!(supports_config(&cfg(PixelFormat::P010)));
        let mut av1 = cfg(PixelFormat::Yuv444);
        av1.codec = VideoCodec::Av1;
        assert!(!supports_config(&av1));
        let mut hlg = cfg(PixelFormat::Yuv444);
        hlg.hdr_transfer = HdrTransfer::Hlg;
        assert!(!supports_config(&hlg));
    }

    #[test]
    fn nvenc_config_maps_yuv444_to_444_profile_and_chroma() {
        let c = nv_config(&cfg(PixelFormat::Yuv444), NvPixelFormat::Yuv444);
        assert_eq!(c.pixel_format, NvPixelFormat::Yuv444);
        assert_eq!(c.effective_profile(), rusty_nvenc::Profile::HevcFrext);
        c.validate().expect("HEVC 4:4:4 config validates");
        let mut h264 = cfg(PixelFormat::Yuv444);
        h264.codec = VideoCodec::H264;
        let c = nv_config(&h264, NvPixelFormat::Yuv444);
        assert_eq!(c.effective_profile(), rusty_nvenc::Profile::H264High444);
        c.validate().expect("H.264 4:4:4 config validates");
    }

    #[test]
    fn native_open_falls_back_without_gpu_driver() {
        // 无 NVIDIA 驱动的 CI/开发机应返回可诊断错误而不是崩溃。
        let r = open_native(&cfg(PixelFormat::Nv12));
        if let Ok(enc) = r {
            assert_eq!(enc.kind(), EncoderKind::Hardware);
        }
    }

    #[test]
    fn nv_rate_control_bounds_vbv_and_validates() {
        let rc = nv_rate_control(16_000_000, 60);
        match rc {
            RateControl::Vbr(b) => {
                assert_eq!(b.average, 16_000_000);
                assert_eq!(b.max, Some(20_000_000));
                assert_eq!(b.vbv_buffer_size, Some(800_000)); // 100 KB
                assert_eq!(b.vbv_initial_delay, Some(800_000));
            }
            RateControl::Cbr(b) => {
                assert_eq!(b.vbv_buffer_size, Some(800_000));
            }
            other => panic!("unexpected rate control: {other:?}"),
        }
        let mut hi = cfg(PixelFormat::Nv12);
        hi.width = 2560;
        hi.height = 1440;
        hi.fps = 60;
        hi.bitrate_bps = 16_000_000;
        let c = nv_config(&hi, NvPixelFormat::Nv12);
        assert_eq!(c.spatial_aq, Some(8));
        c.validate().expect("2k60 VBR+VBV+AQ config must validate");
    }
}
