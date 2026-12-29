//! Media Foundation H.264 编码器（硬件异步 MFT + 软件同步 MFT）。
//!
//! - 输入 NV12，输出 Annex-B（关键帧保证带 SPS/PPS）；
//! - 低延迟：无 B 帧、CBR、LowLatencyMode；
//! - 硬件 MFT（NVENC / QSV / AMF）是**异步事件模型**：靠 `METransformNeedInput` /
//!   `METransformHaveOutput` 驱动；软件 MFT 是同步 `ProcessInput` / `ProcessOutput`。

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows::core::{Interface, GUID, PWSTR};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_TRUE};
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED};
use windows::Win32::System::Variant::{
    VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_UI4,
};

use crate::annexb;
use crate::video::{
    EncodeError, EncodedFrame, Encoder, EncoderConfig, EncoderKind, EncoderPreference, HdrTransfer,
    PixelFormat, VideoCodec,
};

fn os(context: &str, e: windows::core::Error) -> EncodeError {
    EncodeError::Os(format!("{context}: {e}"))
}

/// 线程级 COM + Media Foundation 初始化守卫（每个使用编码器的线程各持有一个）。
pub struct MfRuntime;

impl MfRuntime {
    pub fn init() -> Result<Self, EncodeError> {
        unsafe {
            // 已被其他模式初始化（RPC_E_CHANGED_MODE）时忽略：MF 在 MTA/STA 下都可用。
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(|e| os("MFStartup", e))?;
        }
        Ok(MfRuntime)
    }
}

impl Drop for MfRuntime {
    fn drop(&mut self) {
        unsafe {
            let _ = MFShutdown();
        }
    }
}

/// 一个已发现的 H.264 编码 MFT 候选。
#[derive(Clone)]
pub struct Candidate {
    pub kind: EncoderKind,
    pub name: String,
    activate: IMFActivate,
}

/// 枚举 NV12 → H.264 的编码 MFT（硬件优先）。调用前线程必须持有 `MfRuntime`。
pub fn enumerate_encoders() -> Result<Vec<Candidate>, EncodeError> {
    enumerate_encoders_for(VideoCodec::H264)
}

/// 枚举指定编码格式的编码 MFT（HEVC 仅允许硬件 MFT，绝不伪造软编）。
pub fn enumerate_encoders_for(codec: VideoCodec) -> Result<Vec<Candidate>, EncodeError> {
    let mut all = Vec::new();
    match codec {
        VideoCodec::H264 => {
            for (kind, flags) in [
                (
                    EncoderKind::Hardware,
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                ),
                (
                    EncoderKind::Software,
                    MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                ),
            ] {
                all.extend(enumerate_kind_for(
                    codec,
                    kind,
                    flags,
                    None,
                    MFVideoFormat_NV12,
                )?);
            }
        }
        VideoCodec::Av1 => {
            // Windows Media Foundation 没有标准 AV1 编码 MFT；AV1 编码由原生 NVENC 承担。
        }
        VideoCodec::Hevc => {
            // HEVC 同时按 NV12 与 P010 枚举，去重后保证只列出支持硬件编码的 MFT；
            // 同一 MFT 通常同时声明两种输入，后续由 `negotiate` 按请求格式精确协商。
            for subtype in [MFVideoFormat_NV12, MFVideoFormat_P010] {
                let found = enumerate_kind_for(
                    codec,
                    EncoderKind::Hardware,
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                    None,
                    subtype,
                )?;
                for c in found {
                    if !all
                        .iter()
                        .any(|seen: &Candidate| seen.activate.as_raw() == c.activate.as_raw())
                    {
                        all.push(c);
                    }
                }
            }
        }
    }
    Ok(all)
}

fn enumerate_kind_for(
    codec: VideoCodec,
    kind: EncoderKind,
    flags: MFT_ENUM_FLAG,
    adapter: Option<&IMFAttributes>,
    input_subtype: windows::core::GUID,
) -> Result<Vec<Candidate>, EncodeError> {
    let input = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: input_subtype,
    };
    let output = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: match codec {
            VideoCodec::H264 => MFVideoFormat_H264,
            VideoCodec::Hevc => MFVideoFormat_HEVC,
            VideoCodec::Av1 => MFVideoFormat_AV1,
        },
    };
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count = 0u32;
    unsafe {
        if let Some(attrs) = adapter {
            MFTEnum2(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                Some(&input),
                Some(&output),
                attrs,
                &mut activates,
                &mut count,
            )
        } else {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                Some(&input),
                Some(&output),
                &mut activates,
                &mut count,
            )
        }
    }
    .map_err(|e| os("MFT enumeration", e))?;
    let mut out = Vec::new();
    if activates.is_null() {
        return Ok(out);
    }
    for i in 0..count as usize {
        // SAFETY: MFTEnumEx 返回 `count` 个元素的 CoTaskMem 数组；逐个取走所有权后统一释放数组。
        let activate = unsafe { std::ptr::read(activates.add(i)) };
        if let Some(activate) = activate {
            let name = friendly_name(&activate).unwrap_or_else(|| "unknown".into());
            // 软件枚举也会包含异步 MFT 吗？SYNCMFT 标志只给同步的，硬件给异步的；
            // 若某个“硬件”候选其实无法激活，由 `open` 回落到下一个。
            out.push(Candidate {
                kind,
                name,
                activate,
            });
        }
    }
    unsafe { CoTaskMemFree(Some(activates as *const _)) };
    Ok(out)
}

fn friendly_name(activate: &IMFActivate) -> Option<String> {
    let mut buf = PWSTR::null();
    let mut len = 0u32;
    unsafe {
        activate
            .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, &mut len)
            .ok()?;
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(buf.0, len as usize));
        CoTaskMemFree(Some(buf.0 as *const _));
        Some(s)
    }
}

/// 打开满足偏好的第一个能成功配置的编码器（按 `config.codec` 选择 H.264 或 HEVC）。
pub fn open_encoder(config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> {
    config.validate()?;
    // Phase 2：优先尝试运行时动态加载的原生硬件编码器（NVENC），不可用时回退 MF。
    if config.preference != EncoderPreference::Software
        && std::env::var("MRD_DISABLE_NATIVE_ENC").as_deref() != Ok("1")
    {
        if let Ok(enc) = super::native_enc::open_native(config) {
            return Ok(enc);
        }
    }
    let candidates = enumerate_encoders_for(config.codec)?;
    let mut errors = Vec::new();
    for candidate in candidates {
        let wanted = match config.preference {
            EncoderPreference::Auto => true,
            EncoderPreference::Hardware => candidate.kind == EncoderKind::Hardware,
            EncoderPreference::Software => candidate.kind == EncoderKind::Software,
        };
        if !wanted {
            continue;
        }
        match MfEncoder::open(candidate, config) {
            Ok(encoder) => return Ok(Box::new(encoder)),
            Err(e) => errors.push(e.to_string()),
        }
    }
    Err(EncodeError::NoEncoder(if errors.is_empty() {
        format!(
            "no {:?} candidate matches preference {:?}",
            config.codec, config.preference
        )
    } else {
        errors.join("; ")
    }))
}

/// Phase 5：实测本机 Media Foundation HEVC 硬件编码器是否可用（真编码并校验 IDR 输出，结果进程内缓存）。
///
/// HEVC Main 硬件编码默认开启（HDR10/HLG 依赖 10 位 P010 与 VUI/SEI 标记）；
/// 仅当显式设置 `MRD_DISABLE_HEVC=1` 时跳过。探测失败或异常时返回 false，由调用方回退
/// H.264 NV12，不会阻塞或影响 SDR 基础串流。
pub fn probe_hevc_hardware_encode_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        let Ok(_rt) = MfRuntime::init() else {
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
        let Ok(mut enc) = open_encoder(&cfg) else {
            return false;
        };
        let blank = vec![16u8; PixelFormat::Nv12.frame_len(cfg.width, cfg.height)];
        for i in 0..4i64 {
            if let Ok(frames) = enc.encode(&blank, i * 333_333) {
                if frames.iter().any(|f| annexb::inspect_hevc(&f.data).has_idr) {
                    return true;
                }
            }
        }
        if let Ok(frames) = enc.flush() {
            if frames.iter().any(|f| annexb::inspect_hevc(&f.data).has_idr) {
                return true;
            }
        }
        false
    })
}

/// Phase 1：实测本机 Media Foundation HEVC 硬件编码器是否真正接受 P010/Main10 输入并输出
/// 10 位 IDR（结果进程内缓存）。Host 仅在二者（HEVC 与 P010）都验证通过且显示器为 HDR 时
/// 才声明 p010，否则协商阶段直接走 NV12 SDR，避免握手后才回落导致 Viewer 期待 10 位流。
pub fn probe_hevc_hardware_encode_p010_verified() -> bool {
    if std::env::var("MRD_DISABLE_HEVC").as_deref() == Ok("1") {
        return false;
    }
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        if !probe_hevc_hardware_encode_verified() {
            return false;
        }
        let Ok(_rt) = MfRuntime::init() else {
            return false;
        };
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::P010,
            codec: VideoCodec::Hevc,
            hdr_transfer: HdrTransfer::Pq,
            sdr_white_nits: 203.0,
            max_display_nits: 1000.0,
        };
        let Ok(mut enc) = open_encoder(&cfg) else {
            return false;
        };
        if enc.pixel_format() != PixelFormat::P010 {
            return false;
        }
        let blank = vec![0u8; PixelFormat::P010.frame_len(cfg.width, cfg.height)];
        for i in 0..4i64 {
            if let Ok(frames) = enc.encode(&blank, i * 333_333) {
                if frames.iter().any(|f| annexb::inspect_hevc(&f.data).has_idr) {
                    return true;
                }
            }
        }
        if let Ok(frames) = enc.flush() {
            if frames.iter().any(|f| annexb::inspect_hevc(&f.data).has_idr) {
                return true;
            }
        }
        false
    })
}

/// 跑一帧试探性编码，读 SPS 里编码器**真实**写出的 `(profile_idc, chroma_format_idc)`。
///
/// 部分 MFT（本机实测 NVIDIA H.264 Encoder MFT、Windows 自带 H264 Encoder MFT）会接受
/// `I444` 输入类型与 High 4:4:4 Predictive 输出 profile，却在 SPS 里写 `chroma_format_idc = 1`。
/// 只信 SPS，不信协商结果。探测用的是一块独立临时激活的 MFT，不污染返回给调用方的实例。
pub fn probe_sps_format(candidate: &Candidate, config: &EncoderConfig) -> Option<(u8, u32)> {
    let mut probe = match MfEncoder::open(candidate.clone(), config) {
        Ok(p) => p,
        Err(e) => {
            if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                eprintln!("[probe] {} open failed: {e}", candidate.name);
            }
            return None;
        }
    };
    // 缓冲长度必须按探测实例**实际协商到的**输入格式算：MFT 可能把 4:4:4 静默降级成 4:2:0，
    // 这时仍按 4:4:4 长度送帧会被长度校验直接拒掉，探测只能返回 None（等于没问过编码器）。
    let actual = probe.input_format;
    let w = config.width & !1;
    let h = config.height & !1;
    let blank = vec![16u8; actual.frame_len(w.max(2), h.max(2))];
    let enc = probe.encode(&blank, 0);
    probe.refresh_parameter_sets();
    let facts = probe
        .parameter_sets
        .as_ref()
        .and_then(|(sps, _)| annexb::sps_facts(sps));
    if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
        eprintln!(
            "[probe] {} encode={:?} input_format={:?} sps={:?} facts={facts:?}",
            candidate.name,
            enc.as_ref().map(|v| v.len()),
            probe.input_format,
            probe.parameter_sets.as_ref().map(|(s, _)| s.len())
        );
    }
    facts
}

/// 独立探测实例编码一帧，读 HEVC SPS 的真实 `(profile_idc, bit_depth_luma)`。
fn probe_hevc_sps_facts(candidate: &Candidate, config: &EncoderConfig) -> Option<(u8, u32)> {
    let fresh = enumerate_kind_for(
        VideoCodec::Hevc,
        EncoderKind::Hardware,
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        None,
        MFVideoFormat_P010,
    )
    .ok()?;
    let cand = fresh.into_iter().find(|c| c.name == candidate.name)?;
    let mut probe = MfEncoder::open_inner(cand, config, None, false).ok()?;
    let actual = probe.input_format;
    if actual != PixelFormat::P010 {
        return None;
    }
    let w = config.width & !1;
    let h = config.height & !1;
    let blank = vec![0u8; actual.frame_len(w.max(2), h.max(2))];
    let _ = probe.encode(&blank, 0);
    probe.refresh_parameter_sets();
    let (_, sps, _) = probe.hevc_parameter_sets.as_ref()?;
    let facts = annexb::hevc_sps_facts(sps);
    if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
        eprintln!(
            "[probe] {} hevc input={:?} facts={facts:?}",
            candidate.name, probe.input_format
        );
    }
    facts
}

/// Annex-B RBSP→EBSP：连续两个 0 字节后若下一字节 ≤ 3 则插入 0x03。
fn escape_rbsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + 8);
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

/// 构造 HEVC 前缀 SEI（NAL type 39），含 ST 2086 主显示色彩容量(type 137, 24B)
/// 与内容光级(type 144, 4B)。仅 PQ P010 输出注入；HLG 不携带 HDR10 静态元数据。
pub(crate) fn hdr10_sei_nal(config: &EncoderConfig) -> Option<Vec<u8>> {
    if config.codec != VideoCodec::Hevc
        || config.pixel_format != PixelFormat::P010
        || config.hdr_transfer != HdrTransfer::Pq
    {
        return None;
    }
    // BT.2020 原色 + D65 白点（单位 0.00002），按 G/B/R 顺序。
    let primaries: [(u16, u16); 3] = [
        (8500, 39850),  // G x=0.170 y=0.797
        (6550, 2300),   // B x=0.131 y=0.046
        (35400, 14600), // R x=0.708 y=0.292
    ];
    let mut mdcv = Vec::with_capacity(24);
    for (x, y) in primaries {
        mdcv.extend_from_slice(&x.to_be_bytes());
        mdcv.extend_from_slice(&y.to_be_bytes());
    }
    mdcv.extend_from_slice(&15635u16.to_be_bytes()); // white x
    mdcv.extend_from_slice(&16450u16.to_be_bytes()); // white y
    let max_nits = config.max_display_nits.clamp(80.0, 10_000.0);
    let max_lum = (max_nits * 10_000.0).min(u32::MAX as f32) as u32;
    let min_lum = 50u32; // 0.005 nits
    mdcv.extend_from_slice(&max_lum.to_be_bytes());
    mdcv.extend_from_slice(&min_lum.to_be_bytes());
    let mut cll = Vec::with_capacity(4);
    let max_cll = max_nits.round().clamp(1.0, 65535.0) as u16;
    let max_fall = max_nits.min(400.0).round().clamp(1.0, 65535.0) as u16;
    cll.extend_from_slice(&max_cll.to_be_bytes());
    cll.extend_from_slice(&max_fall.to_be_bytes());

    let mut rbsp = Vec::with_capacity(48);
    rbsp.push(137); // SEI payload type: mastering_display_colour_volume
    rbsp.push(24);
    rbsp.extend_from_slice(&mdcv);
    rbsp.push(144); // SEI payload type: content_light_level_info
    rbsp.push(4);
    rbsp.extend_from_slice(&cll);
    rbsp.push(0x80); // rbsp_trailing_bits
    let mut nal = Vec::with_capacity(2 + rbsp.len() + 8);
    nal.push(annexb::HEVC_NAL_SEI << 1);
    nal.push(1); // nuh_layer_id=0, nuh_temporal_id_plus1=1
    nal.extend_from_slice(&escape_rbsp(&rbsp));
    Some(nal)
}

pub struct MfEncoder {
    gpu: Option<super::gpu::Converter>,
    activate: IMFActivate,
    transform: IMFTransform,
    events: Option<IMFMediaEventGenerator>,
    codec_api: Option<ICodecAPI>,
    kind: EncoderKind,
    name: String,
    config: EncoderConfig,
    /// 实际协商成功的输入格式（以 SPS 里真实写出的 `chroma_format_idc` 为准）。
    input_format: PixelFormat,
    /// SPS `profile_idc`（例如 `0x64` = High、`0xf4` = High 4:4:4 Predictive）。
    sps_profile: Option<u8>,
    /// SPS `chroma_format_idc`（1 = 4:2:0，3 = 4:4:4）。
    sps_chroma_format: Option<u32>,
    frame_duration: i64,
    need_input: u32,
    output_provides_samples: bool,
    output_buffer_size: u32,
    parameter_sets: Option<(Vec<u8>, Vec<u8>)>,
    hevc_parameter_sets: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    ready: VecDeque<EncodedFrame>,
    draining: bool,
    pending_sei: Vec<Vec<u8>>,
    dynamic_hdr_enabled: bool,
    hdr_target_peak_nits: u32,
    _runtime: MfRuntime,
}

// 编码器只在创建它的线程里使用；`Send` 仅用于“在线程里创建并持有”的场景。
unsafe impl Send for MfEncoder {}

impl MfEncoder {
    fn open(candidate: Candidate, config: &EncoderConfig) -> Result<Self, EncodeError> {
        Self::open_with_surface(candidate, config, None)
    }
    fn open_with_surface(
        candidate: Candidate,
        config: &EncoderConfig,
        texture: Option<&windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
    ) -> Result<Self, EncodeError> {
        Self::open_inner(candidate, config, texture, true)
    }
    fn open_inner(
        candidate: Candidate,
        config: &EncoderConfig,
        texture: Option<&windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
        verify_hevc_main10: bool,
    ) -> Result<Self, EncodeError> {
        let runtime = MfRuntime::init()?;
        let transform: IMFTransform =
            unsafe { candidate.activate.ActivateObject() }.map_err(|e| os("ActivateObject", e))?;

        // 异步（硬件）MFT 必须先解锁。
        let mut is_async = false;
        unsafe {
            if let Ok(attrs) = transform.GetAttributes() {
                if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                    attrs
                        .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                        .map_err(|e| os("MF_TRANSFORM_ASYNC_UNLOCK", e))?;
                    is_async = true;
                }
            }
        }

        let events = if is_async {
            Some(
                transform
                    .cast::<IMFMediaEventGenerator>()
                    .map_err(|e| os("IMFMediaEventGenerator", e))?,
            )
        } else {
            None
        };

        let codec_api = transform.cast::<ICodecAPI>().ok();
        if let Some(api) = &codec_api {
            apply_codec_api(api, config);
        }

        // 先设输出类型，再设输入类型（硬件 MFT 的常见要求）。
        // RD17：请求 4:4:4 时输出 profile 用 `High 4:4:4 Predictive`、输入用 `YUV444`；
        // 若该编码器不支持这一组合（部分硬件 MFT 只做 4:2:0），回落 NV12 + High/Main profile，绝不静默错配。
        // `try_formats` 只负责一次完整的类型协商，失败原因由调用方决定是否回落。
        let negotiate = |cfg: &EncoderConfig| -> Result<PixelFormat, EncodeError> {
            let out_subtype = match cfg.codec {
                VideoCodec::H264 => MFVideoFormat_H264,
                VideoCodec::Hevc => MFVideoFormat_HEVC,
                VideoCodec::Av1 => {
                    return Err(EncodeError::InvalidConfig(
                        "MF encoder does not support av1".into(),
                    ))
                }
            };
            let (out_profiles, in_subtype, format): (&[Option<u32>], GUID, PixelFormat) =
                match cfg.codec {
                    VideoCodec::H264 => match cfg.pixel_format {
                        PixelFormat::Yuv444 => (
                            &[Some(eAVEncH264VProfile_444.0 as u32)],
                            media_fourcc(b"I444"),
                            PixelFormat::Yuv444,
                        ),
                        // 升级为 High Profile（启用 8×8 DCT 提升桌面文字锐度），若驱动不支持再回退 Main。
                        PixelFormat::Nv12 => (
                            &[
                                Some(eAVEncH264VProfile_High.0 as u32),
                                Some(eAVEncH264VProfile_Main.0 as u32),
                            ],
                            MFVideoFormat_NV12,
                            PixelFormat::Nv12,
                        ),
                        // HDR10/10 位透传只允许在 HEVC Main10 上协商；H.264 固定 8 位 NV12，
                        // 绝不把 P010/High10 能力错误地挂在 H.264 上。
                        PixelFormat::P010 => {
                            return Err(EncodeError::InvalidConfig("p010/hdr requires hevc".into()))
                        }
                    },
                    VideoCodec::Av1 => {
                        return Err(EncodeError::InvalidConfig(
                            "MF encoder does not support av1".into(),
                        ))
                    }
                    VideoCodec::Hevc => match cfg.pixel_format {
                        PixelFormat::P010 => (
                            &[Some(eAVEncH265VProfile_Main_420_10.0 as u32), None],
                            MFVideoFormat_P010,
                            PixelFormat::P010,
                        ),
                        // HEVC 4:2:0 优先 Main_420_8，若驱动偏好默认 profile 则回退不显式指定。
                        PixelFormat::Nv12 | PixelFormat::Yuv444 => (
                            &[Some(eAVEncH265VProfile_Main_420_8.0 as u32), None],
                            MFVideoFormat_NV12,
                            PixelFormat::Nv12,
                        ),
                    },
                };
            let is_p010 = format == PixelFormat::P010;
            let transfer = if cfg.hdr_transfer == HdrTransfer::Hlg {
                MFVideoTransFunc_HLG
            } else {
                MFVideoTransFunc_2084
            };
            unsafe {
                let mut last_err = None;
                for &out_profile in out_profiles {
                    let out_type = MFCreateMediaType().map_err(|e| os("MFCreateMediaType", e))?;
                    out_type
                        .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                        .map_err(|e| os("out major", e))?;
                    out_type
                        .SetGUID(&MF_MT_SUBTYPE, &out_subtype)
                        .map_err(|e| os("out subtype", e))?;
                    out_type
                        .SetUINT32(&MF_MT_AVG_BITRATE, cfg.bitrate_bps)
                        .map_err(|e| os("out bitrate", e))?;
                    set_common(&out_type, cfg)?;
                    if let Some(p) = out_profile {
                        out_type
                            .SetUINT32(&MF_MT_MPEG2_PROFILE, p)
                            .map_err(|e| os("out profile", e))?;
                    }
                    if is_p010 {
                        // HDR 输出色彩标记：BT.2020 + PQ（HDR10）或 HLG，10 位 limited。
                        out_type
                            .SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT2020.0 as u32)
                            .map_err(|e| os("out primaries", e))?;
                        out_type
                            .SetUINT32(&MF_MT_TRANSFER_FUNCTION, transfer.0 as u32)
                            .map_err(|e| os("out transfer", e))?;
                        out_type
                            .SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT2020_10.0 as u32)
                            .map_err(|e| os("out yuv matrix", e))?;
                        let _ = out_type
                            .SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                    } else {
                        // SDR 全链路统一 BT.709 Limited 色彩标记，消除发灰与色偏。
                        let _ = out_type
                            .SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
                        let _ = out_type
                            .SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32);
                        let _ = out_type
                            .SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32);
                        let _ = out_type
                            .SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                    }
                    match transform.SetOutputType(0, &out_type, 0) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => last_err = Some(os("SetOutputType", e)),
                    }
                }
                if let Some(err) = last_err {
                    return Err(err);
                }

                let in_type = MFCreateMediaType().map_err(|e| os("MFCreateMediaType", e))?;
                in_type
                    .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                    .map_err(|e| os("in major", e))?;
                in_type
                    .SetGUID(&MF_MT_SUBTYPE, &in_subtype)
                    .map_err(|e| os("in subtype", e))?;
                set_common(&in_type, cfg)?;
                if is_p010 {
                    in_type
                        .SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT2020.0 as u32)
                        .map_err(|e| os("in primaries", e))?;
                    in_type
                        .SetUINT32(&MF_MT_TRANSFER_FUNCTION, transfer.0 as u32)
                        .map_err(|e| os("in transfer", e))?;
                    in_type
                        .SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT2020_10.0 as u32)
                        .map_err(|e| os("in yuv matrix", e))?;
                    let _ = in_type
                        .SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                } else {
                    let _ =
                        in_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
                    let _ =
                        in_type.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32);
                    let _ =
                        in_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32);
                    let _ = in_type
                        .SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                }
                transform
                    .SetInputType(0, &in_type, 0)
                    .map_err(|e| os("SetInputType", e))?;
            }
            Ok(format)
        };

        // RD17：协商「被接受」不等于「真的输出 4:4:4」——本机实测 NVIDIA H.264 Encoder MFT
        // 与 Windows 自带 H264 Encoder MFT 都会接受 I444 输入却在 SPS 里写 4:2:0。
        // 因此 4:4:4 必须靠 SPS 回读验证，验证不过就回落，绝不把请求值当成结果。
        let mut final_config = *config;
        let input_format = match negotiate(config) {
            Ok(f) => {
                if f == PixelFormat::Yuv444 {
                    // 尚未进入 streaming，可以安全地重新协商输入类型；
                    // 拿到真实 SPS 后若并不是 4:4:4，就回落 4:2:0 再协商一次。
                    let emits_444 = matches!(probe_sps_format(&candidate, config), Some((_, 3)));
                    if !emits_444 {
                        final_config.pixel_format = PixelFormat::Nv12;
                        negotiate(&final_config)?
                    } else {
                        f
                    }
                } else if verify_hevc_main10
                    && config.codec == VideoCodec::Hevc
                    && config.pixel_format == PixelFormat::P010
                    && f == PixelFormat::P010
                {
                    // HEVC Main10 必须回读 SPS 确认确实写出 10 位 profile，否则回落 8 位 NV12。
                    let emits_main10 = probe_hevc_sps_facts(&candidate, &final_config)
                        .is_some_and(|(profile, bit_depth)| profile == 2 && bit_depth == 10);
                    if !emits_main10 {
                        final_config.pixel_format = PixelFormat::Nv12;
                        final_config.hdr_transfer = HdrTransfer::Sdr;
                        negotiate(&final_config)?
                    } else {
                        f
                    }
                } else {
                    f
                }
            }
            Err(e) => {
                if config.pixel_format == PixelFormat::Nv12 {
                    return Err(e);
                }
                // P010 / 4:4:4 组合不被该 MFT 接受：回落到 4:2:0 NV12 再协商一次。
                final_config.pixel_format = PixelFormat::Nv12;
                final_config.hdr_transfer = HdrTransfer::Sdr;
                negotiate(&final_config)?
            }
        };
        final_config.pixel_format = input_format;
        if input_format != PixelFormat::P010 {
            final_config.hdr_transfer = HdrTransfer::Sdr;
        }

        // 类型协商完成后、进入 streaming 前绑定 GPU 转换器：按最终实际接受的格式创建
        // 对应类型的分配器（NV12/P010），确保不把 P010 表面喂给回落为 NV12 的 MFT。
        let gpu = texture
            .map(|t| {
                super::gpu::Converter::bind(t, &transform, &final_config)
                    .map_err(|e| os("D3D11 manager/processor", e))
            })
            .transpose()?;
        // 部分硬件 MFT 会在 SetOutputType/SetInputType 时重置 ICodecAPI，协商后幂等补设一次。
        if let Some(api) = &codec_api {
            apply_codec_api(api, config);
        }
        let info = unsafe { transform.GetOutputStreamInfo(0) }
            .map_err(|e| os("GetOutputStreamInfo", e))?;
        let output_provides_samples = info.dwFlags
            & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32
                | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32)
            != 0;

        let mut encoder = Self {
            gpu,
            activate: candidate.activate,
            transform,
            events,
            codec_api,
            kind: candidate.kind,
            name: candidate.name,
            config: final_config,
            input_format,
            sps_profile: None,
            sps_chroma_format: None,
            frame_duration: 10_000_000 / config.fps as i64,
            need_input: 0,
            output_provides_samples,
            output_buffer_size: info.cbSize.max(4 << 20),
            parameter_sets: None,
            hevc_parameter_sets: None,
            ready: VecDeque::new(),
            draining: false,
            pending_sei: Vec::new(),
            dynamic_hdr_enabled: false,
            hdr_target_peak_nits: 0,
            _runtime: runtime,
        };
        encoder.refresh_parameter_sets();

        unsafe {
            // 新激活的 MFT 不应先发 FLUSH：Windows 自带软件 H264 Encoder MFT
            // 在未进入 streaming 前收到 FLUSH 会返回 E_FAIL (0x80004005)。
            encoder
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(|e| os("BEGIN_STREAMING", e))?;
            encoder
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(|e| os("START_OF_STREAM", e))?;
        }
        Ok(encoder)
    }

    /// 从当前输出类型读取 SPS/PPS（H.264）或 VPS/SPS/PPS（HEVC）（`MF_MT_MPEG_SEQUENCE_HEADER`）。
    fn refresh_parameter_sets(&mut self) {
        let Ok(ty) = (unsafe { self.transform.GetOutputCurrentType(0) }) else {
            return;
        };
        let Ok(size) = (unsafe { ty.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) }) else {
            return;
        };
        let mut blob = vec![0u8; size as usize];
        if unsafe { ty.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None) }.is_err() {
            return;
        }
        if self.config.codec == VideoCodec::Hevc {
            let (mut vps, mut sps, mut pps) = (Vec::new(), None, None);
            for range in annexb::nal_units(&blob) {
                let nal = &blob[range];
                match annexb::hevc_nal_type(nal) {
                    Some(annexb::HEVC_NAL_VPS) => vps = nal.to_vec(),
                    Some(annexb::HEVC_NAL_SPS) => sps = Some(nal.to_vec()),
                    Some(annexb::HEVC_NAL_PPS) => pps = Some(nal.to_vec()),
                    _ => {}
                }
            }
            if let (Some(sps), Some(pps)) = (sps, pps) {
                self.hevc_parameter_sets = Some((vps, sps, pps));
            }
            return;
        }
        let (mut sps, mut pps) = (None, None);
        for range in annexb::nal_units(&blob) {
            let nal = &blob[range];
            match annexb::nal_type(nal) {
                Some(annexb::NAL_SPS) => sps = Some(nal.to_vec()),
                Some(annexb::NAL_PPS) => pps = Some(nal.to_vec()),
                _ => {}
            }
        }
        if let (Some(sps), Some(pps)) = (sps, pps) {
            // RD17：以编码器实际写进 SPS 的 profile / chroma_format_idc 为准，而不是我们请求的值。
            // 请求 4:4:4 却被 MFT 静默改成 4:2:0 时，这里能把真相对上游暴露出来。
            if let Some((profile, chroma)) = annexb::sps_facts(&sps) {
                // Phase 4：High10（110）+ 4:2:0 = 真 10 位；其余按原有 444/420 判定。
                let actual = if profile == 110 {
                    PixelFormat::P010
                } else if chroma == 3 {
                    PixelFormat::Yuv444
                } else {
                    PixelFormat::Nv12
                };
                self.input_format = actual;
                self.sps_profile = Some(profile);
                self.sps_chroma_format = Some(chroma);
            }
            self.parameter_sets = Some((sps, pps));
        }
    }

    fn make_input_sample(&self, nv12: &[u8], pts: i64) -> Result<IMFSample, EncodeError> {
        unsafe {
            let sample = MFCreateSample().map_err(|e| os("MFCreateSample", e))?;
            // 实测（MRD_ENC_TIMING=1）：这里约 1.0–1.8ms。尝试过复用缓冲池，只省 ~0.3ms，
            // 却要承担「MFT 还持有上一帧 sample 时被覆写」的静默花屏风险，不采用。
            let buffer = MFCreateMemoryBuffer(nv12.len() as u32)
                .map_err(|e| os("MFCreateMemoryBuffer", e))?;
            let mut ptr = std::ptr::null_mut();
            buffer
                .Lock(&mut ptr, None, None)
                .map_err(|e| os("buffer Lock", e))?;
            std::ptr::copy_nonoverlapping(nv12.as_ptr(), ptr, nv12.len());
            buffer.Unlock().map_err(|e| os("buffer Unlock", e))?;
            buffer
                .SetCurrentLength(nv12.len() as u32)
                .map_err(|e| os("SetCurrentLength", e))?;
            sample.AddBuffer(&buffer).map_err(|e| os("AddBuffer", e))?;
            sample
                .SetSampleTime(pts)
                .map_err(|e| os("SetSampleTime", e))?;
            sample
                .SetSampleDuration(self.frame_duration)
                .map_err(|e| os("SetSampleDuration", e))?;
            Ok(sample)
        }
    }

    /// 取一次输出。`Ok(None)` = 暂无更多输出（NEED_MORE_INPUT）。
    fn pull_output(&mut self) -> Result<Option<EncodedFrame>, EncodeError> {
        loop {
            let mut buffer = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                ..Default::default()
            };
            if !self.output_provides_samples {
                unsafe {
                    let sample = MFCreateSample().map_err(|e| os("MFCreateSample(out)", e))?;
                    let media = MFCreateMemoryBuffer(self.output_buffer_size)
                        .map_err(|e| os("MFCreateMemoryBuffer(out)", e))?;
                    sample
                        .AddBuffer(&media)
                        .map_err(|e| os("AddBuffer(out)", e))?;
                    buffer.pSample = std::mem::ManuallyDrop::new(Some(sample));
                }
            }
            let mut status = 0u32;
            let result = unsafe {
                self.transform
                    .ProcessOutput(0, std::slice::from_mut(&mut buffer), &mut status)
            };
            // 无论成败都要回收 MFT 填入的 sample / events，避免泄漏。
            let sample = unsafe { std::mem::ManuallyDrop::take(&mut buffer.pSample) };
            let _events = unsafe { std::mem::ManuallyDrop::take(&mut buffer.pEvents) };
            match result {
                Ok(()) => {
                    let Some(sample) = sample else {
                        return Ok(None);
                    };
                    return self.convert_sample(&sample).map(Some);
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => return Ok(None),
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    // 输出类型变化：重新协商后再取。
                    unsafe {
                        let ty = self
                            .transform
                            .GetOutputAvailableType(0, 0)
                            .map_err(|e| os("GetOutputAvailableType", e))?;
                        self.transform
                            .SetOutputType(0, &ty, 0)
                            .map_err(|e| os("SetOutputType(stream change)", e))?;
                    }
                    self.refresh_parameter_sets();
                    continue;
                }
                Err(e) => return Err(os("ProcessOutput", e)),
            }
        }
    }

    fn convert_sample(&mut self, sample: &IMFSample) -> Result<EncodedFrame, EncodeError> {
        unsafe {
            let buffer = sample
                .ConvertToContiguousBuffer()
                .map_err(|e| os("ConvertToContiguousBuffer", e))?;
            let mut ptr = std::ptr::null_mut();
            let mut len = 0u32;
            buffer
                .Lock(&mut ptr, None, Some(&mut len))
                .map_err(|e| os("output Lock", e))?;
            let mut data = std::slice::from_raw_parts(ptr, len as usize).to_vec();
            buffer.Unlock().map_err(|e| os("output Unlock", e))?;

            let pts = sample.GetSampleTime().unwrap_or(0);
            let keyframe = match self.config.codec {
                VideoCodec::H264 => {
                    let info = annexb::inspect(&data);
                    if info.slices == 0 {
                        return Err(EncodeError::BadStream("output contains no slice NAL"));
                    }
                    let kf = info.has_idr;
                    if kf && !(info.has_sps && info.has_pps) {
                        if let Some((sps, pps)) = &self.parameter_sets {
                            data = annexb::prepend_parameter_sets(sps, pps, &data);
                        } else {
                            return Err(EncodeError::BadStream(
                                "keyframe without SPS/PPS and no sequence header",
                            ));
                        }
                    }
                    kf
                }
                VideoCodec::Hevc => {
                    let info = annexb::inspect_hevc(&data);
                    if info.slices == 0 {
                        return Err(EncodeError::BadStream("HEVC output contains no slice NAL"));
                    }
                    let kf = info.has_idr;
                    if kf && !(info.has_sps && info.has_pps) {
                        if let Some((vps, sps, pps)) = &self.hevc_parameter_sets {
                            data = annexb::prepend_hevc_parameter_sets(vps, sps, pps, &data);
                        } else {
                            return Err(EncodeError::BadStream(
                                "HEVC keyframe without VPS/SPS/PPS and no sequence header",
                            ));
                        }
                    }
                    if kf {
                        if let Some(sei) = hdr10_sei_nal(&self.config) {
                            // 静态 HDR10 SEI 必须位于 VPS/SPS/PPS 之后、IDR slice 之前。
                            data = crate::hdr_meta::insert_hevc_prefix_sei(&data, &sei);
                        }
                    }
                    // Phase 2：插入本帧动态 HDR 元数据 SEI（参数集之后）。
                    for sei in self.pending_sei.drain(..) {
                        data = crate::hdr_meta::insert_hevc_prefix_sei(&data, &sei);
                    }
                    kf
                }
                VideoCodec::Av1 => {
                    return Err(EncodeError::BadStream("MF encoder does not support av1"))
                }
            };
            Ok(EncodedFrame {
                data,
                keyframe,
                pts_100ns: pts,
            })
        }
    }

    /// 处理异步事件；`wait` 为最长等待时间（用 NO_WAIT 轮询，绝不无限阻塞）。
    /// 一旦收到至少一帧输出，立即把当前已就绪的队列排空后返回，避免积压。
    fn pump_events(&mut self, wait: Duration) -> Result<(), EncodeError> {
        let Some(events) = self.events.clone() else {
            return Ok(());
        };
        let deadline = Instant::now() + wait;
        let mut got_output = false;
        loop {
            match unsafe { events.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
                Ok(event) => {
                    let kind = unsafe { event.GetType() }.map_err(|e| os("event type", e))?;
                    if kind == METransformNeedInput.0 as u32 {
                        self.need_input += 1;
                    } else if kind == METransformHaveOutput.0 as u32 {
                        if let Some(frame) = self.pull_output()? {
                            self.ready.push_back(frame);
                            got_output = true;
                        }
                    } else if kind == METransformDrainComplete.0 as u32 {
                        self.draining = false;
                    }
                }
                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                    if got_output || Instant::now() >= deadline {
                        return Ok(());
                    }
                    // 100µs 细粒度轮询：典型硬件编码 1.5–4ms 完成，本拍即取走不再干等下一拍。
                    std::thread::sleep(Duration::from_micros(100));
                }
                Err(e) => return Err(os("GetEvent", e)),
            }
        }
    }
}

fn apply_codec_api(api: &ICodecAPI, config: &EncoderConfig) {
    // 单项失败不致命（并非所有 MFT 都支持每个属性），尽量设置最优低延迟高画质参数。
    unsafe {
        let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &variant_bool(true));
        // 优先低延迟/峰值约束 VBR（允许拖动窗口突发 1.5× 码率不爆 QP），驱动不支持再回退 CBR。
        if api
            .SetValue(
                &CODECAPI_AVEncCommonRateControlMode,
                &variant_u32(eAVEncCommonRateControlMode_PeakConstrainedVBR.0 as u32),
            )
            .is_err()
            && api
                .SetValue(
                    &CODECAPI_AVEncCommonRateControlMode,
                    &variant_u32(eAVEncCommonRateControlMode_LowDelayVBR.0 as u32),
                )
                .is_err()
        {
            let _ = api.SetValue(
                &CODECAPI_AVEncCommonRateControlMode,
                &variant_u32(eAVEncCommonRateControlMode_CBR.0 as u32),
            );
        }
        // 提升质量/速度档位：避免原 0/25 最差档导致快速拖动窗口残差失真。
        let speed = if config.fps >= 144 {
            35u32
        } else if config.fps >= 90 {
            45u32
        } else if config.fps >= 60 {
            65u32
        } else {
            70u32
        };
        let _ = api.SetValue(&CODECAPI_AVEncCommonQualityVsSpeed, &variant_u32(speed));
        let _ = api.SetValue(
            &CODECAPI_AVEncCommonMeanBitRate,
            &variant_u32(config.bitrate_bps),
        );
        let max_br = max_bitrate_bps(config.bitrate_bps);
        let _ = api.SetValue(&CODECAPI_AVEncCommonMaxBitRate, &variant_u32(max_br));
        let vbv_bytes = vbv_buffer_bytes(config.bitrate_bps, config.fps);
        let _ = api.SetValue(&CODECAPI_AVEncCommonBufferSize, &variant_u32(vbv_bytes));
        if config.codec == VideoCodec::H264 {
            let _ = api.SetValue(&CODECAPI_AVEncH264CABACEnable, &variant_bool(true));
        }
        let max_qp = max_qp_for_bitrate(config.bitrate_bps);
        let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &variant_u32(max_qp));
        let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &variant_u32(config.gop));
        let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &variant_u32(0u32));
    }
}

fn max_bitrate_bps(bitrate_bps: u32) -> u32 {
    ((bitrate_bps as u64).saturating_mul(3) / 2).clamp(bitrate_bps as u64, 100_000_000) as u32
}

fn max_qp_for_bitrate(bitrate_bps: u32) -> u32 {
    if bitrate_bps >= 15_000_000 {
        34
    } else if bitrate_bps >= 8_000_000 {
        36
    } else {
        38
    }
}

fn variant_u32(v: u32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: std::mem::ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_UI4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { ulVal: v },
            }),
        },
    }
}

/// VBV（HRD/CPB）缓冲 ≈ 3 帧码量（64 KiB – 384 KiB），防止 Media Foundation
/// 硬件/软件编码器在 2K/4K 切换时吐出 500 KB+ 巨型关键帧堵死隧道。
///
/// H.264 的 `CODECAPI_AVEncCommonBufferSize` 单位是**字节**（MPEG 才是比特）。
fn vbv_buffer_bytes(bitrate_bps: u32, fps: u32) -> u32 {
    let bytes = (bitrate_bps as u64).saturating_mul(3) / (8 * fps.max(1) as u64);
    bytes.clamp(64 * 1024, 384 * 1024) as u32
}

fn variant_bool(v: bool) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: std::mem::ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_BOOL,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 {
                    boolVal: if v { VARIANT_TRUE } else { VARIANT_BOOL(0) },
                },
            }),
        },
    }
}

/// 由 FourCC 构造 `MFVideoFormat_*` 子类型 GUID（与 `MFVideoFormat_NV12` 等常量同构）。
///
/// windows crate 只导出了 4:2:0 / YUY2 一族，H.264 的 4:4:4 输入子类型 `I444` 需要自己拼：
/// GUID = FourCC(小端序) + `0000_0010_8000_00AA00389B71`。
fn media_fourcc(fourcc: &[u8; 4]) -> GUID {
    let mut d1 = [0u8; 4];
    d1.copy_from_slice(fourcc);
    d1.reverse();
    // `u128::from_le_bytes` 的大端渲染与 `GUID::from_u128` 的 `Data1` 小端布局正好对齐：
    // 例如 `MFVideoFormat_NV12` = `0x3231564E_0000_0010_8000_00AA00389B71`。
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&d1);
    raw[4..].copy_from_slice(&[
        0x00, 0x00, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
    ]);
    GUID::from_u128(u128::from_be_bytes(raw))
}

/// `MFSetAttributeSize` / `MFSetAttributeRatio` 在头文件里是内联函数，windows crate 不导出：高 32 位 = 宽/分子。
fn set_pair(ty: &IMFMediaType, key: &GUID, hi: u32, lo: u32) -> windows::core::Result<()> {
    unsafe { ty.SetUINT64(key, ((hi as u64) << 32) | lo as u64) }
}

fn set_common(ty: &IMFMediaType, config: &EncoderConfig) -> Result<(), EncodeError> {
    unsafe {
        set_pair(ty, &MF_MT_FRAME_SIZE, config.width, config.height)
            .map_err(|e| os("frame size", e))?;
        set_pair(ty, &MF_MT_FRAME_RATE, config.fps, 1).map_err(|e| os("frame rate", e))?;
        set_pair(ty, &MF_MT_PIXEL_ASPECT_RATIO, 1, 1).map_err(|e| os("pixel aspect", e))?;
        ty.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| os("interlace", e))?;
    }
    Ok(())
}

pub(crate) fn open_gpu(
    config: &EncoderConfig,
    texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
) -> Result<Box<dyn Encoder>, EncodeError> {
    config.validate()?;
    let mut errors = Vec::new();
    // 所有 4:4:4 / P010 / NV12 / BGRA 采集纹理都优先走原生硬件纹理直输（NVENC D3D11），
    // 不可用时再回退 MF 硬件 MFT；AMD 等无 NVENC 平台由 MF 承担。
    if config.preference != EncoderPreference::Software
        && std::env::var("MRD_DISABLE_NATIVE_ENC").as_deref() != Ok("1")
    {
        match super::native_enc::open_native_gpu(config, texture) {
            Ok(enc) => return Ok(enc),
            Err(e) => {
                if config.pixel_format == PixelFormat::Yuv444 {
                    return Err(EncodeError::NoEncoder(format!("D3D11 YUV444: {e}")));
                }
                errors.push(format!("native GPU: {e}"));
            }
        }
    } else if config.pixel_format == PixelFormat::Yuv444 {
        return Err(EncodeError::NoEncoder(
            "D3D11 YUV444: native encoder disabled".into(),
        ));
    }
    let _runtime = MfRuntime::init()?;
    let attrs = unsafe {
        (|| -> windows::core::Result<IMFAttributes> {
            let dxgi: windows::Win32::Graphics::Dxgi::IDXGIDevice = texture.GetDevice()?.cast()?;
            let luid = dxgi.GetAdapter()?.GetDesc()?.AdapterLuid;
            let mut attrs = None;
            MFCreateAttributes(&mut attrs, 1)?;
            let attrs = attrs.unwrap();
            attrs.SetUINT64(
                &MFT_ENUM_ADAPTER_LUID,
                ((luid.HighPart as u64) << 32) | luid.LowPart as u64,
            )?;
            Ok(attrs)
        })()
    }
    .map_err(|e| os("capture adapter", e))?;
    for c in enumerate_kind_for(
        config.codec,
        EncoderKind::Hardware,
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        Some(&attrs),
        if config.pixel_format == PixelFormat::P010 {
            MFVideoFormat_P010
        } else {
            MFVideoFormat_NV12
        },
    )? {
        match MfEncoder::open_with_surface(c, config, Some(texture)) {
            Ok(enc) => return Ok(Box::new(enc)),
            Err(e) => errors.push(e.to_string()),
        }
    }
    Err(EncodeError::NoEncoder(format!(
        "D3D11: {}",
        errors.join("; ")
    )))
}

impl Encoder for MfEncoder {
    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        Self::request_keyframe(self)
    }
    fn set_bitrate(&mut self, rate: u32) -> Result<(), EncodeError> {
        Self::set_bitrate(self, rate)
    }
    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        Self::flush(self)
    }
    fn kind(&self) -> EncoderKind {
        self.kind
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

    #[cfg(windows)]
    fn analyze_texture(
        &mut self,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Option<crate::hdr_meta::HistogramStats> {
        self.gpu.as_ref()?.analyze_texture(texture)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn pixel_format(&self) -> PixelFormat {
        self.input_format
    }

    fn sps_profile(&self) -> Option<u8> {
        self.sps_profile
    }

    fn sps_chroma_format(&self) -> Option<u32> {
        self.sps_chroma_format
    }

    fn encode(&mut self, nv12: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        let expected = self
            .input_format
            .frame_len(self.config.width, self.config.height);
        if nv12.len() != expected {
            return Err(EncodeError::InvalidConfig(format!(
                "{} buffer is {} bytes, expected {expected}",
                self.input_format.as_str(),
                nv12.len()
            )));
        }
        let sample = self.make_input_sample(nv12, pts_100ns)?;
        self.submit(sample)
    }

    fn encode_texture(
        &mut self,
        texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        pts: i64,
    ) -> Result<Vec<EncodedFrame>, EncodeError> {
        let sample = self
            .gpu
            .as_ref()
            .ok_or_else(|| EncodeError::Os("missing converter".into()))?
            .convert(texture, pts, self.frame_duration)
            .map_err(|e| os("VideoProcessorBlt", e))?;
        self.submit(sample)
    }
}

impl MfEncoder {
    fn submit(&mut self, sample: IMFSample) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.events.is_some() {
            let t_wait = Instant::now();
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.need_input == 0 {
                self.pump_events(Duration::from_millis(5))?;
                if Instant::now() > deadline {
                    return Err(EncodeError::Os("encoder never requested input (2s)".into()));
                }
            }
            let wait_ms = t_wait.elapsed().as_secs_f64() * 1000.0;
            let t_proc = Instant::now();
            unsafe { self.transform.ProcessInput(0, &sample, 0) }
                .map_err(|e| os("ProcessInput", e))?;
            let proc_ms = t_proc.elapsed().as_secs_f64() * 1000.0;
            self.need_input -= 1;
            // 短等 2–5ms 立即回收本帧编码输出：NVENC/QSV/AMF 典型耗时 1.5–4ms，
            // 消除旧 `Duration::ZERO` 导致每帧干等下一个采集周期（+16.7~33.3ms）的隐性延迟；
            // 超时则立即返回由下一拍继续回收，不拖垮高帧率吞吐。
            let poll_ms = (1000 / self.config.fps.max(1) / 3).clamp(2, 5) as u64;
            self.pump_events(Duration::from_millis(poll_ms))?;
            if std::env::var_os("MRD_ENC_TIMING").is_some() {
                eprintln!("[enc] wait_need_input={wait_ms:.2}ms process_input={proc_ms:.2}ms");
            }
        } else {
            unsafe { self.transform.ProcessInput(0, &sample, 0) }
                .map_err(|e| os("ProcessInput", e))?;
            while let Some(frame) = self.pull_output()? {
                self.ready.push_back(frame);
            }
        }
        Ok(self.ready.drain(..).collect())
    }

    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        match &self.codec_api {
            Some(api) => unsafe {
                api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &variant_u32(1u32))
                    .map_err(|e| os("force keyframe", e))
            },
            None => Err(EncodeError::Os("encoder has no ICodecAPI".into())),
        }
    }

    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), EncodeError> {
        if let Some(api) = &self.codec_api {
            // RD18：上限对齐 `EncoderConfig::validate` 的 100 Mbps（原 30 Mbps 会让 4K60/90
            // 的 ABR 在运行时永远降不到目标以上，等于静默削顶）。
            let clamped = bitrate_bps.clamp(500_000, 100_000_000);
            unsafe {
                api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &variant_u32(clamped))
                    .map_err(|e| EncodeError::Os(format!("MeanBitRate: {e}")))?;
                // VBV 与峰值码率/MaxQP 跟着码率一起走，否则 ABR 调整后缓冲与上限仍停在旧值。
                let _ = api.SetValue(
                    &CODECAPI_AVEncCommonBufferSize,
                    &variant_u32(vbv_buffer_bytes(clamped, self.config.fps)),
                );
                let _ = api.SetValue(
                    &CODECAPI_AVEncCommonMaxBitRate,
                    &variant_u32(max_bitrate_bps(clamped)),
                );
                let _ = api.SetValue(
                    &CODECAPI_AVEncVideoMaxQP,
                    &variant_u32(max_qp_for_bitrate(clamped)),
                );
            }
        } else {
            return Err(EncodeError::Os("ICodecAPI unavailable".into()));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self.transform.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
        }
        if self.events.is_some() {
            self.draining = true;
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.draining && Instant::now() < deadline {
                self.pump_events(Duration::from_millis(20))?;
            }
        } else {
            while let Some(frame) = self.pull_output()? {
                self.ready.push_back(frame);
            }
        }
        Ok(self.ready.drain(..).collect())
    }
}

impl Drop for MfEncoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            let _ = self.activate.ShutdownObject();
        }
    }
}

#[allow(dead_code)]
fn _guid_unused(_: GUID) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// High profile 4:2:0 SPS，取自本机 `mrd-probe record` 的真实码流（归一化为纯 NAL，去掉起始码）。
    const SPS_HIGH_420: &[u8] = &[
        0x67, 0x4D, 0x40, 0x1F, 0x95, 0xA0, 0x14, 0x01, 0x6E, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00,
        0x0F, 0xA0, 0x00, 0x03, 0xA9, 0x80, 0x3C, 0x70, 0xAA, 0x80,
    ];
    const SPS_420_BASELINE: &[u8] = &[
        0x67, 0x42, 0x00, 0x1E, 0x95, 0xA0, 0x14, 0x01, 0x6E, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00,
        0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C, 0x58, 0xB6, 0x58,
    ];

    #[test]
    fn sps_probe_reads_real_high_420() {
        let (profile, chroma) = annexb::sps_facts(SPS_HIGH_420).expect("SPS must parse");
        assert_eq!(profile, 0x4D, "High 4:2:2 profile_idc");
        assert_eq!(chroma, 1, "chroma_format_idc 1 = 4:2:0");
    }

    #[test]
    fn sps_probe_normalizes_emulation_prevention_bytes() {
        // 同一份 SPS 手工插入 0x03 防竞争字节后仍应解析出相同结果。
        let mut with_epb = SPS_HIGH_420.to_vec();
        with_epb.insert(12, 0x03);
        with_epb.insert(13, 0x03);
        assert_eq!(
            annexb::sps_facts(&with_epb),
            annexb::sps_facts(SPS_HIGH_420)
        );
    }

    #[test]
    fn sps_probe_reads_baseline_420() {
        let (profile, chroma) = annexb::sps_facts(SPS_420_BASELINE).expect("SPS must parse");
        assert_eq!(profile, 0x42, "Baseline");
        assert_eq!(chroma, 1, "chroma_format_idc 1 = 4:2:0");
    }

    #[test]
    fn sps_probe_rejects_truncated_and_garbage() {
        assert!(annexb::sps_facts(&[]).is_none());
        assert!(annexb::sps_facts(&[0x67, 0x64]).is_none());
        // 全零：Exp-Golomb 前导零无终结位 → 必须放弃而不是死循环。
        assert!(annexb::sps_facts(&[0x67, 0x64, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn fourcc_guid_matches_known_media_types() {
        // `MFVideoFormat_NV12` = FourCC("NV12") + 0000-0010-8000-00AA00389B71。
        assert_eq!(media_fourcc(b"NV12"), MFVideoFormat_NV12);
        assert_eq!(media_fourcc(b"H264"), MFVideoFormat_H264);
        assert_ne!(media_fourcc(b"I444"), MFVideoFormat_NV12);
    }

    #[test]
    fn vbv_buffer_bytes_caps_burst_for_low_latency_tunnel() {
        // 3 帧码量，钳制在 64 KiB – 384 KiB：
        // 16 Mbps @ 60fps -> 100_000 B；32 Mbps @ 60fps -> 200_000 B；100 Mbps @ 30fps -> 384 KiB
        assert_eq!(vbv_buffer_bytes(16_000_000, 60), 100_000);
        assert_eq!(vbv_buffer_bytes(32_000_000, 60), 200_000);
        assert_eq!(vbv_buffer_bytes(100_000_000, 30), 384 * 1024);
        // 低码率下限保护 64 KiB
        assert_eq!(vbv_buffer_bytes(1_000_000, 60), 64 * 1024);
    }
}
