//! 采集 / 编码的平台无关抽象与像素转换。
//!
//! 平台实现（Windows DXGI + Media Foundation）在 `win` 模块；这里的类型与转换
//! 可以在任何平台上单测。

use std::fmt;

/// 一个可采集的显示器。
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayInfo {
    /// 稳定的枚举序号（adapter 序号 × 100 + output 序号 的扁平化索引，对用户即“显示器 N”）。
    pub index: u32,
    pub adapter_index: u32,
    pub output_index: u32,
    pub name: String,
    pub adapter_name: String,
    /// 物理像素尺寸（已按旋转后的朝向）。
    pub width: u32,
    pub height: u32,
    /// 桌面坐标原点（虚拟桌面内）。
    pub x: i32,
    pub y: i32,
    /// 旋转角度：0 / 90 / 180 / 270。
    pub rotation: u32,
    /// 100 = 100%。
    pub dpi_scale_percent: u32,
    pub primary: bool,
    /// Phase 4：本显示器的 HDR 能力（`IDXGIOutput6::GetDesc1` 探测结果；
    /// 非 Windows 或探测失败时恒为 SDR）。
    pub hdr: HdrDisplayInfo,
}

/// Phase 4：单台显示器的 HDR 探测信息（平台无关，可单测）。
///
/// 来自 `IDXGIOutput6::GetDesc1` 的 `ColorSpace` / `BitsPerColor` /
/// `MinLuminance` / `MaxLuminance` / `MaxFullFrameLuminance`。`is_hdr`
/// 判定纯函数化，便于在无 HDR 设备的机器上单测全部路径。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HdrDisplayInfo {
    pub is_hdr: bool,
    /// 是否为 HLG（`DXGI_COLOR_SPACE_*_GHLG_*`）；否则 HDR 为 PQ/HDR10。
    pub is_hlg: bool,
    /// 每通道位深（8/10）；探测失败时回退到 8。
    pub bits_per_color: u32,
    /// DXGI_COLOR_SPACE_TYPE 原始枚举值（0 = RGB_FULL_G22_NONE_P709）。
    pub color_space: i32,
    pub min_luminance: f32,
    pub max_luminance: f32,
    pub max_full_frame_luminance: f32,
    /// Windows 高级颜色（HDR 或 ACM）是否由显示配置宣布支持/启用。
    pub advanced_color_supported: bool,
    pub advanced_color: bool,
    pub wide_color_enforced: bool,
    /// 系统 SDR 白电平（nits，由 DisplayConfig SDRWhiteLevel*80/1000 得到）。
    pub sdr_white_nits: f32,
}

impl Default for HdrDisplayInfo {
    fn default() -> Self {
        Self::sdr()
    }
}

impl HdrDisplayInfo {
    pub const fn sdr() -> Self {
        Self {
            is_hdr: false,
            is_hlg: false,
            bits_per_color: 8,
            color_space: 0,
            min_luminance: 0.0,
            max_luminance: 0.0,
            max_full_frame_luminance: 0.0,
            advanced_color_supported: false,
            advanced_color: false,
            wide_color_enforced: false,
            sdr_white_nits: 80.0,
        }
    }

    /// 判断一台显示器是否处于 HDR 模式：严格以 DXGI 色彩空间为准。
    ///
    /// `DXGI_COLOR_SPACE_*_G2084_*`（12/13/14/16）是 PQ/HDR10，
    /// `*_GHLG_*`（18/19）是 HLG；10 位面板/高亮度本身不等于 HDR，
    /// 不能用 `bits >= 10 && max_luminance > 100` 猜测（SDR 10bit 屏会被误判）。
    pub fn from_dxgi(color_space: i32, bits_per_color: u32, max_luminance: f32) -> Self {
        let is_pq = matches!(color_space, 12 | 13 | 14 | 16);
        let is_hlg = matches!(color_space, 18 | 19);
        Self {
            is_hdr: is_pq || is_hlg,
            is_hlg,
            bits_per_color: if bits_per_color == 0 {
                8
            } else {
                bits_per_color
            },
            color_space,
            min_luminance: 0.0,
            max_luminance,
            max_full_frame_luminance: 0.0,
            advanced_color_supported: is_pq || is_hlg,
            advanced_color: is_pq || is_hlg,
            wide_color_enforced: false,
            sdr_white_nits: 80.0,
        }
    }

    /// 合并 DisplayConfig 查询结果（仅交互式 Windows 可得；失败时保持未设置）。
    pub fn with_advanced_color(
        mut self,
        supported: bool,
        enabled: bool,
        wide_color_enforced: bool,
        sdr_white_nits: Option<f32>,
    ) -> Self {
        self.advanced_color_supported = supported;
        self.advanced_color = enabled;
        self.wide_color_enforced = wide_color_enforced;
        if let Some(nits) = sdr_white_nits {
            if nits.is_finite() && nits > 0.0 {
                self.sdr_white_nits = nits.clamp(80.0, 1000.0);
            }
        }
        self
    }

    pub fn effective_peak_nits(&self) -> f32 {
        if self.max_luminance > 1.0 {
            self.max_luminance.clamp(80.0, 10_000.0)
        } else {
            1000.0
        }
    }
}

/// 采集错误。`code()` 给上层（工具响应 / 日志）稳定、可行动的错误码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// 没有这个显示器序号。
    NoSuchDisplay(u32),
    /// Duplication 被系统收回（分辨率变化、热插拔、全屏独占、锁屏切换桌面）。可重建后继续。
    AccessLost,
    /// 当前输入桌面不可采集：锁屏 / UAC 安全桌面 / 无交互会话。
    SecureDesktop(String),
    /// 本进程不在交互式用户会话（例如 Session 0 服务）。
    NotInteractiveSession,
    /// 该显示器已被其他进程独占 Duplication（每个输出的并发上限有限）。
    Busy(String),
    /// 平台不支持。
    Unsupported(&'static str),
    Os(String),
}

impl CaptureError {
    pub fn code(&self) -> &'static str {
        match self {
            CaptureError::NoSuchDisplay(_) => "no_such_display",
            CaptureError::AccessLost => "capture_access_lost",
            CaptureError::SecureDesktop(_) => "secure_desktop",
            CaptureError::NotInteractiveSession => "not_interactive_session",
            CaptureError::Busy(_) => "capture_busy",
            CaptureError::Unsupported(_) => "unsupported_platform",
            CaptureError::Os(_) => "capture_os_error",
        }
    }

    /// 重建 Capturer 后是否值得重试（不是永久性错误）。
    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            CaptureError::AccessLost | CaptureError::SecureDesktop(_) | CaptureError::Busy(_)
        )
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureError::NoSuchDisplay(i) => write!(f, "display {i} does not exist"),
            CaptureError::AccessLost => write!(f, "desktop duplication access lost"),
            CaptureError::SecureDesktop(d) => write!(
                f,
                "cannot capture the current desktop (lock screen / UAC / secure desktop): {d}"
            ),
            CaptureError::NotInteractiveSession => {
                write!(f, "process is not running in an interactive user session")
            }
            CaptureError::Busy(d) => write!(f, "display is busy: {d}"),
            CaptureError::Unsupported(w) => write!(f, "unsupported: {w}"),
            CaptureError::Os(m) => write!(f, "os error: {m}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// 一次 `next_frame` 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStatus {
    /// 画面有更新，rame() 已刷新。
    Fresh,
    /// 超时内画面没有变化，rame() 仍是上一帧。
    Unchanged,
}

/// 采集源相对上一帧的脏矩形（像素坐标，右/下开区间）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DirtyRect {
    pub fn full(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// 被控端光标形状与显隐变更事件（供本地硬件光标协议同步）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShapeUpdate {
    pub visible: bool,
    pub shape_hash: u64,
    pub width: u32,
    pub height: u32,
    pub hotspot_x: i32,
    pub hotspot_y: i32,
    /// 仅当形状哈希变化且非空时携带标准 RGBA8 像素（width × height × 4）。
    pub rgba: Option<Vec<u8>>,
}

/// 屏幕画面来源抽象（DXGI Duplication 实现它；测试用假实现）。
pub trait FrameSource: Send {
    #[cfg(windows)]
    fn gpu_mode(&mut self, _enabled: bool) -> Result<(), CaptureError> {
        Ok(())
    }
    #[cfg(windows)]
    fn texture(
        &self,
    ) -> Option<std::sync::Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>> {
        None
    }
    /// 当前 GPU 采集纹理是否本身为 HDR 源（scRGB FP16 或 10 位 R10G10B10A2）。
    ///
    /// GPU 直通模式下采集端不把像素拷回 CPU，`BgraFrame::scrgb` / `frame10()` 均为空，
    /// 流水线必须通过该标记识别 HDR 源，才能保留协商好的 P010/HDR 透传路径。
    fn texture_is_hdr(&self) -> bool {
        false
    }
    /// 启用客户端本地硬件光标时，采集端跳过把光标烘烤进视频帧（同步消除 GPU Map 停顿）。
    fn set_hide_video_cursor(&mut self, _hide: bool) {}
    /// 取出最近一次尚未发送的光标形状/显隐更新。
    fn take_cursor_shape(&mut self) -> Option<CursorShapeUpdate> {
        None
    }
    fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError>;
    /// 最近一次成功采集的画面。
    fn frame(&self) -> &BgraFrame;
    /// Phase 4：最近一次成功采集的 10 位画面（仅 HDR 显示器的 `R10G10B10A2`
    /// 采集填充）；SDR 来源默认返回 `None`，流水线据此走 8 位路径。
    fn frame10(&self) -> Option<&Rgba10Frame> {
        None
    }
    fn has_frame(&self) -> bool;
    /// 最近一次成功采集相对上一帧发生变化的像素包围盒。
    ///
    /// 默认 `None` 表示来源未提供脏区域，调用方按整帧处理；WGC 等支持 GPU
    /// 变化检测的来源在 CPU 回读路径下返回该矩形，供流水线增量转换复用缓存。
    fn dirty_rect(&self) -> Option<DirtyRect> {
        None
    }
}

/// 一帧 BGRA8 画面（紧凑排列，stride = width × 4）。
///
/// HDR 桌面同时附带 `scrgb`（FP16 scRGB 线性光）与显示器 HDR 属性；SDR 画面两者默认为空/SDR。
#[derive(Debug, Clone)]
pub struct BgraFrame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub scrgb: Option<ScRgbFrame>,
    pub hdr: HdrDisplayInfo,
    /// 首帧等待期由 GDI 抓取的 8 位兜底帧；不代表显示器真实 SDR，不得据此永久降级已协商的 HDR/P010。
    pub gdi_fallback: bool,
}

/// 一帧 scRGB FP16 线性光（RGBA 半精度，16 位小端，stride = width × 8）。
/// R/G/B 为线性 Rec.709 原色，1.0 = 80 nits；Alpha 忽略。
#[derive(Debug, Clone, PartialEq)]
pub struct ScRgbFrame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u16>,
}

impl ScRgbFrame {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            data: vec![0; width as usize * height as usize * 4],
        }
    }
    pub fn unpack_rgba16f(&mut self, bytes: &[u8]) -> bool {
        let expected = self.width as usize * self.height as usize * 8;
        if bytes.len() < expected {
            return false;
        }
        for (i, px) in bytes[..expected].as_chunks::<2>().0.iter().enumerate() {
            self.data[i] = u16::from_le_bytes(*px);
        }
        true
    }
}

impl BgraFrame {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            data: vec![0; width as usize * height as usize * 4],
            scrgb: None,
            hdr: HdrDisplayInfo::sdr(),
            gdi_fallback: false,
        }
    }
    pub fn with_hdr(mut self, hdr: HdrDisplayInfo) -> Self {
        self.hdr = hdr;
        self
    }
    pub fn stride(&self) -> usize {
        self.width as usize * 4
    }
}

/// 10 位 P010 流的传输函数（HDR 透传时为 PQ/HDR10 或 HLG；SDR 回退时忽略）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HdrTransfer {
    #[default]
    Sdr,
    Pq,
    Hlg,
}

impl HdrTransfer {
    pub fn code(self) -> u32 {
        match self {
            Self::Sdr => 0,
            Self::Pq => 1,
            Self::Hlg => 2,
        }
    }
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Pq,
            2 => Self::Hlg,
            _ => Self::Sdr,
        }
    }
    /// 流配置/握手回报使用的色彩空间标签（矩阵 + 传递函数）。
    pub fn color_space_label(self) -> &'static str {
        match self {
            Self::Sdr => "bt709-sdr",
            Self::Pq => "bt2020-pq",
            Self::Hlg => "bt2020-hlg",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sdr => "sdr",
            Self::Pq => "smpte2084",
            Self::Hlg => "arib-std-b67",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sdr" | "" => Some(Self::Sdr),
            "pq" | "hdr10" | "smpte2084" | "g2084" => Some(Self::Pq),
            "hlg" | "arib-std-b67" | "ghlg" => Some(Self::Hlg),
            _ => None,
        }
    }
    /// 是否允许搭配 P010 透传（Sdr 不应搭配 P010）。
    pub fn is_hdr(self) -> bool {
        !matches!(self, Self::Sdr)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderKind {
    /// 硬件 MFT（NVENC / QSV / AMF 等），异步事件模型。
    Hardware,
    /// 系统自带软件 H.264 MFT。
    Software,
}

impl EncoderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EncoderKind::Hardware => "hardware",
            EncoderKind::Software => "software",
        }
    }
}

/// 编码器偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderPreference {
    /// 先硬件，失败回落软件（默认）。
    Auto,
    Hardware,
    Software,
}

impl EncoderPreference {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "hw" | "hardware" => Some(Self::Hardware),
            "sw" | "software" => Some(Self::Software),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Hardware => "hardware",
            Self::Software => "software",
        }
    }
}

/// 视频编码格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoCodec {
    /// H.264 / AVC（必选兼容底线）。
    #[default]
    H264,
    /// H.265 / HEVC（Phase 5：仅在双端硬编硬解 + 样帧实测通过后启用）。
    Hevc,
    /// AV1（Phase 2：低开销 OBU 码流，10 位 Main 仅双端实测通过后启用）。
    Av1,
}

impl VideoCodec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::H264 => "H.264",
            Self::Hevc => "HEVC",
            Self::Av1 => "AV1",
        }
    }

    pub fn code(self) -> u32 {
        match self {
            Self::H264 => 0,
            Self::Hevc => 1,
            Self::Av1 => 2,
        }
    }

    /// 由原子编码码值还原编码格式（越界值按兼容底线 H.264 处理）。
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Hevc,
            2 => Self::Av1,
            _ => Self::H264,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" | "avc1" => Some(Self::H264),
            "hevc" | "h265" | "hvc1" | "hev1" => Some(Self::Hevc),
            "av1" | "av01" => Some(Self::Av1),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EncoderConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
    /// 关键帧间隔（帧数）。
    pub gop: u32,
    pub preference: EncoderPreference,
    /// RD17：目标像素格式。`Yuv444` 只在「清晰文字」模式请求，编码器不支持时由流水线回落。
    pub pixel_format: PixelFormat,
    /// Phase 5：目标视频编码格式（默认 H.264）。
    pub codec: VideoCodec,
    /// P010 透传时的 HDR 传输函数（PQ/HLG）；NV12 时必须为 Sdr。
    pub hdr_transfer: HdrTransfer,
    /// 源显示器 SDR 白电平（nits），用于色调映射保持 SDR 桌面白点。
    pub sdr_white_nits: f32,
    /// 目标/源峰值亮度（nits），用于色调映射高光压缩。
    pub max_display_nits: f32,
}

impl EncoderConfig {
    /// 校验并规整：H.264 要求偶数宽高。
    pub fn validate(&self) -> Result<(), EncodeError> {
        if self.pixel_format == PixelFormat::P010
            && !matches!(self.codec, VideoCodec::Hevc | VideoCodec::Av1)
        {
            return Err(EncodeError::InvalidConfig(
                "p010/hdr requires hevc or av1".into(),
            ));
        }
        if self.width < 64 || self.height < 64 || self.width > 7680 || self.height > 4320 {
            return Err(EncodeError::InvalidConfig(format!(
                "resolution {}x{} out of range (64..7680 x 64..4320)",
                self.width, self.height
            )));
        }
        if !self.width.is_multiple_of(2) || !self.height.is_multiple_of(2) {
            return Err(EncodeError::InvalidConfig(
                "width and height must be even".into(),
            ));
        }
        if !(1..=144).contains(&self.fps) {
            return Err(EncodeError::InvalidConfig("fps must be 1..=144".into()));
        }
        if !(100_000..=100_000_000).contains(&self.bitrate_bps) {
            return Err(EncodeError::InvalidConfig(
                "bitrate must be 100 kbps..100 Mbps".into(),
            ));
        }
        if self.gop == 0 {
            return Err(EncodeError::InvalidConfig("gop must be >= 1".into()));
        }
        Ok(())
    }
}

/// Phase D：单个编码器候选的启动探测结果（启动枚举 ≠ 会话实测通过）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderProbeCandidate {
    pub name: String,
    pub codec: String,
    pub kind: EncoderKind,
    /// `true` 仅表示系统 API / GStreamer 注册了该元件，不代表本次会话真编码已通过。
    pub startup_detected: bool,
}

/// Phase D：把「启动探测 / 会话实测 / 缺失说明 / 回退原因」显式拆分，不伪造软编。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderProbeReport {
    pub platform: &'static str,
    pub startup_candidates: Vec<EncoderProbeCandidate>,
    /// 本次会话是否已经通过真实首帧编码验证（启动探测阶段恒为 `None`）。
    pub session_verified: Option<bool>,
    /// 系统缺少可用编码器时的明确安装指引（绝不静默伪造软编）。
    pub missing_hint: Option<String>,
    /// 从硬件或高级编码回退到 H.264 4:2:0 时的显式原因。
    pub fallback_reason: Option<String>,
}

impl EncoderProbeReport {
    /// Linux 缺少全部 GStreamer H.264 编码器时的统一可行动提示（平台无关，便于跨平台单测）。
    pub fn linux_missing_h264_hint() -> String {
        "no system GStreamer H.264 encoder found (software fallback is not fabricated); \
         install gstreamer1.0-vaapi / gstreamer1.0-plugins-bad (Debian/Ubuntu), \
         gstreamer1-vaapi / gstreamer1-plugins-bad-free (Fedora/RHEL), or \
         gst-plugins-bad / gstreamer-vaapi (Arch)"
            .into()
    }

    pub fn from_startup_candidates(
        platform: &'static str,
        startup_candidates: Vec<EncoderProbeCandidate>,
    ) -> Self {
        let missing_hint = if startup_candidates.is_empty() {
            Some(if platform == "linux" {
                Self::linux_missing_h264_hint()
            } else {
                format!("no system H.264 encoder detected on {platform}")
            })
        } else {
            None
        };
        Self {
            platform,
            startup_candidates,
            session_verified: None,
            missing_hint,
            fallback_reason: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    InvalidConfig(String),
    /// 找不到满足偏好的 H.264 编码器。
    NoEncoder(String),
    Os(String),
    /// 编码器输出了无法识别的码流。
    BadStream(&'static str),
}

impl EncodeError {
    pub fn code(&self) -> &'static str {
        match self {
            EncodeError::InvalidConfig(_) => "invalid_encoder_config",
            EncodeError::NoEncoder(_) => "no_encoder",
            EncodeError::Os(_) => "encoder_os_error",
            EncodeError::BadStream(_) => "encoder_bad_stream",
        }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::InvalidConfig(m) => write!(f, "invalid encoder config: {m}"),
            EncodeError::NoEncoder(m) => write!(f, "no video encoder available: {m}"),
            EncodeError::Os(m) => write!(f, "encoder os error: {m}"),
            EncodeError::BadStream(m) => write!(f, "encoder produced a bad stream: {m}"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// 编码后的一帧（Annex-B）。
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub keyframe: bool,
    /// 100ns 单位的展示时间戳。
    pub pts_100ns: i64,
}

/// 输入像素格式。
///
/// - `Nv12`：8bit 4:2:0（默认，硬件编码器与浏览器硬解覆盖最广）；
/// - `Yuv444`：8bit 真 4:4:4 平面格式 `Y | U | V`（清晰文字模式，`High 4:4:4 Predictive`，
///   浏览器侧 `avc1.f40033`）。色度不再被 2×2 下采样，细笔画文字不再出现彩色边缘；
/// - `P010`：Phase 4 HDR10 透传的 10 位 4:2:0 平面格式（`Y(10bit) | UV(10bit)`，
///   每采样 16 位容器、`High 10`，浏览器侧 `avc1.6e0033`）。仅在 Host 探测到
///   HDR 显示器且 Viewer 声明能解 10 位时协商启用；编码器不支持时回落 `Nv12`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Nv12,
    Yuv444,
    P010,
}

impl PixelFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            PixelFormat::Nv12 => "nv12",
            PixelFormat::Yuv444 => "yuv444",
            PixelFormat::P010 => "p010",
        }
    }

    /// `DynamicStreamControls` 里以 `AtomicU32` 携带（跨线程共享）。
    pub fn code(self) -> u32 {
        match self {
            PixelFormat::Nv12 => 0,
            PixelFormat::Yuv444 => 1,
            // Phase 4 新增：旧端只认 0/1，收到未知码回落 0(Nv12)，向后兼容。
            PixelFormat::P010 => 2,
        }
    }

    pub fn from_code(code: u32) -> Self {
        match code {
            1 => PixelFormat::Yuv444,
            2 => PixelFormat::P010,
            _ => PixelFormat::Nv12,
        }
    }

    /// 一帧的字节数（宽高已保证为偶数）。
    pub fn frame_len(self, width: u32, height: u32) -> usize {
        let px = width as usize * height as usize;
        match self {
            PixelFormat::Nv12 => px * 3 / 2,
            PixelFormat::Yuv444 => px * 3,
            // P010：每采样 2 字节，Y 平面 w*h*2，UV 平面 (w/2)*(h/2)*2*2。
            PixelFormat::P010 => px * 3,
        }
    }

    /// 是否 10 位格式（Phase 4 HDR 透传才为真）。
    pub fn is_10bit(self) -> bool {
        matches!(self, PixelFormat::P010)
    }

    /// 从字符串解析（`UpdateStreamConfig.pixel_format` / 协商字段共用）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nv12" | "420" | "yuv420" => Some(PixelFormat::Nv12),
            "yuv444" | "444" | "i444" => Some(PixelFormat::Yuv444),
            "p010" | "10bit" | "hdr10" => Some(PixelFormat::P010),
            _ => None,
        }
    }
}

/// Phase 4：10 位 RGBA 无符号帧（`R10G10B10A2` 打包后在 CPU 侧按每分量 16 位容器展开）。
///
/// DXGI 采集的 `R10G10B10A2_UNORM` 纹理是每像素 4 字节（R 在低 10 位…A 在高 2 位）。
/// `copy_to_cpu` 把它逐像素解包到这里（每分量存 `u16`、数值 0..=1023），再按
/// 目标决定走 HDR10 透传（→P010）还是色调映射到 SDR（→NV12）。
/// SDR 显示器全程走原有 `BgraFrame` 路径，不经过本类型。
#[derive(Debug, Clone)]
pub struct Rgba10Frame {
    pub width: u32,
    pub height: u32,
    /// 元素数 = width*height*4（R,G,B,A 交错，数值 0..=1023）。
    pub data10: Vec<u16>,
}

impl Rgba10Frame {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            data10: vec![0; width as usize * height as usize * 4],
        }
    }

    /// 把一帧 `R10G10B10A2_UNORM` 的原始字节（`width*height*4`，行距紧密排列，
    /// 已由采集层按 `RowPitch` 压紧）解包为 10 位分量。
    /// 返回 `false` 表示字节数不足（不做部分写入）。
    pub fn unpack_r10g10b10a2(&mut self, bytes: &[u8]) -> bool {
        let px = self.width as usize * self.height as usize;
        if bytes.len() < px * 4 {
            return false;
        }
        for (i, chunk) in bytes[..px * 4].as_chunks::<4>().0.iter().enumerate() {
            let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            // R10G10B10A2_UNORM：R=[9:0] G=[19:10] B=[29:20] A=[31:30]。
            self.data10[i * 4] = (v & 0x3FF) as u16;
            self.data10[i * 4 + 1] = ((v >> 10) & 0x3FF) as u16;
            self.data10[i * 4 + 2] = ((v >> 20) & 0x3FF) as u16;
            self.data10[i * 4 + 3] = ((v >> 30) & 0x3) as u16 * 341;
        }
        true
    }
}

/// 编码器抽象。RD1 只有 Media Foundation 实现；后续（OpenH264 / VA-API）实现同一 trait。
pub trait Encoder: Send {
    #[cfg(windows)]
    fn encode_texture(
        &mut self,
        _texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        _pts: i64,
    ) -> Result<Vec<EncodedFrame>, EncodeError> {
        Err(EncodeError::InvalidConfig(
            "texture input unavailable".into(),
        ))
    }
    fn kind(&self) -> EncoderKind;
    fn name(&self) -> &str;
    /// 本编码器接受的输入像素格式（流水线据此做转换，不做静默错配）。
    fn pixel_format(&self) -> PixelFormat {
        PixelFormat::Nv12
    }
    /// RD17：编码器真正写进 SPS 的 `profile_idc`（`None` = 暂未知或该后端不解析）。
    fn sps_profile(&self) -> Option<u8> {
        None
    }
    /// RD17：编码器真正写进 SPS 的 `chroma_format_idc`（1 = 4:2:0，3 = 4:4:4）。
    fn sps_chroma_format(&self) -> Option<u32> {
        None
    }
    /// 送入一帧（长度 = `pixel_format().frame_len(w, h)`），返回此刻已经可取的
    /// 0..n 个输出（异步硬件编码器可能晚一帧）。
    fn encode(&mut self, frame: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError>;
    /// 请求下一帧为关键帧（丢包恢复）。
    fn request_keyframe(&mut self) -> Result<(), EncodeError>;
    /// 只有驱动接受主码率时返回成功；不支持热更新时由流水线限频重建。
    fn set_bitrate(&mut self, _bitrate_bps: u32) -> Result<(), EncodeError> {
        Err(EncodeError::InvalidConfig(
            "bitrate update requires restart".into(),
        ))
    }
    /// 排空编码器内部缓冲。
    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError>;
    /// Phase 2：配置动态 HDR 元数据注入（按客户端峰值亮度目标裁剪）。
    fn configure_dynamic_hdr(&mut self, _enabled: bool, _target_peak_nits: u32) {}
    /// Phase 2：把一条 HEVC 前缀 SEI NAL 插入下一帧码流（用于每帧动态 HDR 元数据）。
    fn push_sei(&mut self, _sei_nal: Vec<u8>) {}
    /// Phase 2：分析当前 D3D11 纹理的亮度直方图（GPU 渲染路径，不额外读回整帧）。
    #[cfg(windows)]
    fn analyze_texture(
        &mut self,
        _texture: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
    ) -> Option<crate::hdr_meta::HistogramStats> {
        None
    }
}

/// 在 `max_w × max_h` 内保持宽高比缩放，结果宽高取偶数且不放大。
pub fn fit_even(src_w: u32, src_h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    if src_w == 0 || src_h == 0 {
        return (0, 0);
    }
    let scale = f64::min(
        1.0,
        f64::min(max_w as f64 / src_w as f64, max_h as f64 / src_h as f64),
    );
    let even = |v: f64| ((v.round() as u32).max(2)) & !1;
    (even(src_w as f64 * scale), even(src_h as f64 * scale))
}

/// BGRA → NV12（BT.601 limited range），带最近邻缩放。
///
/// 色度用对应 2×2 目标像素的源采样平均。输出缓冲会被调整到
/// `dst_w × dst_h × 3 / 2`。`dst_w`/`dst_h` 必须为偶数。
///
/// RD18：**按行分带并行**（`std::thread::scope`，默认线程数 = 逻辑核数的一半，上限 8）。
/// 逐像素标量 + 单线程时 4K 一帧要十几毫秒，120fps 的帧预算只有 8.33ms，
/// 转换就是第一个硬瓶颈。分带后各线程写互不重叠的行区间，结果与串行**逐字节一致**
/// （`bgra_to_nv12_serial` 保留为对照实现，基准测试会同时报告两者）。
pub fn bgra_to_nv12(src: &BgraFrame, dst_w: u32, dst_h: u32, out: &mut Vec<u8>) {
    // 小画面并行不划算：720p 实测并行中位数 5.37ms、串行 1.10ms（每帧 spawn 线程 +
    // 唤醒核心的开销压过收益）；1080p 起并行才稳定更快（0.62ms vs 1.69ms）。
    let pixels = dst_w as usize * dst_h as usize;
    let threads = if pixels >= PARALLEL_MIN_PIXELS {
        default_convert_threads()
    } else {
        1
    };
    bgra_to_nv12_with_threads(src, dst_w, dst_h, out, threads);
}

/// 触发并行转换的最小像素数（1080p = 2,073,600 走并行；720p = 921,600 走串行）。
pub const PARALLEL_MIN_PIXELS: usize = 1_500_000;

/// 串行对照实现（基准测试与逐字节一致性校验用）。
pub fn bgra_to_nv12_serial(src: &BgraFrame, dst_w: u32, dst_h: u32, out: &mut Vec<u8>) {
    bgra_to_nv12_with_threads(src, dst_w, dst_h, out, 1);
}

/// 默认转换线程数：逻辑核数的一半（转换线程与采集/编码线程抢核），上限 8、下限 1。
pub fn default_convert_threads() -> usize {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    (logical / 2).clamp(1, 8)
}

/// 显式指定线程数的转换入口（基准测试用；`threads = 1` 即串行）。
pub fn bgra_to_nv12_threads(
    src: &BgraFrame,
    dst_w: u32,
    dst_h: u32,
    out: &mut Vec<u8>,
    threads: usize,
) {
    bgra_to_nv12_with_threads(src, dst_w, dst_h, out, threads.max(1));
}

/// 每个 band 的行数：取偶数（Y 一行对应 UV 半行），保证两个平面的分带边界对齐。
fn band_rows(dst_h: usize, threads: usize) -> usize {
    let per = dst_h.div_ceil(threads.max(1)).max(2);
    per + (per % 2)
}

fn bgra_to_nv12_with_threads(
    src: &BgraFrame,
    dst_w: u32,
    dst_h: u32,
    out: &mut Vec<u8>,
    threads: usize,
) {
    assert!(dst_w.is_multiple_of(2) && dst_h.is_multiple_of(2) && dst_w > 0 && dst_h > 0);
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    let (sw, sh) = (src.width as usize, src.height as usize);
    out.resize(dw * dh * 3 / 2, 0);
    if sw == 0 || sh == 0 || src.data.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    // 不缩放时不需要 x_map 间接寻址，直接按 4 字节步进读——这条路径可被编译器向量化。
    let direct = sw == dw;
    let x_map: Vec<usize> = if direct {
        Vec::new()
    } else {
        (0..dw).map(|x| (x * sw / dw).min(sw - 1) * 4).collect()
    };
    let stride = sw * 4;
    // 双线性 X 权重表（预计算一次，行内零除法）：(x0, x1, wx256)。
    let x_bilinear: Vec<(u32, u32, u16)> = if sw == dw {
        Vec::new()
    } else {
        let den = 2 * dw as i64;
        (0..dw)
            .map(|dx| {
                let fx = (2 * dx as i64 + 1) * sw as i64 - dw as i64;
                let x0 = fx.div_euclid(den).clamp(0, sw.saturating_sub(1) as i64) as u32;
                let x1 = (x0 + 1).min(sw.saturating_sub(1) as u32);
                let wx = ((fx.rem_euclid(den) * 256) / den).clamp(0, 255) as u16;
                (x0, x1, wx)
            })
            .collect()
    };
    let (y_plane, uv_plane) = out.split_at_mut(dw * dh);
    let rows_per_band = band_rows(dh, threads);
    let x_map_ref = x_map.as_slice();
    let x_bilinear_ref = x_bilinear.as_slice();
    let avx2 = avx2_available();
    std::thread::scope(|scope| {
        let mut row0 = 0usize;
        for (y_band, uv_band) in y_plane
            .chunks_mut(dw * rows_per_band)
            .zip(uv_plane.chunks_mut(dw * rows_per_band / 2))
        {
            let rows = y_band.len() / dw;
            let start = row0;
            row0 += rows;
            scope.spawn(move || {
                convert_band(
                    src,
                    stride,
                    sh,
                    dw,
                    dh,
                    direct,
                    avx2,
                    x_map_ref,
                    x_bilinear_ref,
                    start,
                    rows,
                    y_band,
                    uv_band,
                )
            });
        }
    });
}

/// 双线性采样一个源像素（BGR）。中心对齐映射 + 整数权重（1/256），边缘钳制复制。
/// 旧实现是最近邻：2K→1080p 下采样文字边缘锯齿/闪烁（RD21.14）。
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn bilinear_bgr_at(
    data: &[u8],
    stride: usize,
    sw: usize,
    sh: usize,
    dw: usize,
    dh: usize,
    dx: usize,
    dy: usize,
) -> (i32, i32, i32) {
    let fx = (2 * dx as i64 + 1) * sw as i64 - dw as i64;
    let fy = (2 * dy as i64 + 1) * sh as i64 - dh as i64;
    let den_x = 2 * dw as i64;
    let den_y = 2 * dh as i64;
    let x0 = fx.div_euclid(den_x).clamp(0, sw.saturating_sub(1) as i64) as usize;
    let y0 = fy.div_euclid(den_y).clamp(0, sh.saturating_sub(1) as i64) as usize;
    let x1 = (x0 + 1).min(sw - 1);
    let y1 = (y0 + 1).min(sh - 1);
    let wx = ((fx.rem_euclid(den_x) * 256) / den_x).clamp(0, 255) as i32;
    let wy = ((fy.rem_euclid(den_y) * 256) / den_y).clamp(0, 255) as i32;
    let px = |x: usize, y: usize, c: usize| data[y * stride + x * 4 + c] as i32;
    let lerp = |a: i32, b: i32, w: i32| (a * (256 - w) + b * w + 128) >> 8;
    let mut out = [0i32; 3];
    for (c, o) in out.iter_mut().enumerate() {
        let top = lerp(px(x0, y0, c), px(x1, y0, c), wx);
        let bot = lerp(px(x0, y1, c), px(x1, y1, c), wx);
        *o = lerp(top, bot, wy);
    }
    (out[0], out[1], out[2])
}

#[inline(always)]
fn y_row_bilinear(
    src: &BgraFrame,
    stride: usize,
    sh: usize,
    dh: usize,
    dy: usize,
    x_table: &[(u32, u32, u16)],
    out: &mut [u8],
) {
    // Y 权重每行算一次（一次除法），X 权重复用预计算表，行内零除法。
    let fy = (2 * dy as i64 + 1) * sh as i64 - dh as i64;
    let den_y = 2 * dh as i64;
    let y0 = fy.div_euclid(den_y).clamp(0, sh.saturating_sub(1) as i64) as usize;
    let y1 = (y0 + 1).min(sh - 1);
    let wy = ((fy.rem_euclid(den_y) * 256) / den_y).clamp(0, 255) as i32;
    let row0 = &src.data[y0 * stride..y0 * stride + stride];
    let row1 = &src.data[y1 * stride..y1 * stride + stride];
    for (y_out, (x0, x1, wx)) in out.iter_mut().zip(x_table.iter()) {
        let wx = *wx as i32;
        let (x0, x1) = (*x0 as usize * 4, *x1 as usize * 4);
        let mut acc = [0i32; 3];
        for (c, o) in acc.iter_mut().enumerate() {
            let top = (row0[x0 + c] as i32 * (256 - wx) + row0[x1 + c] as i32 * wx + 128) >> 8;
            let bot = (row1[x0 + c] as i32 * (256 - wx) + row1[x1 + c] as i32 * wx + 128) >> 8;
            *o = (top * (256 - wy) + bot * wy + 128) >> 8;
        }
        let (b, g, r) = (acc[0], acc[1], acc[2]);
        *y_out = rgb_to_y709(r, g, b);
    }
}

#[allow(clippy::too_many_arguments)]
fn convert_band(
    src: &BgraFrame,
    stride: usize,
    sh: usize,
    dw: usize,
    dh: usize,
    direct: bool,
    avx2: bool,
    x_map: &[usize],
    x_bilinear: &[(u32, u32, u16)],
    row0: usize,
    rows: usize,
    y_band: &mut [u8],
    uv_band: &mut [u8],
) {
    let sw = stride / 4;
    let scaled = sw != dw || sh != dh;
    for i in 0..rows {
        let dy = row0 + i;
        let y_row = &mut y_band[i * dw..(i + 1) * dw];
        if scaled {
            y_row_bilinear(src, stride, sh, dh, dy, x_bilinear, y_row);
            continue;
        }
        let sy = (dy * sh / dh).min(sh - 1);
        let row = &src.data[sy * stride..sy * stride + stride];
        if direct {
            if avx2 {
                // SAFETY: `avx2` 只在 `avx2_available()` 为真时置位。
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    y_row_direct_avx2(row, y_row)
                }
                #[cfg(not(target_arch = "x86_64"))]
                y_row_direct(row, y_row);
            } else {
                y_row_direct(row, y_row);
            }
        } else {
            y_row_scaled(row, x_map, y_row);
        }
    }
    for i in 0..rows / 2 {
        let cy = row0 / 2 + i;
        let sy0 = ((cy * 2) * sh / dh).min(sh - 1);
        let sy1 = ((cy * 2 + 1) * sh / dh).min(sh - 1);
        let src0 = &src.data[sy0 * stride..sy0 * stride + stride];
        let src1 = &src.data[sy1 * stride..sy1 * stride + stride];
        let uv_row = &mut uv_band[i * dw..(i + 1) * dw];
        if direct {
            if avx2 {
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    uv_row_direct_avx2(src0, src1, uv_row)
                }
                #[cfg(not(target_arch = "x86_64"))]
                uv_row_direct(src0, src1, uv_row);
            } else {
                uv_row_direct(src0, src1, uv_row);
            }
        } else {
            uv_row_scaled(src0, src1, x_map, uv_row);
        }
    }
}

#[inline(always)]
fn y_row_scaled(row: &[u8], x_map: &[usize], out: &mut [u8]) {
    for (dx, y_out) in out.iter_mut().enumerate() {
        let p = x_map[dx];
        let (b, g, r) = (row[p] as i32, row[p + 1] as i32, row[p + 2] as i32);
        *y_out = rgb_to_y709(r, g, b);
    }
}

#[inline(always)]
fn y_row_direct(row: &[u8], out: &mut [u8]) {
    let (px, _) = row.as_chunks::<4>();
    for (y_out, px) in out.iter_mut().zip(px.iter()) {
        let (b, g, r) = (px[0] as i32, px[1] as i32, px[2] as i32);
        *y_out = rgb_to_y709(r, g, b);
    }
}

/// AVX2 变体：`y_row_direct` 是 `#[inline(always)]`，内联进来后按 AVX2 编译并自动向量化。
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn y_row_direct_avx2(row: &[u8], out: &mut [u8]) {
    y_row_direct(row, out)
}

#[inline(always)]
fn uv_row_scaled(row0: &[u8], row1: &[u8], x_map: &[usize], out: &mut [u8]) {
    for cx in 0..out.len() / 2 {
        let p0 = x_map[cx * 2];
        let p1 = x_map[cx * 2 + 1];
        let mut b = 0;
        let mut g = 0;
        let mut r = 0;
        for (row, p) in [(row0, p0), (row0, p1), (row1, p0), (row1, p1)] {
            b += row[p] as i32;
            g += row[p + 1] as i32;
            r += row[p + 2] as i32;
        }
        let (b, g, r) = (b / 4, g / 4, r / 4);
        out[cx * 2] = rgb_to_u709(r, g, b);
        out[cx * 2 + 1] = rgb_to_v709(r, g, b);
    }
}

#[inline(always)]
fn uv_row_direct(row0: &[u8], row1: &[u8], out: &mut [u8]) {
    let (out_pairs, _) = out.as_chunks_mut::<2>();
    let (a_pairs, _) = row0.as_chunks::<8>();
    let (b_pairs, _) = row1.as_chunks::<8>();
    for ((o, a), b_row) in out_pairs.iter_mut().zip(a_pairs.iter()).zip(b_pairs.iter()) {
        let b = (a[0] as i32 + a[4] as i32 + b_row[0] as i32 + b_row[4] as i32) / 4;
        let g = (a[1] as i32 + a[5] as i32 + b_row[1] as i32 + b_row[5] as i32) / 4;
        let r = (a[2] as i32 + a[6] as i32 + b_row[2] as i32 + b_row[6] as i32) / 4;
        o[0] = rgb_to_u709(r, g, b);
        o[1] = rgb_to_v709(r, g, b);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn uv_row_direct_avx2(row0: &[u8], row1: &[u8], out: &mut [u8]) {
    uv_row_direct(row0, row1, out)
}

fn avx2_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// BGRA → YUV 4:4:4 平面（`Y | U | V`，BT.601 limited range），带最近邻缩放。
///
/// 输出缓冲会被调整到 `dst_w × dst_h × 3`；每个像素独占自己的 U/V 采样，这是清晰文字模式
/// 相对 4:2:0 的全部意义所在。
pub fn bgra_to_yuv444(src: &BgraFrame, dst_w: u32, dst_h: u32, out: &mut Vec<u8>) {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    let (sw, sh) = (src.width as usize, src.height as usize);
    assert!(dw > 0 && dh > 0);
    out.resize(dw * dh * 3, 0);
    if sw == 0 || sh == 0 || src.data.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    let stride = sw * 4;
    let (y_plane, chroma) = out.split_at_mut(dw * dh);
    let (u_plane, v_plane) = chroma.split_at_mut(dw * dh);
    for dy in 0..dh {
        let base = dy * dw;
        for dx in 0..dw {
            let (b, g, r) = if sw == dw && sh == dh {
                let p = dy * stride + dx * 4;
                (
                    src.data[p] as i32,
                    src.data[p + 1] as i32,
                    src.data[p + 2] as i32,
                )
            } else {
                bilinear_bgr_at(&src.data, stride, sw, sh, dw, dh, dx, dy)
            };
            y_plane[base + dx] = rgb_to_y709(r, g, b);
            u_plane[base + dx] = rgb_to_u709(r, g, b);
            v_plane[base + dx] = rgb_to_v709(r, g, b);
        }
    }
}

/// 把 BGRA 源的一小块脏矩形增量写入已转换的 NV12 / YUV444 输出缓冲。
///
/// 仅支持源与目标同尺寸（`src.width == dst_w && src.height == dst_h`），且调用方
/// 需保证 `out` 已经包含上一帧完整转换结果；返回 `false` 表示参数不支持，调用方
/// 应回退到整帧转换。NV12 会按偶数像素边界向外对齐，匹配 2×2 色度块。
pub fn bgra_to_region(
    src: &BgraFrame,
    dst_w: u32,
    dst_h: u32,
    format: PixelFormat,
    rect: DirtyRect,
    out: &mut [u8],
) -> bool {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    let (sw, sh) = (src.width as usize, src.height as usize);
    if sw != dw || sh != dh || dw == 0 || dh == 0 {
        return false;
    }
    if !dst_w.is_multiple_of(2) || !dst_h.is_multiple_of(2) {
        return false;
    }
    let expected = match format {
        PixelFormat::Nv12 => dw * dh * 3 / 2,
        PixelFormat::Yuv444 => dw * dh * 3,
        _ => return false,
    };
    if out.len() != expected || src.data.len() < sw * sh * 4 {
        return false;
    }
    if rect.is_empty() {
        return true;
    }
    let mut x0 = (rect.x as usize).min(dw);
    let mut y0 = (rect.y as usize).min(dh);
    let mut x1 = (rect.x as usize + rect.width as usize).min(dw);
    let mut y1 = (rect.y as usize + rect.height as usize).min(dh);
    if format == PixelFormat::Nv12 {
        x0 &= !1;
        y0 &= !1;
        x1 = (x1 + 1) & !1;
        y1 = (y1 + 1) & !1;
        if x1 > dw || y1 > dh {
            return false;
        }
    }
    if x0 >= x1 || y0 >= y1 {
        return true;
    }
    let stride = sw * 4;
    match format {
        PixelFormat::Yuv444 => {
            let (y_plane, chroma) = out.split_at_mut(dw * dh);
            let (u_plane, v_plane) = chroma.split_at_mut(dw * dh);
            for y in y0..y1 {
                let src_row = y * stride;
                let dst_row = y * dw;
                for x in x0..x1 {
                    let p = src_row + x * 4;
                    let (b, g, r) = (
                        src.data[p] as i32,
                        src.data[p + 1] as i32,
                        src.data[p + 2] as i32,
                    );
                    y_plane[dst_row + x] = rgb_to_y709(r, g, b);
                    u_plane[dst_row + x] = rgb_to_u709(r, g, b);
                    v_plane[dst_row + x] = rgb_to_v709(r, g, b);
                }
            }
        }
        PixelFormat::Nv12 => {
            let (y_plane, uv_plane) = out.split_at_mut(dw * dh);
            for y in y0..y1 {
                let src_row = y * stride;
                let dst_row = y * dw;
                for x in x0..x1 {
                    let p = src_row + x * 4;
                    let (b, g, r) = (
                        src.data[p] as i32,
                        src.data[p + 1] as i32,
                        src.data[p + 2] as i32,
                    );
                    y_plane[dst_row + x] = rgb_to_y709(r, g, b);
                }
            }
            for cy in (y0 / 2)..(y1 / 2) {
                let r0 = (cy * 2) * stride;
                let r1 = (cy * 2 + 1) * stride;
                let uv_row = cy * dw;
                for cx in (x0 / 2)..(x1 / 2) {
                    let p0 = r0 + cx * 8;
                    let p1 = r1 + cx * 8;
                    let b = (src.data[p0] as i32
                        + src.data[p0 + 4] as i32
                        + src.data[p1] as i32
                        + src.data[p1 + 4] as i32)
                        / 4;
                    let g = (src.data[p0 + 1] as i32
                        + src.data[p0 + 5] as i32
                        + src.data[p1 + 1] as i32
                        + src.data[p1 + 5] as i32)
                        / 4;
                    let r = (src.data[p0 + 2] as i32
                        + src.data[p0 + 6] as i32
                        + src.data[p1 + 2] as i32
                        + src.data[p1 + 6] as i32)
                        / 4;
                    uv_plane[uv_row + cx * 2] = rgb_to_u709(r, g, b);
                    uv_plane[uv_row + cx * 2 + 1] = rgb_to_v709(r, g, b);
                }
            }
        }
        _ => return false,
    }
    true
}

/// Phase 4：12 位 PQ（`G2084`）单个 10 位分量 → 8 位 SDR 的色调映射查表值
/// （Reinhard 曲线在 1000 nits 峰值上归一化）。
///
/// `pq10_to_sdr8` 是把 `R10G10B10A2` 帧送往 SDR Viewer 时的核心转换：
/// 先把 ST2048 PQ EOTF 解成线性光（0..1 对应 0..10000 nits），在
/// `peak_nits`（默认 1000）处做 Reinhard 压缩，再编码为 sRGB gamma 8 位。
/// 单调非减、黑白两端钳位，`0→0`、`1023→255`（在默认峰值时白点不残）。
pub fn pq10_to_sdr8(code10: u16, peak_nits: f32) -> u8 {
    let v = (code10.clamp(0, 1023) as f32) / 1023.0;
    // ST2048 PQ EOTF：E' → 线性光 L（0..1 = 0..10000 nits）。
    let m1 = 0.159_301_76f32;
    let m2 = 78.84375f32;
    let c1 = 0.835_937_5f32;
    let c2 = 18.851_563f32;
    let c3 = 18.6875f32;
    let vp = v.powf(1.0 / m2);
    let num = (vp - c1).max(0.0);
    let den = c2 - c3 * vp;
    let lin = if den <= 0.0 {
        1.0
    } else {
        (num / den).powf(1.0 / m1)
    };
    // Reinhard：L/(1+L) 在 peak 处归一化，peak 以下不溢出、以上压缩。
    // lin(0..1) 即 0..10000 nits；Reinhard 在 peak 处归一化（n=1 → tm=0.5），
    // 再乘 2 拉满白点，使峰值亮度恰好映射到 255（1000 nits 时 1023→255）。
    let n = lin * (10_000.0 / peak_nits.max(1.0));
    let tm = (2.0 * n / (1.0 + n)).clamp(0.0, 1.0);
    // sRGB gamma 解码的逆向：线性 → gamma。
    let gamma = if tm <= 0.003_130_8 {
        tm * 12.92
    } else {
        1.055 * tm.powf(1.0 / 2.4) - 0.055
    };
    (gamma.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

/// Phase 4：`Rgba10Frame` → NV12（8bit BT.601 limited），中间经 `pq10_to_sdr8`
/// 色调映射。SDR Viewer 接收 HDR 源时用这条路径（防发灰/过曝）。
/// 纯函数：源为 PQ 10 位 RGBA，`dst` 必须偶数；直连（同尺寸）快路径与缩放共用取样。
pub fn rgba10_to_nv12_hdr(
    src: &Rgba10Frame,
    dst_w: u32,
    dst_h: u32,
    peak_nits: f32,
    out: &mut Vec<u8>,
) {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    let (sw, sh) = (src.width as usize, src.height as usize);
    assert!(dw > 0 && dh > 0 && dw.is_multiple_of(2) && dh.is_multiple_of(2));
    out.resize(dw * dh * 3 / 2, 0);
    if sw == 0 || sh == 0 || src.data10.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    // LUT：1024 项一次算好，逐像素查表（比逐像素 powf 快一个量级）。
    let mut lut = [0u8; 1024];
    for (i, slot) in lut.iter_mut().enumerate() {
        *slot = pq10_to_sdr8(i as u16, peak_nits);
    }
    let sample8 = |x: usize, y: usize| -> (i32, i32, i32) {
        let (sx, sy) = if sw == dw && sh == dh {
            (x, y)
        } else {
            ((x * sw / dw).min(sw - 1), (y * sh / dh).min(sh - 1))
        };
        let p = (sy * sw + sx) * 4;
        (
            lut[(src.data10[p] & 0x3FF) as usize] as i32,     // R
            lut[(src.data10[p + 1] & 0x3FF) as usize] as i32, // G
            lut[(src.data10[p + 2] & 0x3FF) as usize] as i32, // B
        )
    };
    let (y_plane, uv_plane) = out.split_at_mut(dw * dh);
    for dy in 0..dh {
        for dx in 0..dw {
            let (r, g, b) = sample8(dx, dy);
            y_plane[dy * dw + dx] = rgb_to_y709(r, g, b);
        }
    }
    for cy in 0..dh / 2 {
        for cx in 0..dw / 2 {
            let mut r = 0i32;
            let mut g = 0i32;
            let mut b = 0i32;
            for (ox, oy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let (pr, pg, pb) = sample8(cx * 2 + ox, cy * 2 + oy);
                r += pr;
                g += pg;
                b += pb;
            }
            let (r, g, b) = (r / 4, g / 4, b / 4);
            uv_plane[cy * dw + cx * 2] = rgb_to_u709(r, g, b);
            uv_plane[cy * dw + cx * 2 + 1] = rgb_to_v709(r, g, b);
        }
    }
}

/// Phase 4：`Rgba10Frame` → P010 平面（10 位 4:2:0 BT.2020 limited，HDR10 透传）。
///
/// 每采样以 `u16` LE 存放（数值左移 6 位落在高位，标准 P010 容器约定）；
/// Y 平面 `dw*dh`、UV 交错 `dw*dh/2`。仅当协商开启透传且编码器支持时调用，
/// 否则流水线回落 `rgba10_to_nv12_hdr`。
pub fn rgba10_to_p010_bt2020(src: &Rgba10Frame, dst_w: u32, dst_h: u32, out: &mut Vec<u8>) {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    let (sw, sh) = (src.width as usize, src.height as usize);
    assert!(dw > 0 && dh > 0 && dw.is_multiple_of(2) && dh.is_multiple_of(2));
    out.resize(dw * dh * 3, 0);
    if sw == 0 || sh == 0 || src.data10.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    let to10 = |v10: u16| -> u16 {
        // 10 位数值 → P010 的 16 位容器（<<6），同时钳位到 limited range 的 10 位区间。
        ((v10 & 0x3FF) << 6).min(0xFFC0)
    };
    let sample10 = |x: usize, y: usize| -> (i32, i32, i32) {
        let (sx, sy) = if sw == dw && sh == dh {
            (x, y)
        } else {
            ((x * sw / dw).min(sw - 1), (y * sh / dh).min(sh - 1))
        };
        let p = (sy * sw + sx) * 4;
        (
            (src.data10[p] & 0x3FF) as i32,     // R
            (src.data10[p + 1] & 0x3FF) as i32, // G
            (src.data10[p + 2] & 0x3FF) as i32, // B
        )
    };
    // BT.2020 NCL limited（10 位，黑 64 / 白 940，色度摆幅 ±448）：
    // Y = 0.2627R + 0.6780G + 0.0593B
    // Cb = (B - Y) / 1.8814，Cr = (R - Y) / 1.4746。
    let (y_plane, uv_plane) = out.split_at_mut(dw * dh * 2);
    for dy in 0..dh {
        for dx in 0..dw {
            let (r, g, b) = sample10(dx, dy);
            let (rn, gn, bn) = (r as f64 / 1023.0, g as f64 / 1023.0, b as f64 / 1023.0);
            let yn = 0.2627 * rn + 0.6780 * gn + 0.0593 * bn;
            let y10 = (64.0 + 876.0 * yn).round().clamp(64.0, 940.0) as u16;
            let bytes = to10(y10).to_le_bytes();
            y_plane[(dy * dw + dx) * 2] = bytes[0];
            y_plane[(dy * dw + dx) * 2 + 1] = bytes[1];
        }
    }
    for cy in 0..dh / 2 {
        for cx in 0..dw / 2 {
            let mut r = 0i32;
            let mut g = 0i32;
            let mut b = 0i32;
            for (ox, oy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let (pr, pg, pb) = sample10(cx * 2 + ox, cy * 2 + oy);
                r += pr;
                g += pg;
                b += pb;
            }
            let (rn, gn, bn) = (
                (r as f64 / 4.0) / 1023.0,
                (g as f64 / 4.0) / 1023.0,
                (b as f64 / 4.0) / 1023.0,
            );
            let yn = 0.2627 * rn + 0.6780 * gn + 0.0593 * bn;
            let cb = (bn - yn) / 1.8814;
            let cr = (rn - yn) / 1.4746;
            let u10 = (512.0 + 896.0 * cb).round().clamp(64.0, 960.0) as u16;
            let v10 = (512.0 + 896.0 * cr).round().clamp(64.0, 960.0) as u16;
            let ub = to10(u10).to_le_bytes();
            let vb = to10(v10).to_le_bytes();
            let base = (cy * dw + cx * 2) * 2;
            uv_plane[base] = ub[0];
            uv_plane[base + 1] = ub[1];
            uv_plane[base + 2] = vb[0];
            uv_plane[base + 3] = vb[1];
        }
    }
}

/// BT.709 limited-range 8-bit RGB→YUV（R/G/B 为 gamma 编码 0..255）。
#[inline]
pub fn rgb_to_y709(r: i32, g: i32, b: i32) -> u8 {
    (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16).clamp(16, 235) as u8
}
#[inline]
pub fn rgb_to_u709(r: i32, g: i32, b: i32) -> u8 {
    (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128).clamp(16, 240) as u8
}
#[inline]
pub fn rgb_to_v709(r: i32, g: i32, b: i32) -> u8 {
    (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128).clamp(16, 240) as u8
}

#[inline]
pub fn half_to_f32(bits: u16) -> f32 {
    let sign = ((bits >> 15) & 1) as u32;
    let exp = ((bits >> 10) & 0x1F) as u32;
    let frac = (bits & 0x03FF) as u32;
    let out = if exp == 0 {
        if frac == 0 {
            0.0
        } else {
            // subnormal: frac * 2^-24
            (frac as f32) * (2.0f32).powi(-24)
        }
    } else if exp == 31 {
        if frac == 0 {
            f32::INFINITY
        } else {
            f32::NAN
        }
    } else {
        (1.0 + frac as f32 / 1024.0) * (2.0f32).powi(exp as i32 - 15)
    };
    if sign == 1 {
        -out
    } else {
        out
    }
}

#[inline]
fn linear_to_srgb(v: f32) -> f32 {
    let v = v.max(0.0);
    if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    }
}

/// ST2084 PQ OETF：输入线性光归一化到 0..1（1.0 = 10000 nits）。
#[inline]
pub fn pq_oetf(lin_nits: f32) -> f32 {
    let l = (lin_nits.clamp(0.0, 1.0)).powf(0.159_301_76);
    let num = 0.835_937_5 + 18.851_563 * l;
    let den = 1.0 + 18.6875 * l;
    (num / den).powf(78.84375)
}

/// ST2084 PQ EOTF：输出线性光归一化到 0..1（1.0 = 10000 nits）。
#[inline]
pub fn pq_eotf(signal: f32) -> f32 {
    let e = (signal.clamp(0.0, 1.0)).powf(1.0 / 78.84375);
    let num = (e - 0.835_937_5).max(0.0);
    let den = 18.851_563 - 18.6875 * e;
    if den <= 0.0 {
        1.0
    } else {
        (num / den).powf(1.0 / 0.159_301_76)
    }
}

/// HLG OETF（ARIB STD-B67）：输入线性光归一化到 0..1（1.0 = 1000 nits）。
#[inline]
pub fn hlg_oetf(e: f32) -> f32 {
    let e = e.clamp(0.0, 1.0);
    const A: f32 = 0.178_832_77;
    const B: f32 = 0.284_668_92;
    const C: f32 = 0.559_910_7;
    if e <= 1.0 / 12.0 {
        (3.0 * e).sqrt()
    } else {
        A * (12.0 * e - B).ln() + C
    }
}

#[inline]
fn rec709_to_rec2020(rgb: [f32; 3]) -> [f32; 3] {
    [
        0.627_403_9 * rgb[0] + 0.329_283 * rgb[1] + 0.043_313_1 * rgb[2],
        0.069_097_3 * rgb[0] + 0.919_540_4 * rgb[1] + 0.011_362_3 * rgb[2],
        0.016_391_4 * rgb[0] + 0.088_013_3 * rgb[1] + 0.895_595_3 * rgb[2],
    ]
}

/// 连续、逐通道严格单调的 SDR 肩部压缩：0.9 以下线性通过，高光/Knee 以上平滑逼近 1.0。
#[inline]
fn soft_shoulder_ch(x: f32) -> f32 {
    const KNEE: f32 = 0.9;
    let x = x.max(0.0);
    if x <= KNEE {
        return x;
    }
    let t = (x - KNEE) / (1.0 - KNEE);
    KNEE + (1.0 - KNEE) * (t / (1.0 + t))
}

#[inline]
fn soft_shoulder_rgb(lin: [f32; 3]) -> [f32; 3] {
    [
        soft_shoulder_ch(lin[0]),
        soft_shoulder_ch(lin[1]),
        soft_shoulder_ch(lin[2]),
    ]
}

#[inline]
fn encode_bt709_luma(lin: [f32; 3]) -> (u8, u8, u8) {
    let r = (linear_to_srgb(lin[0]).clamp(0.0, 1.0) * 255.0 + 0.5) as i32;
    let g = (linear_to_srgb(lin[1]).clamp(0.0, 1.0) * 255.0 + 0.5) as i32;
    let b = (linear_to_srgb(lin[2]).clamp(0.0, 1.0) * 255.0 + 0.5) as i32;
    (
        rgb_to_y709(r, g, b),
        rgb_to_u709(r, g, b),
        rgb_to_v709(r, g, b),
    )
}

#[inline]
fn encode_pq_p010(lin709_nits: [f32; 3]) -> (u16, u16, u16) {
    let r2020 = rec709_to_rec2020(lin709_nits);
    let pq = [
        pq_oetf(r2020[0].max(0.0) / 10_000.0),
        pq_oetf(r2020[1].max(0.0) / 10_000.0),
        pq_oetf(r2020[2].max(0.0) / 10_000.0),
    ];
    let y = 0.2627 * pq[0] + 0.6780 * pq[1] + 0.0593 * pq[2];
    let y10 = (64.0 + 876.0 * y).clamp(64.0, 940.0) as u16;
    let u10 = (512.0 + 896.0 * (pq[2] - y) / 1.8814).clamp(64.0, 960.0) as u16;
    let v10 = (512.0 + 896.0 * (pq[0] - y) / 1.4746).clamp(64.0, 960.0) as u16;
    (y10, u10, v10)
}

#[inline]
fn encode_hlg_p010(lin709_nits: [f32; 3]) -> (u16, u16, u16) {
    let r2020 = rec709_to_rec2020(lin709_nits);
    let h = [
        hlg_oetf((r2020[0].max(0.0) / 1000.0).clamp(0.0, 1.0).powf(1.0 / 1.2)),
        hlg_oetf((r2020[1].max(0.0) / 1000.0).clamp(0.0, 1.0).powf(1.0 / 1.2)),
        hlg_oetf((r2020[2].max(0.0) / 1000.0).clamp(0.0, 1.0).powf(1.0 / 1.2)),
    ];
    let y = 0.2627 * h[0] + 0.6780 * h[1] + 0.0593 * h[2];
    let y10 = (64.0 + 876.0 * y).clamp(64.0, 940.0) as u16;
    let u10 = (512.0 + 896.0 * (h[2] - y) / 1.8814).clamp(64.0, 960.0) as u16;
    let v10 = (512.0 + 896.0 * (h[0] - y) / 1.4746).clamp(64.0, 960.0) as u16;
    (y10, u10, v10)
}

/// CPU 回退：scRGB FP16 → BT.709 limited NV12（BT.2446 风格保色色调映射）。
pub fn scrgb_to_nv12(
    src: &ScRgbFrame,
    dst_w: u32,
    dst_h: u32,
    hdr: &HdrDisplayInfo,
    out: &mut Vec<u8>,
) {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    assert!(dw > 0 && dh > 0 && dw.is_multiple_of(2) && dh.is_multiple_of(2));
    out.resize(dw * dh * 3 / 2, 0);
    let (sw, sh) = (src.width as usize, src.height as usize);
    if sw == 0 || sh == 0 || src.data.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    let white = hdr.sdr_white_nits.clamp(80.0, 1000.0);
    let sample = |x: usize, y: usize| -> [f32; 3] {
        let (sx, sy) = if sw == dw && sh == dh {
            (x, y)
        } else {
            ((x * sw / dw).min(sw - 1), (y * sh / dh).min(sh - 1))
        };
        let p = (sy * sw + sx) * 4;
        [
            half_to_f32(src.data[p]).max(0.0),
            half_to_f32(src.data[p + 1]).max(0.0),
            half_to_f32(src.data[p + 2]).max(0.0),
        ]
    };
    let (y_plane, uv_plane) = out.split_at_mut(dw * dh);
    for dy in 0..dh {
        for dx in 0..dw {
            let v = sample(dx, dy);
            let scaled = [
                v[0] * 80.0 / white,
                v[1] * 80.0 / white,
                v[2] * 80.0 / white,
            ];
            let tm = soft_shoulder_rgb(scaled);
            let (y, _, _) = encode_bt709_luma(tm);
            y_plane[dy * dw + dx] = y;
        }
    }
    for cy in 0..dh / 2 {
        for cx in 0..dw / 2 {
            let mut u = 0i32;
            let mut v = 0i32;
            for (ox, oy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let px = sample(cx * 2 + ox, cy * 2 + oy);
                let scaled = [
                    px[0] * 80.0 / white,
                    px[1] * 80.0 / white,
                    px[2] * 80.0 / white,
                ];
                let tm = soft_shoulder_rgb(scaled);
                let (_, uu, vv) = encode_bt709_luma(tm);
                u += uu as i32;
                v += vv as i32;
            }
            uv_plane[cy * dw + cx * 2] = (u / 4) as u8;
            uv_plane[cy * dw + cx * 2 + 1] = (v / 4) as u8;
        }
    }
}

/// CPU 回退：scRGB FP16 → P010 BT.2020 limited，按 `transfer` 编码 PQ/HDR10 或 HLG。
pub fn scrgb_to_p010(
    src: &ScRgbFrame,
    dst_w: u32,
    dst_h: u32,
    transfer: HdrTransfer,
    out: &mut Vec<u8>,
) {
    let (dw, dh) = (dst_w as usize, dst_h as usize);
    assert!(dw > 0 && dh > 0 && dw.is_multiple_of(2) && dh.is_multiple_of(2));
    out.resize(dw * dh * 3, 0);
    let (sw, sh) = (src.width as usize, src.height as usize);
    if sw == 0 || sh == 0 || src.data.len() < sw * sh * 4 {
        out.fill(0);
        return;
    }
    let sample = |x: usize, y: usize| -> [f32; 3] {
        let (sx, sy) = if sw == dw && sh == dh {
            (x, y)
        } else {
            ((x * sw / dw).min(sw - 1), (y * sh / dh).min(sh - 1))
        };
        let p = (sy * sw + sx) * 4;
        [
            half_to_f32(src.data[p]).max(0.0) * 80.0,
            half_to_f32(src.data[p + 1]).max(0.0) * 80.0,
            half_to_f32(src.data[p + 2]).max(0.0) * 80.0,
        ]
    };
    let enc = |lin: [f32; 3]| -> (u16, u16, u16) {
        if transfer == HdrTransfer::Hlg {
            encode_hlg_p010(lin)
        } else {
            encode_pq_p010(lin)
        }
    };
    let to_storage = |code10: u16| -> u16 { (code10.clamp(64, 960) << 6).min(0xFFC0) };
    let (y_plane, uv_plane) = out.split_at_mut(dw * dh * 2);
    for dy in 0..dh {
        for dx in 0..dw {
            let (y10, _, _) = enc(sample(dx, dy));
            let bytes = to_storage(y10).to_le_bytes();
            let idx = (dy * dw + dx) * 2;
            y_plane[idx] = bytes[0];
            y_plane[idx + 1] = bytes[1];
        }
    }
    for cy in 0..dh / 2 {
        for cx in 0..dw / 2 {
            let (mut u, mut v) = (0u32, 0u32);
            for (ox, oy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let (_, uu, vv) = enc(sample(cx * 2 + ox, cy * 2 + oy));
                u += uu as u32;
                v += vv as u32;
            }
            let ub = to_storage((u / 4) as u16).to_le_bytes();
            let vb = to_storage((v / 4) as u16).to_le_bytes();
            let base = (cy * dw + cx * 2) * 2;
            uv_plane[base] = ub[0];
            uv_plane[base + 1] = ub[1];
            uv_plane[base + 2] = vb[0];
            uv_plane[base + 3] = vb[1];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(w: u32, h: u32, b: u8, g: u8, r: u8) -> BgraFrame {
        let mut f = BgraFrame::new(w, h);
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for px in f.data.chunks_exact_mut(4) {
            px.copy_from_slice(&[b, g, r, 255]);
        }
        f
    }

    #[test]
    fn fit_even_keeps_aspect_and_never_upscales() {
        assert_eq!(fit_even(1920, 1080, 1280, 720), (1280, 720));
        assert_eq!(fit_even(1280, 720, 1920, 1080), (1280, 720));
        assert_eq!(fit_even(2560, 1600, 1280, 720), (1152, 720));
        // 不放大；奇数尺寸向下取偶。
        assert_eq!(fit_even(1081, 721, 4000, 4000), (1080, 720));
        let (w, h) = fit_even(3440, 1440, 1280, 720);
        assert!(w % 2 == 0 && h % 2 == 0 && w <= 1280 && h <= 720);
        assert_eq!(fit_even(0, 100, 10, 10), (0, 0));
    }

    #[test]
    fn nv12_black_white_and_primary_colors() {
        let mut out = Vec::new();
        bgra_to_nv12(&solid(64, 64, 0, 0, 0), 64, 64, &mut out);
        assert_eq!(out.len(), 64 * 64 * 3 / 2);
        assert_eq!(out[0], 16);
        assert_eq!(out[64 * 64], 128);

        bgra_to_nv12(&solid(64, 64, 255, 255, 255), 64, 64, &mut out);
        assert_eq!(out[0], 235);
        assert!((out[64 * 64] as i32 - 128).abs() <= 1);

        // 纯红 BT.709 limited：Y≈63, U≈102, V≈240。
        bgra_to_nv12(&solid(64, 64, 0, 0, 255), 64, 64, &mut out);
        assert!((out[0] as i32 - 63).abs() <= 2, "y={}", out[0]);
        assert!((out[64 * 64] as i32 - 102).abs() <= 2);
        assert!((out[64 * 64 + 1] as i32 - 240).abs() <= 2);
    }

    #[test]
    fn yuv444_keeps_pixel_chroma_unlike_420() {
        // 1 像素宽的纯红竖线：4:2:0 会和相邻像素的平均掉色度，4:4:4 每个像素都保留自己的色度。
        let mut f = BgraFrame::new(16, 16);
        for y in 0..16usize {
            for x in 0..16usize {
                let p = (y * 16 + x) * 4;
                let px: [u8; 4] = if x == 8 {
                    [0, 0, 255, 255]
                } else {
                    [255, 255, 255, 255]
                };
                f.data[p..p + 4].copy_from_slice(&px);
            }
        }
        let mut yuv = Vec::new();
        bgra_to_yuv444(&f, 16, 16, &mut yuv);
        assert_eq!(yuv.len(), 16 * 16 * 3);
        let px = 16 * 16;
        let idx = 8;
        // 红线像素 BT.709 limited：Y≈63、U≈102、V≈240（与 4:2:0 相同的取整）。
        assert!((yuv[idx] as i32 - 63).abs() <= 2, "y={}", yuv[idx]);
        assert!((yuv[px + idx] as i32 - 102).abs() <= 2);
        assert!((yuv[2 * px + idx] as i32 - 240).abs() <= 2);
        // 相邻的白像素不会被红线污染（切换回白色：U/V≈128）。
        assert!((yuv[px + idx + 1] as i32 - 128).abs() <= 2);
        assert!((yuv[2 * px + idx + 1] as i32 - 128).abs() <= 2);
        assert!(yuv[idx + 1] >= 200, "white stays bright");
    }

    #[test]
    fn pixel_format_frame_len_matches_planes() {
        assert_eq!(PixelFormat::Nv12.frame_len(64, 32), 64 * 32 * 3 / 2);
        assert_eq!(PixelFormat::Yuv444.frame_len(64, 32), 64 * 32 * 3);
        assert_eq!(PixelFormat::Nv12.as_str(), "nv12");
        assert_eq!(PixelFormat::Yuv444.as_str(), "yuv444");
    }

    // ── Phase 4：HDR 纯函数（探测判定 / 解包 / 色调映射 / P010 透传装配）──

    fn solid10(w: u32, h: u32, r: u16, g: u16, b: u16) -> Rgba10Frame {
        let mut f = Rgba10Frame::new(w, h);
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for px in f.data10.chunks_exact_mut(4) {
            px.copy_from_slice(&[r, g, b, 1023]);
        }
        f
    }

    #[test]
    fn hdr_info判定_pq_hlg与10bit高亮度() {
        // PQ 色彩空间（12）即便没报满亮度也算 HDR。
        assert!(HdrDisplayInfo::from_dxgi(12, 10, 400.0).is_hdr);
        // HLG 色彩空间（18/19）同样按 HDR。
        assert!(HdrDisplayInfo::from_dxgi(18, 10, 400.0).is_hdr);
        assert!(HdrDisplayInfo::from_dxgi(19, 10, 400.0).is_hdr);
        // Phase 1：HDR 判定严格以 DXGI 色彩空间为准，不能靠 10 位 + 高亮度猜测
        // （Windows 桌面合成器在 SDR 模式下也可能报 10 位或高 nit，误判会导致 SDR 屏硬开 HDR10）。
        assert!(!HdrDisplayInfo::from_dxgi(0, 10, 600.0).is_hdr);
        // SDR：8 位 + 低亮度；10 位但亮度不够也不能误判。
        assert!(!HdrDisplayInfo::from_dxgi(0, 8, 0.0).is_hdr);
        assert!(!HdrDisplayInfo::from_dxgi(0, 10, 80.0).is_hdr);
        assert!(!HdrDisplayInfo::sdr().is_hdr);
        // 位深 0（探测失败）不被误当 10 位。
        assert_eq!(HdrDisplayInfo::from_dxgi(0, 0, 0.0).bits_per_color, 8);
    }

    #[test]
    fn p010格式码与解析向后兼容() {
        assert_eq!(PixelFormat::P010.code(), 2);
        assert_eq!(PixelFormat::from_code(2), PixelFormat::P010);
        // 旧端收到未知码回落 NV12（兼容底线）。
        assert_eq!(PixelFormat::from_code(99), PixelFormat::Nv12);
        assert!(PixelFormat::P010.is_10bit());
        assert!(!PixelFormat::Nv12.is_10bit());
        assert_eq!(PixelFormat::parse("p010"), Some(PixelFormat::P010));
        assert_eq!(PixelFormat::parse("10BIT"), Some(PixelFormat::P010));
        assert_eq!(PixelFormat::parse("hdr10"), Some(PixelFormat::P010));
        assert_eq!(PixelFormat::parse("nv12"), Some(PixelFormat::Nv12));
        assert_eq!(PixelFormat::parse("unknown"), None);
        // P010 每采样 2 字节：w*h*3 与 YUV444 的 8 位平面长度巧合相等，但语义不同。
        assert_eq!(PixelFormat::P010.frame_len(64, 32), 64 * 32 * 3);
    }

    #[test]
    fn rgba10_unpack_r10g10b10a2_roundtrip() {
        let mut f = Rgba10Frame::new(2, 1);
        // 像素0：R=1023,G=0,B=512,A=3(U)；像素1：R=1,G=341,B=682,A=0
        let p0: u32 = 1023 | (512 << 20) | (3 << 30);
        let p1: u32 = 1 | (341 << 10) | (682 << 20);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&p0.to_le_bytes());
        bytes.extend_from_slice(&p1.to_le_bytes());
        assert!(f.unpack_r10g10b10a2(&bytes));
        assert_eq!(&f.data10[0..4], &[1023, 0, 512, 1023]);
        assert_eq!(&f.data10[4..8], &[1, 341, 682, 0]);
        // 字节不足不部分写入。
        let mut short = Rgba10Frame::new(2, 1);
        assert!(!short.unpack_r10g10b10a2(&bytes[..4]));
        assert!(short.data10.iter().all(|&v| v == 0));
    }

    #[test]
    fn pq10_to_sdr8_单调且黑白钳位() {
        assert_eq!(pq10_to_sdr8(0, 1000.0), 0);
        assert_eq!(pq10_to_sdr8(1023, 1000.0), 255);
        let mut prev = 0u8;
        for code in (0..=1023u16).step_by(17) {
            let v = pq10_to_sdr8(code, 1000.0);
            assert!(v >= prev, "非单调 code={code} v={v} prev={prev}");
            prev = v;
        }
        // 中灰 PQ 码（约 100 nits）应落在中低段而不是纯白/纯黑。
        let mid = pq10_to_sdr8(512, 1000.0);
        assert!((30..=220).contains(&mid), "mid={mid}");
    }

    #[test]
    fn rgba10_to_nv12_hdr_黑白两端() {
        let mut out = Vec::new();
        rgba10_to_nv12_hdr(&solid10(32, 32, 0, 0, 0), 32, 32, 1000.0, &mut out);
        assert_eq!(out.len(), 32 * 32 * 3 / 2);
        assert_eq!(out[0], 16);
        assert_eq!(out[32 * 32], 128);
        rgba10_to_nv12_hdr(&solid10(32, 32, 1023, 1023, 1023), 32, 32, 1000.0, &mut out);
        assert_eq!(out[0], 235);
        assert!((out[32 * 32] as i32 - 128).abs() <= 1);
    }

    #[test]
    fn rgba10_to_p010_bt2020_长度与钳位() {
        let mut out = Vec::new();
        rgba10_to_p010_bt2020(&solid10(32, 32, 0, 0, 0), 32, 32, &mut out);
        assert_eq!(out.len(), 32 * 32 * 3);
        // 黑：Y=64（10 位）→ 容器 64<<6 = 0x1000，LE 低字节 0x00 高字节 0x10。
        assert_eq!(u16::from_le_bytes([out[0], out[1]]), 64 << 6);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]), 64 << 6);
        // UV 中点 512 → 512<<6。
        let uv0 = 32 * 32 * 2;
        assert_eq!(u16::from_le_bytes([out[uv0], out[uv0 + 1]]), 512 << 6);
        assert_eq!(u16::from_le_bytes([out[uv0 + 2], out[uv0 + 3]]), 512 << 6);
        // 白：Y 钳到 940。
        rgba10_to_p010_bt2020(&solid10(32, 32, 1023, 1023, 1023), 32, 32, &mut out);
        assert_eq!(u16::from_le_bytes([out[0], out[1]]), 940 << 6);
        // 纯红：V 应显著高于中点（540+），U 低于中点。
        rgba10_to_p010_bt2020(&solid10(32, 32, 1023, 0, 0), 32, 32, &mut out);
        let u = u16::from_le_bytes([out[uv0], out[uv0 + 1]]) >> 6;
        let v = u16::from_le_bytes([out[uv0 + 2], out[uv0 + 3]]) >> 6;
        assert!(v > 600, "v={v}");
        assert!(u < 512, "u={u}");
    }

    #[test]
    fn soft_shoulder_is_monotonic_and_bounded() {
        let mut prev = soft_shoulder_ch(0.0);
        for i in 1..=2000 {
            let x = i as f32 * 0.005;
            let y = soft_shoulder_ch(x);
            assert!(y.is_finite() && (0.0..=1.0).contains(&y), "x={x} y={y}");
            assert!(y >= prev - 1e-4, "x={x} prev={prev} y={y}");
            if i > 1 {
                assert!(
                    y > prev,
                    "saturation point should stay strictly increasing at {x}"
                );
            }
            prev = y;
        }
    }

    #[test]
    fn hlg_oetf_clamps_and_stays_monotonic() {
        assert_eq!(hlg_oetf(-1.0), 0.0);
        assert!((hlg_oetf(1.0) - 1.0).abs() < 1e-4);
        let mut prev = 0.0;
        for i in 0..=1000 {
            let y = hlg_oetf(i as f32 / 1000.0);
            assert!(y >= prev);
            prev = y;
        }
    }

    #[test]
    fn nv12_downscale_samples_proportionally() {
        // 左半黑右半白，缩放到一半宽高后边界仍在中间。
        let mut f = BgraFrame::new(128, 128);
        for y in 0..128usize {
            for x in 0..128usize {
                let v = if x < 64 { 0 } else { 255 };
                let p = (y * 128 + x) * 4;
                f.data[p..p + 4].copy_from_slice(&[v, v, v, 255]);
            }
        }
        let mut out = Vec::new();
        bgra_to_nv12(&f, 64, 64, &mut out);
        assert_eq!(out[10], 16);
        assert_eq!(out[63], 235);
        assert_eq!(out.len(), 64 * 64 * 3 / 2);
    }

    #[test]
    fn nv12_short_source_does_not_panic() {
        let mut f = BgraFrame::new(64, 64);
        f.data.truncate(10);
        let mut out = Vec::new();
        bgra_to_nv12(&f, 64, 64, &mut out);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn parallel_nv12_is_byte_identical_to_serial() {
        // 带梯度的图案：全同色看不出分带/缩放差异。
        let (w, h) = (320usize, 180usize);
        let mut f = BgraFrame::new(w as u32, h as u32);
        for y in 0..h {
            for x in 0..w {
                let p = (y * w + x) * 4;
                f.data[p..p + 4].copy_from_slice(&[
                    ((x * 7) % 256) as u8,
                    ((y * 13) % 256) as u8,
                    (((x + y) * 5) % 256) as u8,
                    255,
                ]);
            }
        }
        // 直接路径（不缩放）与缩放路径都要逐字节一致。
        for (dw, dh) in [(320, 180), (160, 90), (64, 36), (128, 72)] {
            let mut par = Vec::new();
            let mut ser = Vec::new();
            bgra_to_nv12(&f, dw, dh, &mut par);
            bgra_to_nv12_serial(&f, dw, dh, &mut ser);
            assert_eq!(par.len(), ser.len());
            assert!(par == ser, "parallel != serial at {dw}x{dh}");
        }
    }

    #[test]
    fn band_rows_are_even_and_cover_the_frame() {
        for threads in [1usize, 2, 3, 4, 8, 16] {
            for dh in [2usize, 4, 90, 180, 720, 1080, 1440, 2160] {
                let rows = band_rows(dh, threads);
                assert!(rows >= 2, "threads={threads} dh={dh} rows={rows}");
                assert_eq!(rows % 2, 0, "band 必须偶数行，threads={threads} dh={dh}");
                // 分带数不超过线程数太多（每带至少 2 行）。
                let bands = dh.div_ceil(rows);
                assert!(
                    bands <= threads.max(1) + 1,
                    "threads={threads} dh={dh} bands={bands}"
                );
            }
        }
    }

    #[test]
    fn default_convert_threads_is_sane() {
        let t = default_convert_threads();
        assert!((1..=8).contains(&t), "threads={t}");
    }

    #[test]
    fn config_validation_rejects_bad_values() {
        let ok = EncoderConfig {
            width: 1280,
            height: 720,
            fps: 30,
            bitrate_bps: 3_000_000,
            gop: 60,
            preference: EncoderPreference::Auto,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::H264,
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        assert!(ok.validate().is_ok());
        assert!(EncoderConfig {
            pixel_format: PixelFormat::Yuv444,
            ..ok
        }
        .validate()
        .is_ok());
        assert!(EncoderConfig { width: 1281, ..ok }.validate().is_err());
        assert!(EncoderConfig { width: 32, ..ok }.validate().is_err());
        assert!(EncoderConfig { fps: 0, ..ok }.validate().is_err());
        assert!(EncoderConfig { fps: 500, ..ok }.validate().is_err());
        assert!(EncoderConfig {
            bitrate_bps: 10,
            ..ok
        }
        .validate()
        .is_err());
        assert!(EncoderConfig { gop: 0, ..ok }.validate().is_err());
    }

    #[test]
    fn error_codes_are_stable_and_recoverability_is_correct() {
        assert_eq!(CaptureError::AccessLost.code(), "capture_access_lost");
        assert!(CaptureError::AccessLost.recoverable());
        assert!(CaptureError::SecureDesktop("x".into()).recoverable());
        assert!(!CaptureError::NoSuchDisplay(3).recoverable());
        assert!(!CaptureError::Unsupported("x").recoverable());
        assert_eq!(EncodeError::NoEncoder("x".into()).code(), "no_encoder");
        assert_eq!(
            EncoderPreference::parse("HW"),
            Some(EncoderPreference::Hardware)
        );
        assert_eq!(EncoderPreference::parse("zzz"), None);
    }

    #[test]
    fn phase_d_encoder_probe_separates_startup_from_session_and_never_fakes_linux_sw() {
        let empty = EncoderProbeReport::from_startup_candidates("linux", vec![]);
        assert_eq!(empty.session_verified, None);
        assert!(empty.startup_candidates.is_empty());
        let hint = empty
            .missing_hint
            .as_deref()
            .expect("missing Linux encoder must report actionable hint");
        assert!(hint.contains("gstreamer1.0-vaapi"), "{hint}");
        assert!(hint.contains("not fabricated"), "{hint}");

        let detected = EncoderProbeReport::from_startup_candidates(
            "linux",
            vec![EncoderProbeCandidate {
                name: "GStreamer VA-API H.264 (vah264enc)".into(),
                codec: "h264".into(),
                kind: EncoderKind::Hardware,
                startup_detected: true,
            }],
        );
        assert_eq!(
            detected.session_verified, None,
            "startup probe must not claim session_verified"
        );
        assert_eq!(detected.missing_hint, None);
    }

    #[test]
    fn bgra_region_incremental_matches_full_conversion() {
        let w = 64u32;
        let h = 48u32;
        let mut frame = BgraFrame::new(w, h);
        for y in 0..h as usize {
            for x in 0..w as usize {
                let p = (y * w as usize + x) * 4;
                frame.data[p] = ((x * 7 + y * 3) % 256) as u8;
                frame.data[p + 1] = ((x * 5 + y * 11) % 256) as u8;
                frame.data[p + 2] = ((x * 13 + y * 17) % 256) as u8;
                frame.data[p + 3] = 255;
            }
        }
        // 故意用非偶数边界，验证 NV12 的 2×2 色度块对齐。
        let rect = DirtyRect {
            x: 13,
            y: 7,
            width: 21,
            height: 19,
        };
        for format in [PixelFormat::Nv12, PixelFormat::Yuv444] {
            let mut cached = Vec::new();
            match format {
                PixelFormat::Nv12 => bgra_to_nv12(&frame, w, h, &mut cached),
                PixelFormat::Yuv444 => bgra_to_yuv444(&frame, w, h, &mut cached),
                _ => unreachable!(),
            }
            for y in rect.y..rect.y + rect.height {
                for x in rect.x..rect.x + rect.width {
                    let p = ((y * w + x) * 4) as usize;
                    frame.data[p] = ((x * 29 + y * 31) % 256) as u8;
                    frame.data[p + 1] = ((x * 37 + y * 41) % 256) as u8;
                    frame.data[p + 2] = ((x * 43 + y * 47) % 256) as u8;
                    frame.data[p + 3] = 255;
                }
            }
            let mut expected = Vec::new();
            match format {
                PixelFormat::Nv12 => bgra_to_nv12(&frame, w, h, &mut expected),
                PixelFormat::Yuv444 => bgra_to_yuv444(&frame, w, h, &mut expected),
                _ => unreachable!(),
            }
            assert!(bgra_to_region(&frame, w, h, format, rect, &mut cached));
            assert_eq!(cached, expected, "format={format:?}");
        }
    }
}
