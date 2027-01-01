//! 采集 → 缩放/转换 → 编码 流水线（平台无关，可用假源/假编码器测试）。
//!
//! 线程模型：
//! - **采集线程**：按目标帧率打拍；`next_frame(超时=一帧间隔)`。画面活跃时全速输出；
//!   画面静止时按节拍（上限 60fps）复用缓存 NV12 输出重复帧，帧率读数保持稳定、
//!   画面变化在下一拍立即跟随（RD21.12 起：不再用 500ms 保活把静止帧率压到 2fps）。
//!   转换为 NV12 后放入**有界、丢最旧**队列，绝不阻塞采集；
//! - **编码线程**：从队列取帧编码；源分辨率变化时按新尺寸重建编码器（首帧即关键帧）。
//!
//! 错误策略：可恢复的采集错误（ACCESS_LOST / 锁屏 / 被占用）退避重建并计入统计，期间**不产出帧**
//! （不假装成功）；不可恢复错误终止并返回。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::video::{
    bgra_to_nv12, bgra_to_yuv444, fit_even, CaptureError, EncodeError, EncodedFrame, Encoder,
    EncoderConfig, EncoderKind, EncoderPreference, FrameSource, FrameStatus, HdrTransfer,
    PixelFormat, VideoCodec,
};

/// 静止画面重复帧输出间隔上限：与目标帧间隔取大，保证高帧率预设下静止输出不超过 60fps，
/// 又不会像旧 500ms 保活那样把帧率读数压到 2fps（真机反馈：看起来像卡住）。
const IDLE_REPEAT_MIN_INTERVAL: Duration = Duration::from_micros(16_700);
/// Phase 2：静止画面 VRR 最低刷新间隔（5 fps 保活）。
const VRR_IDLE_INTERVAL: Duration = Duration::from_millis(200);
/// Phase 2：静止时仍以 50ms 拍点轮询输入/变化，保证输入加速响应 < 100ms。
const VRR_IDLE_POLL: Duration = Duration::from_millis(50);
/// Phase 2：键鼠输入触发满帧突发的窗口（150ms）。
const VRR_INPUT_BOOST_MS: u64 = 150;
/// 活跃画面停止变化后额外输出的尾帧数，帮助编码器收敛最后残差块质量。
const TAIL_REPEAT_FRAMES: u32 = 3;
/// 节拍尾段的自旋窗口：先 `sleep` 到距拍点这么远，再用 `spin_loop` 补齐，
/// 保证 120fps（8.33ms 帧预算）下的亚毫秒精度——Windows 定时器即使 1ms 精度也会量化抖动。
const TICK_SPIN_TAIL: Duration = Duration::from_micros(1500);

#[derive(Debug, Clone, Copy)]
pub struct PipelineConfig {
    pub fps: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub bitrate_bps: u32,
    pub gop: u32,
    pub preference: EncoderPreference,
    pub pixel_format: PixelFormat,
    pub codec: VideoCodec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    Capture(CaptureError),
    Encode(EncodeError),
    Internal(String),
}

impl PipelineError {
    pub fn code(&self) -> &'static str {
        match self {
            PipelineError::Capture(e) => e.code(),
            PipelineError::Encode(e) => e.code(),
            PipelineError::Internal(_) => "pipeline_internal",
        }
    }
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipelineError::Capture(e) => write!(f, "{e}"),
            PipelineError::Encode(e) => write!(f, "{e}"),
            PipelineError::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// 固定容量、满了丢最旧的队列。
pub struct DropOldestQueue<T> {
    inner: Mutex<QueueInner<T>>,
    ready: Condvar,
    capacity: usize,
}

struct QueueInner<T> {
    items: VecDeque<T>,
    closed: bool,
}

impl<T> DropOldestQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                items: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    /// 入队；返回被丢弃的旧元素数（0 或 1）。
    pub fn push(&self, item: T) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let mut dropped = 0;
        while inner.items.len() >= self.capacity {
            inner.items.pop_front();
            dropped += 1;
        }
        inner.items.push_back(item);
        self.ready.notify_one();
        dropped
    }

    pub fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.ready.notify_all();
    }

    /// 阻塞取一个；队列关闭且已空返回 `None`。
    pub fn pop(&self, timeout: Duration) -> PopResult<T> {
        let mut inner = self.inner.lock().unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(item) = inner.items.pop_front() {
                return PopResult::Item(item);
            }
            if inner.closed {
                return PopResult::Closed;
            }
            let now = Instant::now();
            if now >= deadline {
                return PopResult::Timeout;
            }
            inner = self.ready.wait_timeout(inner, deadline - now).unwrap().0;
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub enum PopResult<T> {
    Item(T),
    Timeout,
    Closed,
}

struct Nv12Frame {
    #[cfg(windows)]
    texture: Option<Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>>,
    generation: u64,
    /// 采集该帧时 `encoder_reconfigure_seq` 的值，防止重配前的旧格式帧触发错误确认。
    reconfig_seq: u32,
    /// RD18：用 `Arc` 共享，静止画面复用缓存缓冲时**不再整帧深拷贝**
    /// （原来每帧一次 4K 12.4 MB / 2K 5.5 MB 的 memcpy）。
    data: Arc<Vec<u8>>,
    width: u32,
    height: u32,
    captured_at: Instant,
    queued_at: Instant,
    repeated: bool,
    format: PixelFormat,
    /// 本帧对应的编码色彩传递函数（P010 时为 PQ/HLG，NV12/YUV444 恒为 SDR）。
    hdr_transfer: HdrTransfer,
    sdr_white_nits: f32,
    max_display_nits: f32,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub duration_ms: u64,
    pub captured_fresh: u64,
    pub captured_repeated: u64,
    /// 静止画面 VFR 闲置跳过的拍数（未触发 BGRA→NV12 与编码）。
    pub skipped_idle: u64,
    pub queue_dropped: u64,
    pub encoded_frames: u64,
    pub keyframes: u64,
    pub encoded_bytes: u64,
    pub capture_recoveries: u64,
    pub capture_blocked_ms: u64,
    pub last_capture_error: Option<String>,
    pub encoder_restarts: u64,
    pub bitrate_rejections: u64,
    pub configured_bitrate_bps: u32,
    pub gpu_inputs: u64,
    pub gpu_fallback: Option<String>,
    pub capture_p95_ms: f64,
    pub conversion_p95_ms: f64,
    pub queue_p95_ms: f64,
    pub encoder_name: String,
    pub encoder_kind: String,
    /// RD17：实际生效的输入像素格式（`nv12` / `yuv444`）。
    pub pixel_format: String,
    /// RD17：编码器写进 SPS 的 `profile_idc`（例如 `0x64` = High、`0xf4` = High 4:4:4 Predictive）。
    pub sps_profile: Option<u8>,
    /// RD17：编码器写进 SPS 的 `chroma_format_idc`（1 = 4:2:0，3 = 4:4:4）。
    pub sps_chroma_format: Option<u32>,
    pub output_width: u32,
    pub output_height: u32,
    pub measured_fps: f64,
    pub measured_bitrate_kbps: f64,
    pub encode_call_avg_ms: f64,
    pub encode_call_p95_ms: f64,
    pub encode_call_max_ms: f64,
    /// 帧从采集到编码输出的端到端（本地）延迟。
    pub pipeline_latency_avg_ms: f64,
    pub pipeline_latency_p95_ms: f64,
}

#[derive(Default)]
struct Shared {
    disable_gpu: AtomicBool,
    stats: Mutex<Stats>,
    encode_ms: TimingWindow,
    latency_ms: TimingWindow,
    capture_ms: TimingWindow,
    conversion_ms: TimingWindow,
    queue_ms: TimingWindow,
    failure: Mutex<Option<PipelineError>>,
}

pub type SourceFactory = Box<dyn FnMut() -> Result<Box<dyn FrameSource>, CaptureError> + Send>;
pub type EncoderFactory =
    Box<dyn FnMut(&EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> + Send>;
pub type Sink = Box<dyn FnMut(&EncodedFrame) -> std::io::Result<()> + Send>;

/// 运行流水线直到 `duration` 到期或 `stop` 被置位；返回统计。
pub fn run(
    cfg: PipelineConfig,
    make_source: SourceFactory,
    make_encoder: EncoderFactory,
    sink: Sink,
    duration: Duration,
    stop: Arc<AtomicBool>,
) -> Result<Stats, PipelineError> {
    run_with_controls(
        cfg,
        make_source,
        make_encoder,
        sink,
        duration,
        stop,
        Arc::new(AtomicBool::new(false)),
    )
}

/// 运行流水线（带按需关键帧与动态码率/帧率控制，供 RD2/RD6 Host 使用）。
pub fn run_with_controls(
    cfg: PipelineConfig,
    make_source: SourceFactory,
    make_encoder: EncoderFactory,
    sink: Sink,
    duration: Duration,
    stop: Arc<AtomicBool>,
    keyframe_req: Arc<AtomicBool>,
) -> Result<Stats, PipelineError> {
    run_adaptive(
        cfg,
        make_source,
        make_encoder,
        sink,
        duration,
        stop,
        keyframe_req,
        Arc::new(AtomicU32::new(cfg.bitrate_bps)),
        Arc::new(AtomicU32::new(cfg.fps)),
    )
}

/// RD7 运行时动态流控参数：支持在不断连的前提下热切换分辨率上限、帧率、码率、编码器偏好与显示器源。
pub struct DynamicStreamControls {
    pub target_bitrate: Arc<AtomicU32>,
    pub target_fps: Arc<AtomicU32>,
    pub target_max_width: AtomicU32,
    pub target_max_height: AtomicU32,
    pub encoder_preference: Mutex<EncoderPreference>,
    /// 递增时触发采集线程重建 `FrameSource`（用于运行时热切显示器）。
    pub display_switch_seq: AtomicU32,
    /// 递增时触发编码线程排空并重建编码器（用于运行时切换硬/软编码偏好或帧率基准）。
    pub encoder_reconfigure_seq: AtomicU32,
    /// RD17：目标像素格式（清晰文字模式切 4:4:4）。采集线程据此选择 BGRA→NV12 / BGRA→YUV444，
    /// 编码线程在它变化时重建编码器；编码器不接受 4:4:4 时回落为 NV12 并写回这里。
    pub pixel_format: Arc<AtomicU32>,
    /// Phase 3：目标视频编码格式（H264/HEVC/AV1）。Viewer 回退浏览器时 Host 可将其降级为 H.264，
    /// 编码线程检测到变化后重建编码器；采集线程据此禁止向非 HEVC/AV1 会话提供 P010。
    pub codec: AtomicU32,
    /// RD18：运行期 live 指标，供 Host 的自适应控制器读取（读取方 `swap(0)` 清零）。
    /// 以前 `Stats` 只在流水线**结束时**返回，运行期 CPU 过载对 Host 完全不可见。
    /// RD21.14：窗口内编码耗时总和（微秒）与帧数——ABR 用均值判过载（最大值对偶发尖峰太敏感）。
    pub live_encode_us_sum: AtomicU64,
    pub live_encode_count: AtomicU32,
    /// RD21.19：窗口内新鲜帧计数（Host 据此判定静止并冻结 ABR，防静止泵振）。
    pub live_fresh_count: AtomicU64,
    pub live_queue_dropped: AtomicU64,
    /// Phase 2：双端协商启用本地硬件光标时为 true，采集端跳过把光标烘烤进视频帧。
    pub hide_video_cursor: AtomicBool,
    /// Phase 2：采集端检测到光标形状/显隐变更时推送给 Host 控制流发送。
    pub cursor_tx: Mutex<Option<tokio::sync::mpsc::Sender<crate::video::CursorShapeUpdate>>>,
    /// Phase 1：本会话是否已协商允许 P010/HDR 透传；未协商时拒绝切到 P010。
    pub allow_hdr_passthrough: AtomicBool,
    /// Phase 1：编码器实际生效结果与版本号（每次重建编码器后递增，Host 据此同步回报）。
    pub applied_seq: AtomicU64,
    pub applied_codec: AtomicU32,
    pub applied_pixel_format: AtomicU32,
    pub applied_transfer: AtomicU32,
    pub applied_fallback_reason: Mutex<Option<String>>,
    /// Phase 2 VRR：最近一次键鼠/手柄输入活动时间（epoch ms）。
    pub last_input_ms: AtomicU64,
    /// Phase 2：客户端显示峰值亮度目标（尼特，0=未知）。
    pub hdr_target_peak_nits: AtomicU32,
    /// Phase 2：是否注入动态 HDR 元数据（HDR10+ / HDR Vivid）。
    pub dynamic_hdr_metadata: AtomicBool,
    /// 当前是否因锁屏/安全桌面/显示器消失处于瞬态采集阻塞重试状态。
    pub capture_blocked: AtomicBool,
}

impl DynamicStreamControls {
    pub fn from_config(cfg: &PipelineConfig) -> Self {
        // 初始回报与协商请求保持一致：P010+HEVC 视作 HDR10，真实编码器打开后
        // encode_loop 会再次回报实际生效值（含失败回落原因）。
        let initial_transfer = if cfg.pixel_format == PixelFormat::P010
            && matches!(cfg.codec, VideoCodec::Hevc | VideoCodec::Av1)
        {
            HdrTransfer::Pq
        } else {
            HdrTransfer::Sdr
        };
        Self {
            target_bitrate: Arc::new(AtomicU32::new(cfg.bitrate_bps)),
            target_fps: Arc::new(AtomicU32::new(cfg.fps.max(1))),
            target_max_width: AtomicU32::new(cfg.max_width.max(320)),
            target_max_height: AtomicU32::new(cfg.max_height.max(240)),
            encoder_preference: Mutex::new(cfg.preference),
            display_switch_seq: AtomicU32::new(0),
            encoder_reconfigure_seq: AtomicU32::new(0),
            pixel_format: Arc::new(AtomicU32::new(cfg.pixel_format.code())),
            codec: AtomicU32::new(cfg.codec.code()),
            live_encode_us_sum: AtomicU64::new(0),
            live_fresh_count: AtomicU64::new(0),
            live_encode_count: AtomicU32::new(0),
            live_queue_dropped: AtomicU64::new(0),
            hide_video_cursor: AtomicBool::new(false),
            cursor_tx: Mutex::new(None),
            allow_hdr_passthrough: AtomicBool::new(false),
            applied_seq: AtomicU64::new(0),
            applied_codec: AtomicU32::new(cfg.codec.code()),
            applied_pixel_format: AtomicU32::new(cfg.pixel_format.code()),
            applied_transfer: AtomicU32::new(initial_transfer.code()),
            applied_fallback_reason: Mutex::new(None),
            last_input_ms: AtomicU64::new(0),
            hdr_target_peak_nits: AtomicU32::new(0),
            dynamic_hdr_metadata: AtomicBool::new(true),
            capture_blocked: AtomicBool::new(false),
        }
    }

    /// Phase 2：记录输入活动，开启 150ms 满帧突发窗口。
    pub fn note_input(&self) {
        self.last_input_ms
            .store(crate::transport::now_epoch_ms(), Ordering::Relaxed);
    }

    /// Phase 2：输入突发窗口内返回 true。
    pub fn input_boost_active(&self) -> bool {
        let last = self.last_input_ms.load(Ordering::Relaxed);
        if last == 0 {
            return false;
        }
        crate::transport::now_epoch_ms().saturating_sub(last) <= VRR_INPUT_BOOST_MS
    }

    pub fn set_applied(
        &self,
        codec: VideoCodec,
        pixel_format: PixelFormat,
        transfer: HdrTransfer,
        fallback_reason: Option<String>,
    ) {
        self.applied_codec.store(codec.code(), Ordering::Release);
        self.applied_pixel_format
            .store(pixel_format.code(), Ordering::Release);
        self.applied_transfer
            .store(transfer.code(), Ordering::Release);
        *self.applied_fallback_reason.lock().unwrap() = fallback_reason;
        self.applied_seq.fetch_add(1, Ordering::AcqRel);
    }

    /// 当前实际生效的 `(codec, pixel_format, hdr_transfer, fallback_reason, seq)`。
    pub fn applied_snapshot(&self) -> (VideoCodec, PixelFormat, HdrTransfer, Option<String>, u64) {
        let seq = self.applied_seq.load(Ordering::Acquire);
        let codec = match self.applied_codec.load(Ordering::Acquire) {
            1 => VideoCodec::Hevc,
            2 => VideoCodec::Av1,
            _ => VideoCodec::H264,
        };
        let fmt = PixelFormat::from_code(self.applied_pixel_format.load(Ordering::Acquire));
        let transfer = HdrTransfer::from_code(self.applied_transfer.load(Ordering::Acquire));
        let reason = self.applied_fallback_reason.lock().unwrap().clone();
        (codec, fmt, transfer, reason, seq)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_adaptive(
    cfg: PipelineConfig,
    make_source: SourceFactory,
    make_encoder: EncoderFactory,
    sink: Sink,
    duration: Duration,
    stop: Arc<AtomicBool>,
    keyframe_req: Arc<AtomicBool>,
    target_bitrate: Arc<AtomicU32>,
    target_fps: Arc<AtomicU32>,
) -> Result<Stats, PipelineError> {
    let controls = Arc::new(DynamicStreamControls {
        target_bitrate,
        target_fps,
        target_max_width: AtomicU32::new(cfg.max_width.max(320)),
        target_max_height: AtomicU32::new(cfg.max_height.max(240)),
        encoder_preference: Mutex::new(cfg.preference),
        display_switch_seq: AtomicU32::new(0),
        encoder_reconfigure_seq: AtomicU32::new(0),
        pixel_format: Arc::new(AtomicU32::new(cfg.pixel_format.code())),
        codec: AtomicU32::new(cfg.codec.code()),
        live_encode_us_sum: AtomicU64::new(0),
        live_fresh_count: AtomicU64::new(0),
        live_encode_count: AtomicU32::new(0),
        live_queue_dropped: AtomicU64::new(0),
        hide_video_cursor: AtomicBool::new(false),
        cursor_tx: Mutex::new(None),
        allow_hdr_passthrough: AtomicBool::new(false),
        applied_seq: AtomicU64::new(0),
        applied_codec: AtomicU32::new(cfg.codec.code()),
        applied_pixel_format: AtomicU32::new(cfg.pixel_format.code()),
        applied_transfer: AtomicU32::new(
            if cfg.pixel_format == PixelFormat::P010
                && matches!(cfg.codec, VideoCodec::Hevc | VideoCodec::Av1)
            {
                HdrTransfer::Pq.code()
            } else {
                HdrTransfer::Sdr.code()
            },
        ),
        applied_fallback_reason: Mutex::new(None),
        last_input_ms: AtomicU64::new(0),
        hdr_target_peak_nits: AtomicU32::new(0),
        dynamic_hdr_metadata: AtomicBool::new(true),
        capture_blocked: AtomicBool::new(false),
    });
    run_dynamic(
        cfg,
        make_source,
        make_encoder,
        sink,
        duration,
        stop,
        keyframe_req,
        controls,
    )
}

/// RD7 完整动态推流流水线：支持运行时热切显示器、分辨率、帧率、码率与编码器策略。
#[allow(clippy::too_many_arguments)]
pub fn run_dynamic(
    cfg: PipelineConfig,
    mut make_source: SourceFactory,
    make_encoder: EncoderFactory,
    sink: Sink,
    duration: Duration,
    stop: Arc<AtomicBool>,
    keyframe_req: Arc<AtomicBool>,
    controls: Arc<DynamicStreamControls>,
) -> Result<Stats, PipelineError> {
    let shared = Arc::new(Shared::default());
    let queue: Arc<DropOldestQueue<Nv12Frame>> = Arc::new(DropOldestQueue::new(2));
    let started = Instant::now();

    // 先同步建一次采集源。非瞬态错误（非交互会话 / 平台不支持 / OS 错误）立即返回，
    // 不白起线程；**瞬态错误**（被控端锁屏/安全桌面，或本机交互会话被远程桌面会话接管、
    // 会话一断 DXGI 输出整体消失 → `NoSuchDisplay`）则在本会话内退避重试：等桌面恢复
    // 后自动开始出帧，而不是让查看器整个会话一直 0 帧（只能看到“等待首帧”）。
    let mut backoff = Duration::from_millis(200);
    let first_source = loop {
        match make_source() {
            Ok(src) => {
                controls.capture_blocked.store(false, Ordering::Release);
                break src;
            }
            Err(e) if is_transient_source_error(&e) => {
                controls.capture_blocked.store(true, Ordering::Release);
                if sleep_unless_stopped(stop.as_ref(), backoff) {
                    return Err(PipelineError::Capture(e));
                }
                backoff = (backoff * 2).min(Duration::from_secs(1));
            }
            Err(e) => return Err(PipelineError::Capture(e)),
        }
    };

    // Windows 下将系统时钟精度临时提升到 1ms，消除默认 15.625ms 节拍量化造成的帧间隔抖动。
    #[cfg(windows)]
    let _timer_guard = crate::win::HighResTimerGuard::acquire(1);

    #[cfg_attr(not(windows), allow(unused_mut, clippy::never_loop))]
    let capture = {
        let (shared, queue, stop, keyframe_req, ctrls) = (
            shared.clone(),
            queue.clone(),
            stop.clone(),
            keyframe_req.clone(),
            controls.clone(),
        );
        std::thread::Builder::new()
            .name("mrd-capture-sup".into())
            .spawn(move || {
                let mut cur_source: Option<Box<dyn FrameSource>> = Some(first_source);
                let mut cur_make = make_source;
                let mut cur_gen = 0u64;
                let mut cur_blocked_since: Option<Instant> = None;
                let mut cur_backoff = Duration::from_millis(100);
                let mut last_recover_log: Option<Instant> = None;
                loop {
                    let (shared_w, queue_w, stop_w, kf_w, ctrls_w) = (
                        shared.clone(),
                        queue.clone(),
                        stop.clone(),
                        keyframe_req.clone(),
                        ctrls.clone(),
                    );
                    let worker = std::thread::Builder::new()
                        .name("mrd-capture".into())
                        .spawn(move || {
                            capture_loop(
                                cfg,
                                cur_source,
                                cur_make,
                                shared_w,
                                queue_w,
                                stop_w,
                                kf_w,
                                ctrls_w,
                                cur_gen,
                                cur_blocked_since,
                                cur_backoff,
                                last_recover_log,
                            )
                        });
                    let exit = match worker {
                        Ok(handle) => match handle.join() {
                            Ok(exit) => exit,
                            Err(_) => {
                                fail(
                                    &shared,
                                    &stop,
                                    PipelineError::Internal("capture thread panicked".into()),
                                );
                                break;
                            }
                        },
                        Err(e) => {
                            fail(&shared, &stop, PipelineError::Internal(e.to_string()));
                            break;
                        }
                    };
                    match exit {
                        CaptureExit::Done => break,
                        #[cfg(windows)]
                        CaptureExit::Respawn {
                            make_source,
                            generation,
                            blocked_since,
                            backoff,
                            last_log,
                        } => {
                            if stop.load(Ordering::Relaxed) {
                                if let Some(since) = blocked_since {
                                    shared.stats.lock().unwrap().capture_blocked_ms +=
                                        since.elapsed().as_millis() as u64;
                                }
                                break;
                            }
                            cur_source = None;
                            cur_make = make_source;
                            cur_gen = generation;
                            cur_blocked_since = blocked_since;
                            cur_backoff = backoff;
                            last_recover_log = last_log;
                        }
                    }
                }
            })
            .map_err(|e| PipelineError::Internal(e.to_string()))?
    };
    let encode = {
        let (shared, queue, stop, ctrls) = (
            shared.clone(),
            queue.clone(),
            stop.clone(),
            controls.clone(),
        );
        std::thread::Builder::new()
            .name("mrd-encode".into())
            .spawn(move || {
                encode_loop(
                    cfg,
                    make_encoder,
                    sink,
                    shared,
                    queue,
                    stop,
                    keyframe_req,
                    ctrls,
                    started,
                )
            })
            .map_err(|e| PipelineError::Internal(e.to_string()))?
    };

    while started.elapsed() < duration && !stop.load(Ordering::Relaxed) {
        if shared.failure.lock().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = capture.join();
    queue.close();
    let _ = encode.join();

    if let Some(err) = shared.failure.lock().unwrap().take() {
        return Err(err);
    }
    let mut stats = shared.stats.lock().unwrap().clone();
    stats.duration_ms = started.elapsed().as_millis() as u64;
    let secs = (stats.duration_ms as f64 / 1000.0).max(0.001);
    stats.measured_fps = stats.encoded_frames as f64 / secs;
    stats.measured_bitrate_kbps = stats.encoded_bytes as f64 * 8.0 / secs / 1000.0;
    stats.capture_p95_ms = shared.capture_ms.summary().1;
    stats.conversion_p95_ms = shared.conversion_ms.summary().1;
    stats.queue_p95_ms = shared.queue_ms.summary().1;
    (
        stats.encode_call_avg_ms,
        stats.encode_call_p95_ms,
        stats.encode_call_max_ms,
    ) = shared.encode_ms.summary();
    let (avg, p95, _) = shared.latency_ms.summary();
    stats.pipeline_latency_avg_ms = avg;
    stats.pipeline_latency_p95_ms = p95;
    Ok(stats)
}

#[derive(Default)]
struct TimingWindow(Mutex<VecDeque<f64>>);
impl TimingWindow {
    fn record(&self, elapsed: Duration) {
        let mut samples = self.0.lock().unwrap();
        if samples.len() == 4096 {
            samples.pop_front();
        }
        samples.push_back(elapsed.as_secs_f64() * 1000.0);
    }
    fn summary(&self) -> (f64, f64, f64) {
        summarize(self.0.lock().unwrap().make_contiguous())
    }
}

fn summarize(values: &mut [f64]) -> (f64, f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    let p95 = values[((values.len() as f64 * 0.95) as usize).min(values.len() - 1)];
    (avg, p95, *values.last().unwrap())
}

/// BGRA → 目标格式的平面缓冲（NV12 或 YUV444）。
fn convert_bgra(frame: &crate::video::BgraFrame, w: u32, h: u32, fmt: PixelFormat) -> Vec<u8> {
    let mut buf = Vec::new();
    match fmt {
        PixelFormat::Nv12 => bgra_to_nv12(frame, w, h, &mut buf),
        PixelFormat::Yuv444 => bgra_to_yuv444(frame, w, h, &mut buf),
        // Phase 4：P010 需要 10 位源；仅有 8 位 BGRA 时退化为 NV12→P010 扩展
        // （每采样左移 8 位到 16 位容器），保证流水线不因格式缺失而卡死。
        PixelFormat::P010 => {
            let mut nv12 = Vec::new();
            bgra_to_nv12(frame, w, h, &mut nv12);
            expand_nv12_to_p010(&nv12, w, h, &mut buf);
        }
    }
    buf
}

/// Phase 4：8 位 NV12 → P010 的容器扩展（值 <<8 落到 16 位容器高字节）。
/// 仅在「协商要 P010 但源只有 8 位」时兜底，正常 HDR 路径走 `Rgba10Frame`。
fn expand_nv12_to_p010(nv12: &[u8], w: u32, h: u32, out: &mut Vec<u8>) {
    let px = w as usize * h as usize;
    out.resize(px * 3, 0);
    let need = px * 3 / 2;
    if nv12.len() < need {
        return;
    }
    // Y 平面
    for (i, &v) in nv12[..px].iter().enumerate() {
        let u16v = (v as u16) << 8;
        out[i * 2] = u16v as u8;
        out[i * 2 + 1] = (u16v >> 8) as u8;
    }
    // UV 交错平面
    for (i, &v) in nv12[px..need].iter().enumerate() {
        let u16v = (v as u16) << 8;
        out[px * 2 + i * 2] = u16v as u8;
        out[px * 2 + i * 2 + 1] = (u16v >> 8) as u8;
    }
}

/// Phase 4：HDR 源帧转换分发。
/// - Viewer 协商 P010 且编码器支持 → `rgba10_to_p010_bt2020`（透传）；
/// - 否则 → `rgba10_to_nv12_hdr`（HDR→SDR 色调映射后按 NV12）。
pub fn convert_hdr_frame(
    frame10: &crate::video::Rgba10Frame,
    w: u32,
    h: u32,
    target: PixelFormat,
    peak_nits: f32,
) -> Vec<u8> {
    let mut buf = Vec::new();
    match target {
        PixelFormat::P010 => crate::video::rgba10_to_p010_bt2020(frame10, w, h, &mut buf),
        _ => crate::video::rgba10_to_nv12_hdr(frame10, w, h, peak_nits, &mut buf),
    }
    buf
}

fn fail(shared: &Shared, stop: &AtomicBool, err: PipelineError) {
    let mut slot = shared.failure.lock().unwrap();
    if slot.is_none() {
        *slot = Some(err);
    }
    stop.store(true, Ordering::Relaxed);
}

/// 采集源错误里可以在会话内退避重试的一类：`CaptureError::recoverable()`
/// （`AccessLost` / `SecureDesktop` / `Busy`）加上 `NoSuchDisplay`。
///
/// `NoSuchDisplay` 保留了 `recoverable() == false` 的原语义（用户显式选了不存在的显示器
/// 属于配置问题）；但被控端交互会话由远程桌面会话（RDP / 串流 / 远程控制软件）接管时，
/// 会话一断开 DXGI 输出会整体消失，重连/解锁后同一 `display 0` 又会出现——这是**瞬态**
/// 故障，必须等它回来，而不是把整个查看器会话判死（旧行为：会话一启动就 Err →
/// 宿主只写 last_error、视频线程退出 → 该会话永远 0 帧）。
fn is_transient_source_error(e: &CaptureError) -> bool {
    e.recoverable() || matches!(e, CaptureError::NoSuchDisplay(_))
}

/// 可被 `stop` 打断的退避等待（20ms 粒度检查停止标志）。返回 `true` 表示等待期间收到 stop。
fn sleep_unless_stopped(stop: &AtomicBool, dur: Duration) -> bool {
    let until = Instant::now() + dur;
    loop {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            return false;
        }
        std::thread::sleep((until - now).min(Duration::from_millis(20)));
    }
}

enum CaptureExit {
    Done,
    #[cfg(windows)]
    Respawn {
        make_source: SourceFactory,
        generation: u64,
        blocked_since: Option<Instant>,
        backoff: Duration,
        last_log: Option<Instant>,
    },
}

#[allow(clippy::too_many_arguments)]
fn capture_loop(
    _cfg: PipelineConfig,
    mut source: Option<Box<dyn FrameSource>>,
    mut make_source: SourceFactory,
    shared: Arc<Shared>,
    queue: Arc<DropOldestQueue<Nv12Frame>>,
    stop: Arc<AtomicBool>,
    keyframe_req: Arc<AtomicBool>,
    controls: Arc<DynamicStreamControls>,
    mut generation: u64,
    mut blocked_since: Option<Instant>,
    mut backoff: Duration,
    mut last_recover_log: Option<Instant>,
) -> CaptureExit {
    let mut next_tick = Instant::now();
    #[cfg(windows)]
    let seen_display_seq = controls.display_switch_seq.load(Ordering::Acquire);
    #[cfg(not(windows))]
    let mut seen_display_seq = controls.display_switch_seq.load(Ordering::Acquire);
    #[cfg(windows)]
    let allow_gpu = std::env::var_os("MRD_DISABLE_GPU_PIPELINE").is_none();
    let mut seen_reconfig_seq = controls.encoder_reconfigure_seq.load(Ordering::Acquire);
    let mut cached_nv12: Option<(u32, u32, Arc<Vec<u8>>, PixelFormat)> = None;
    let mut last_emitted_at: Option<Instant> = None;
    let mut last_dims: (u32, u32) = (0, 0);
    let mut consecutive_unchanged: u32 = 0;
    // Wave 4：空闲跳帧后的等待属于「低频探测」，直接整段睡眠，不做尾段自旋占用 CPU。
    let mut idle_poll = false;

    while !stop.load(Ordering::Relaxed) {
        if source.is_none() {
            match make_source() {
                Ok(new_source) => {
                    if let Some(since) = blocked_since.take() {
                        shared.stats.lock().unwrap().capture_blocked_ms +=
                            since.elapsed().as_millis() as u64;
                    }
                    controls.capture_blocked.store(false, Ordering::Release);
                    keyframe_req.store(true, Ordering::Release);
                    source = Some(new_source);
                    cached_nv12 = None;
                    last_emitted_at = None;
                    consecutive_unchanged = 0;
                    backoff = Duration::from_millis(100);
                    next_tick = Instant::now();
                    crate::log_diag(&format!(
                        "[rd-capture] capture source recovered (gen={generation})"
                    ));
                }
                Err(e2) if is_transient_source_error(&e2) => {
                    controls.capture_blocked.store(true, Ordering::Release);
                    blocked_since.get_or_insert_with(Instant::now);
                    {
                        let mut stats = shared.stats.lock().unwrap();
                        stats.last_capture_error = Some(format!("{}: {e2}", e2.code()));
                    }
                    if last_recover_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                        last_recover_log = Some(Instant::now());
                        crate::log_diag(&format!(
                            "[rd-capture] make_source transient error ({}): {e2}",
                            e2.code()
                        ));
                    }
                    if sleep_unless_stopped(stop.as_ref(), backoff) {
                        break;
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(1));
                    #[cfg(windows)]
                    return CaptureExit::Respawn {
                        make_source,
                        generation,
                        blocked_since,
                        backoff,
                        last_log: last_recover_log,
                    };
                    #[cfg(not(windows))]
                    continue;
                }
                Err(e2) => {
                    fail(&shared, &stop, PipelineError::Capture(e2));
                    if let Some(since) = blocked_since.take() {
                        shared.stats.lock().unwrap().capture_blocked_ms +=
                            since.elapsed().as_millis() as u64;
                    }
                    return CaptureExit::Done;
                }
            }
        }
        let cur_seq = controls.display_switch_seq.load(Ordering::Acquire);
        if cur_seq != seen_display_seq {
            // 先释放旧采集源再创建新采集源，避免同一输出同时持有两份 DXGI Duplication。
            drop(source.take());
            generation = generation.wrapping_add(2);
            #[cfg(windows)]
            return CaptureExit::Respawn {
                make_source,
                generation,
                blocked_since,
                backoff: Duration::from_millis(100),
                last_log: last_recover_log,
            };
            #[cfg(not(windows))]
            {
                seen_display_seq = cur_seq;
                cached_nv12 = None;
                last_emitted_at = None;
                consecutive_unchanged = 0;
                next_tick = Instant::now();
                continue;
            }
        }
        let fps = controls.target_fps.load(Ordering::Relaxed).clamp(1, 144);
        let interval = Duration::from_micros(1_000_000 / fps as u64);
        // 1) RD18：按拍点节流后再取帧。
        //    修复前这里只把「距下一拍的剩余时间」当作 `next_frame` 的超时，且仅在
        //    `FrameStatus::Unchanged` 时才提前 `continue`——**`Fresh` 帧会被全速处理**，
        //    于是画面持续变化时实际采集/编码帧率 = 源刷新率，`target_fps` 形同虚设
        //    （144Hz 屏上设 30fps 也会按 144fps 编码，码控与码率全部失真）。
        //    现在先睡到拍点（尾段自旋补齐），再用 `next_frame(0)` 非阻塞取最新画面：
        //    既严格限制帧率上限，也不做多余的全画面拷贝。
        let now = Instant::now();
        if !idle_poll && next_tick > now + interval * 2 {
            // 异常漂移保护：拍点不可能比现在晚两帧以上（空闲探测拍点允许更远，见 idle_poll）。
            next_tick = now;
        }
        let wait = next_tick.saturating_duration_since(now);
        if idle_poll {
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
            idle_poll = false;
        } else {
            if wait > TICK_SPIN_TAIL {
                std::thread::sleep(wait - TICK_SPIN_TAIL);
            }
            while Instant::now() < next_tick {
                std::hint::spin_loop();
            }
        }
        let capture_start = Instant::now();
        let src_ref = source.as_mut().expect("source present");
        src_ref.set_hide_video_cursor(controls.hide_video_cursor.load(Ordering::Relaxed));
        // 事件驱动短等 VBlank（2–6ms）：若 DWM 刚好在拍点后 1–2ms 提交新帧，立即唤醒不再白等一整帧；
        // 同时仍由 next_tick 严格约束 target_fps 上限，避免高刷屏超出设定帧率。
        let vblank_wait_ms = if consecutive_unchanged > 0 {
            (interval.as_millis() as u32 / 3).clamp(2, 6)
        } else {
            0
        };
        #[cfg(windows)]
        let status = {
            let gpu_ok = allow_gpu
                && !shared.disable_gpu.load(Ordering::Acquire)
                && *controls.encoder_preference.lock().unwrap() != EncoderPreference::Software;
            src_ref
                .gpu_mode(gpu_ok)
                .and_then(|_| src_ref.next_frame(vblank_wait_ms))
        };
        #[cfg(not(windows))]
        let status = src_ref.next_frame(vblank_wait_ms);
        shared.capture_ms.record(capture_start.elapsed());

        if let Some(cur) = src_ref.take_cursor_shape() {
            if let Some(tx) = controls.cursor_tx.lock().unwrap().as_ref() {
                let _ = tx.try_send(cur);
            }
        }

        match status {
            Ok(status) => {
                if let Some(since) = blocked_since.take() {
                    shared.stats.lock().unwrap().capture_blocked_ms +=
                        since.elapsed().as_millis() as u64;
                }
                backoff = Duration::from_millis(100);
                let now = Instant::now();
                let src_ro = source.as_ref().expect("source present");
                if !src_ro.has_frame() {
                    // 还没拿到过任何画面：继续等，不发黑帧。
                    next_tick = now + interval;
                    continue;
                }
                let frame = src_ro.frame();
                let max_w = controls.target_max_width.load(Ordering::Relaxed).max(320);
                let max_h = controls.target_max_height.load(Ordering::Relaxed).max(240);
                let (w, h) = fit_even(frame.width, frame.height, max_w, max_h);
                if w == 0 || h == 0 {
                    next_tick = now + interval;
                    continue;
                }
                let cur_reconfig = controls.encoder_reconfigure_seq.load(Ordering::Acquire);
                let repeated = status == FrameStatus::Unchanged;
                if repeated {
                    let input_boosted = controls.input_boost_active();
                    let idle_interval = if input_boosted {
                        interval.max(IDLE_REPEAT_MIN_INTERVAL)
                    } else {
                        interval.max(VRR_IDLE_INTERVAL)
                    };
                    let urgent = last_emitted_at.is_none()
                        || consecutive_unchanged < TAIL_REPEAT_FRAMES
                        || keyframe_req.load(Ordering::Acquire)
                        || cur_reconfig != seen_reconfig_seq
                        || (w, h) != last_dims
                        || last_emitted_at.is_some_and(|t| {
                            // 80% 阈值吸收节拍抖动，避免每隔一拍就跳帧导致帧率读数锯齿。
                            now.duration_since(t) >= idle_interval * 4 / 5
                        });
                    consecutive_unchanged = consecutive_unchanged.saturating_add(1);
                    if !urgent {
                        shared.stats.lock().unwrap().skipped_idle += 1;
                        // Wave 4：空闲探测间隔取 VRR_IDLE_POLL 与正常拍点间隔的较大值，避免高帧率下
                        // 以拍点频率空转唤醒；并标记整段睡眠不做尾段自旋。
                        next_tick = now + VRR_IDLE_POLL.max(interval);
                        idle_poll = true;
                        continue;
                    }
                } else {
                    consecutive_unchanged = 0;
                }

                // RD17：目标像素格式变化（清晰文字模式）时丢弃缓存缓冲，按新格式重转。
                // RD21.5：缓存复用只允许用于「画面未变」的重复帧；Fresh 帧必须重新转换，
                // 否则尺寸/格式不变时旧像素会被无限复用、画面冻在首帧（真机症状：2fps 幻灯片 + 输入看似无效）。
                let mut format =
                    PixelFormat::from_code(controls.pixel_format.load(Ordering::Relaxed));
                // Phase 1：HDR 源（scRGB FP16 或 10 位帧）才允许 P010 透传；源为 SDR 或编码
                // 不是 HEVC 时自动复位为 NV12（HEVC 10 位能力只挂在 HEVC 上）。
                let hdr10 = src_ro.frame10();
                // GPU 直通采集时像素留在 D3D11 纹理里，BgraFrame::scrgb/frame10 均为空；
                // 需要检查采集纹理本身是否为 HDR 格式（FP16 scRGB / R10G10B10A2）。
                #[cfg(windows)]
                let gpu_texture_hdr = src_ro.texture().is_some() && src_ro.texture_is_hdr();
                #[cfg(not(windows))]
                let gpu_texture_hdr = false;
                let source_is_hdr = frame.scrgb.is_some() || hdr10.is_some() || gpu_texture_hdr;
                if format == PixelFormat::P010
                    && (!controls.allow_hdr_passthrough.load(Ordering::Acquire)
                        || (!source_is_hdr && !frame.gdi_fallback)
                        || !matches!(
                            VideoCodec::from_code(controls.codec.load(Ordering::Acquire)),
                            VideoCodec::Hevc | VideoCodec::Av1
                        ))
                {
                    format = PixelFormat::Nv12;
                    controls
                        .pixel_format
                        .store(format.code(), Ordering::Release);
                }
                let hdr_info = frame.hdr;
                let hdr_transfer = if format == PixelFormat::P010 {
                    if hdr_info.is_hlg {
                        HdrTransfer::Hlg
                    } else {
                        HdrTransfer::Pq
                    }
                } else {
                    HdrTransfer::Sdr
                };
                let sdr_white_nits = hdr_info.sdr_white_nits.max(80.0);
                let max_display_nits = hdr_info.effective_peak_nits();
                let cached = if repeated {
                    cached_nv12
                        .as_ref()
                        .filter(|(cw, ch, _, cf)| *cw == w && *ch == h && *cf == format)
                        .map(|(cw, ch, buf, cf)| (*cw, *ch, Arc::clone(buf), *cf))
                } else {
                    None
                };
                // 非重复帧若源提供了脏矩形且未缩放，可在上一帧转换缓存上做区域增量
                // 更新，避免 4:4:4 / CPU NV12 路径整帧重算。
                let partial_base = if !repeated
                    && frame.scrgb.is_none()
                    && hdr10.is_none()
                    && w == frame.width
                    && h == frame.height
                {
                    source
                        .as_ref()
                        .expect("source present")
                        .dirty_rect()
                        .and_then(|rect| {
                            if rect.is_empty() {
                                return None;
                            }
                            let cache_matches =
                                cached_nv12.as_ref().is_some_and(|(cw, ch, _, cf)| {
                                    *cw == w && *ch == h && *cf == format
                                });
                            if !cache_matches {
                                return None;
                            }
                            // Wave 5：把缓存所有权直接交给增量转换，避免持有额外 Arc 引用导致
                            // `Arc::make_mut` 在每次脏区更新时复制整帧 NV12。
                            cached_nv12.take().map(|(_, _, buf, _)| (rect, buf))
                        })
                } else {
                    None
                };
                #[cfg(windows)]
                // GPU 转换器支持 BGRA/scRGB → NV12/P010/AYUV 4:4:4。
                let texture = source.as_ref().expect("source present").texture();
                #[cfg(windows)]
                let gpu = texture.is_some()
                    && matches!(
                        format,
                        PixelFormat::Nv12 | PixelFormat::P010 | PixelFormat::Yuv444
                    );
                #[cfg(not(windows))]
                let gpu = false;
                let data: Arc<Vec<u8>> = if gpu {
                    cached_nv12 = None;
                    Arc::default()
                } else {
                    match cached {
                        // 静止画面且复用有效：只加引用计数，不拷贝像素。
                        Some((_, _, buf, _)) => buf,
                        None => {
                            let conversion_start = Instant::now();
                            if let Some((rect, base)) = partial_base {
                                let mut next = base;
                                let buf: &mut Vec<u8> = Arc::make_mut(&mut next);
                                if crate::video::bgra_to_region(
                                    frame,
                                    w,
                                    h,
                                    format,
                                    rect,
                                    buf.as_mut_slice(),
                                ) {
                                    shared.conversion_ms.record(conversion_start.elapsed());
                                    cached_nv12 = Some((w, h, Arc::clone(&next), format));
                                    next
                                } else {
                                    let fresh = Arc::new(convert_bgra(frame, w, h, format));
                                    shared.conversion_ms.record(conversion_start.elapsed());
                                    cached_nv12 = Some((w, h, Arc::clone(&fresh), format));
                                    fresh
                                }
                            } else {
                                let fresh = Arc::new(if let Some(sc) = frame.scrgb.as_ref() {
                                    let mut out = Vec::new();
                                    if format == PixelFormat::P010 {
                                        crate::video::scrgb_to_p010(
                                            sc,
                                            w,
                                            h,
                                            hdr_transfer,
                                            &mut out,
                                        );
                                    } else {
                                        crate::video::scrgb_to_nv12(sc, w, h, &hdr_info, &mut out);
                                    }
                                    out
                                } else if let Some(f10) = hdr10 {
                                    convert_hdr_frame(f10, w, h, format, max_display_nits)
                                } else {
                                    convert_bgra(frame, w, h, format)
                                });
                                shared.conversion_ms.record(conversion_start.elapsed());
                                cached_nv12 = Some((w, h, Arc::clone(&fresh), format));
                                fresh
                            }
                        }
                    }
                };
                last_emitted_at = Some(now);
                last_dims = (w, h);
                seen_reconfig_seq = cur_reconfig;
                if controls.capture_blocked.load(Ordering::Relaxed) {
                    controls.capture_blocked.store(false, Ordering::Release);
                }

                let dropped = queue.push(Nv12Frame {
                    #[cfg(windows)]
                    texture,
                    generation: generation | u64::from(gpu),
                    reconfig_seq: cur_reconfig,
                    data,
                    width: w,
                    height: h,
                    captured_at: now,
                    queued_at: Instant::now(),
                    repeated,
                    format,
                    hdr_transfer,
                    sdr_white_nits,
                    max_display_nits,
                });
                if dropped > 0 {
                    // RD18：采集侧丢帧 = 编码跟不上，Host 的自适应必须看得见。
                    controls
                        .live_queue_dropped
                        .fetch_add(dropped as u64, Ordering::Relaxed);
                }
                {
                    let mut stats = shared.stats.lock().unwrap();
                    if repeated {
                        stats.captured_repeated += 1;
                    } else {
                        stats.captured_fresh += 1;
                        controls.live_fresh_count.fetch_add(1, Ordering::Relaxed);
                    }
                    stats.queue_dropped += dropped as u64;
                }
                next_tick += interval;
                if next_tick + interval * 4 < Instant::now() {
                    next_tick = Instant::now() + interval; // 落后太多：丢弃节拍，不追帧
                }
            }
            Err(e) if is_transient_source_error(&e) => {
                // 先销毁旧采集源（释放 DXGI OutputDuplication / D3D11 设备）再退避重建，
                // 并在 Windows 下退出当前工作线程，由监督线程在全新 OS 线程上重附着桌面并打开新源。
                drop(source.take());
                controls.capture_blocked.store(true, Ordering::Release);
                blocked_since.get_or_insert_with(Instant::now);
                {
                    let mut stats = shared.stats.lock().unwrap();
                    stats.capture_recoveries += 1;
                    stats.last_capture_error = Some(format!("{}: {e}", e.code()));
                }
                if last_recover_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                    last_recover_log = Some(Instant::now());
                    crate::log_diag(&format!(
                        "[rd-capture] capture error ({}): {e}; dropping source to recover",
                        e.code()
                    ));
                }
                if sleep_unless_stopped(stop.as_ref(), backoff) {
                    break;
                }
                backoff = (backoff * 2).min(Duration::from_secs(1));
                generation = generation.wrapping_add(2);
                #[cfg(windows)]
                return CaptureExit::Respawn {
                    make_source,
                    generation,
                    blocked_since,
                    backoff,
                    last_log: last_recover_log,
                };
                #[cfg(not(windows))]
                {
                    cached_nv12 = None;
                    next_tick = Instant::now();
                }
            }
            Err(e) => {
                fail(&shared, &stop, PipelineError::Capture(e));
                if let Some(since) = blocked_since.take() {
                    shared.stats.lock().unwrap().capture_blocked_ms +=
                        since.elapsed().as_millis() as u64;
                }
                return CaptureExit::Done;
            }
        }
    }
    if let Some(since) = blocked_since {
        shared.stats.lock().unwrap().capture_blocked_ms += since.elapsed().as_millis() as u64;
    }
    CaptureExit::Done
}

/// Phase 2：判断编码器输入像素格式是否为 HDR（P010）。
fn accepted_pixel_is_hdr(p: PixelFormat) -> bool {
    p == PixelFormat::P010
}

#[allow(clippy::too_many_arguments)]
fn encode_loop(
    _cfg: PipelineConfig,
    mut make_encoder: EncoderFactory,
    mut sink: Sink,
    shared: Arc<Shared>,
    queue: Arc<DropOldestQueue<Nv12Frame>>,
    stop: Arc<AtomicBool>,
    keyframe_req: Arc<AtomicBool>,
    controls: Arc<DynamicStreamControls>,
    stream_start: Instant,
) {
    let mut encoder: Option<Box<dyn Encoder>> = None;
    let mut current: (u32, u32) = (0, 0);
    let mut active_fps: u32 = 0;
    let mut active_transfer = HdrTransfer::Sdr;
    let mut active_codec: Option<VideoCodec> = None;
    let mut applied_bitrate = 0;
    let mut active_generation = None;
    #[cfg(windows)]
    let mut pending_gpu = 0;
    let mut rejected_at: Option<Instant> = None;
    let mut seen_reconfig_seq = controls.encoder_reconfigure_seq.load(Ordering::Acquire);
    let mut last_pts_100ns: i64 = -1;
    let mut encoder_emitted_any = false;
    let mut hw_fallback_to_sw = false;

    loop {
        let frame = match queue.pop(Duration::from_millis(100)) {
            PopResult::Item(frame) => frame,
            PopResult::Timeout => {
                if stop.load(Ordering::Relaxed) && queue.is_empty() {
                    break;
                }
                continue;
            }
            PopResult::Closed => break,
        };

        shared.queue_ms.record(frame.queued_at.elapsed());
        #[cfg(windows)]
        if frame.texture.is_some()
            && (shared.disable_gpu.load(Ordering::Acquire)
                || *controls.encoder_preference.lock().unwrap() == EncoderPreference::Software)
        {
            continue;
        }
        let cur_reconfig = controls.encoder_reconfigure_seq.load(Ordering::Acquire);
        let live_codec = VideoCodec::from_code(controls.codec.load(Ordering::Acquire));
        let cur_fps = controls.target_fps.load(Ordering::Relaxed).clamp(1, 144);
        let want_br = controls
            .target_bitrate
            .load(Ordering::Relaxed)
            .clamp(500_000, 100_000_000);
        if want_br == applied_bitrate {
            rejected_at = None;
        }
        // 仅当分辨率/格式/编码/HDR/显式重配变化，或目标帧率相对当前编码器变化超过 25% 时才重建；
        // 小幅 ABR fps_cap 波动由采集节拍控制，避免反复销毁重建编码器引入卡顿与额外 IDR。
        let fps_shift_large = active_fps > 0 && cur_fps.abs_diff(active_fps) * 4 > active_fps;
        let need_rebuild = encoder
            .as_ref()
            .is_none_or(|e| e.pixel_format() != frame.format)
            || active_codec != Some(live_codec)
            || active_transfer != frame.hdr_transfer
            || current != (frame.width, frame.height)
            || fps_shift_large
            || active_generation != Some(frame.generation)
            || (cur_reconfig != seen_reconfig_seq && frame.reconfig_seq == cur_reconfig)
            || rejected_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(3));
        if need_rebuild {
            seen_reconfig_seq = cur_reconfig;
            active_fps = cur_fps;
            if let Some(mut old) = encoder.take() {
                // 分辨率或编码策略变化：排空旧编码器再换。
                if let Ok(rest) = old.flush() {
                    for out in rest {
                        write_out(&shared, &mut sink, &out, &stop);
                    }
                }
                shared.stats.lock().unwrap().encoder_restarts += 1;
            }
            let cur_br = want_br;
            let cur_pref = *controls.encoder_preference.lock().unwrap();
            let effective_pref = if cur_pref == EncoderPreference::Auto && hw_fallback_to_sw {
                EncoderPreference::Software
            } else {
                cur_pref
            };
            let mut ec = EncoderConfig {
                width: frame.width,
                height: frame.height,
                fps: cur_fps,
                bitrate_bps: cur_br,
                gop: cur_fps.saturating_mul(30).max(1),
                preference: effective_pref,
                pixel_format: frame.format,
                codec: live_codec,
                hdr_transfer: frame.hdr_transfer,
                sdr_white_nits: frame.sdr_white_nits,
                max_display_nits: frame.max_display_nits,
            };
            let mut fallback_reason: Option<String> = None;
            #[cfg(windows)]
            let mut opened = if let Some(texture) = &frame.texture {
                pending_gpu = 0;
                match crate::win::mf::open_gpu(&ec, texture) {
                    Ok(enc) => Ok(enc),
                    Err(err) if ec.pixel_format == PixelFormat::Yuv444 => {
                        // 非 NVIDIA 卡不支持 HEVC 4:4:4 原生编码时仅回落 NV12，不能永久禁用 GPU 管线。
                        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                            eprintln!("[rd-pipe] open_gpu(Yuv444) failed: {err}, retry NV12");
                        }
                        shared.stats.lock().unwrap().gpu_fallback = Some(err.to_string());
                        fallback_reason = Some("yuv444_encoder_unavailable".into());
                        ec.pixel_format = PixelFormat::Nv12;
                        ec.hdr_transfer = HdrTransfer::Sdr;
                        controls
                            .pixel_format
                            .store(PixelFormat::Nv12.code(), Ordering::Release);
                        match crate::win::mf::open_gpu(&ec, texture) {
                            Ok(enc) => Ok(enc),
                            Err(err2) => {
                                shared.stats.lock().unwrap().gpu_fallback = Some(err2.to_string());
                                shared.disable_gpu.store(true, Ordering::Release);
                                keyframe_req.store(true, Ordering::Release);
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                            eprintln!("[rd-pipe] open_gpu({:?}) failed: {err}", ec.pixel_format);
                        }
                        shared.stats.lock().unwrap().gpu_fallback = Some(err.to_string());
                        shared.disable_gpu.store(true, Ordering::Release);
                        keyframe_req.store(true, Ordering::Release);
                        continue;
                    }
                }
            } else {
                make_encoder(&ec)
            };
            #[cfg(not(windows))]
            let mut opened = make_encoder(&ec);
            if opened.is_err() && ec.pixel_format != PixelFormat::Nv12 {
                if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                    eprintln!(
                        "[rd-pipe] encoder {:?} open failed: {}",
                        ec.pixel_format,
                        opened
                            .as_ref()
                            .err()
                            .map(|e| e.to_string())
                            .unwrap_or_default()
                    );
                }
                // Phase 1：P010/YUV444 编码器打不开时统一回落 NV12，并记录真实回退原因。
                fallback_reason = Some(format!("{}_encoder_unavailable", ec.pixel_format.as_str()));
                ec.pixel_format = PixelFormat::Nv12;
                ec.hdr_transfer = HdrTransfer::Sdr;
                controls
                    .pixel_format
                    .store(PixelFormat::Nv12.code(), Ordering::Release);
                opened = make_encoder(&ec);
            }

            match opened {
                Ok(mut new_encoder) => {
                    new_encoder.configure_dynamic_hdr(
                        controls.allow_hdr_passthrough.load(Ordering::Relaxed)
                            && matches!(ec.codec, VideoCodec::Hevc | VideoCodec::Av1)
                            && accepted_pixel_is_hdr(new_encoder.pixel_format()),
                        controls.hdr_target_peak_nits.load(Ordering::Relaxed),
                    );
                    let accepted = new_encoder.pixel_format();
                    if accepted != ec.pixel_format {
                        if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                            eprintln!(
                                "[rd-pipe] encoder accepted {:?} instead of {:?}",
                                accepted, ec.pixel_format
                            );
                        }
                        // 编码器内部协商后回落：让采集线程下一帧直接产它要的格式。
                        fallback_reason.get_or_insert_with(|| {
                            format!("encoder_fallback_{}", accepted.as_str())
                        });
                        controls
                            .pixel_format
                            .store(accepted.code(), Ordering::Release);
                    }
                    let accepted_transfer = if accepted == PixelFormat::P010 {
                        frame.hdr_transfer
                    } else {
                        HdrTransfer::Sdr
                    };
                    active_transfer = accepted_transfer;
                    if std::env::var_os("MRD_DEBUG_PROBE").is_some() {
                        eprintln!(
                            "[rd-pipe] applied codec={live_codec:?} accepted={accepted:?} transfer={accepted_transfer:?} fallback={fallback_reason:?}"
                        );
                    }
                    controls.set_applied(
                        live_codec,
                        accepted,
                        accepted_transfer,
                        fallback_reason.clone(),
                    );
                    if frame.format != accepted {
                        // 已建好的编码器只认 accepted；本帧是旧格式，跳过它等下一帧，
                        // 否则长度校验会一直失败、永远追不上。
                        continue;
                    }
                    let mut stats = shared.stats.lock().unwrap();
                    stats.encoder_name = new_encoder.name().to_string();
                    stats.encoder_kind = new_encoder.kind().as_str().to_string();
                    stats.configured_bitrate_bps = cur_br;
                    rejected_at = None;
                    keyframe_req.store(true, Ordering::Release);
                    stats.output_width = frame.width;
                    stats.output_height = frame.height;
                    stats.pixel_format = accepted.as_str().to_string();
                    stats.sps_profile = new_encoder.sps_profile();
                    stats.sps_chroma_format = new_encoder.sps_chroma_format();
                    drop(stats);
                    encoder = Some(new_encoder);
                    encoder_emitted_any = false;
                    active_generation = Some(frame.generation);
                    active_codec = Some(live_codec);
                    current = (frame.width, frame.height);
                    applied_bitrate = cur_br;
                }
                Err(e) => {
                    fail(&shared, &stop, PipelineError::Encode(e));
                    return;
                }
            }
        }

        let enc = encoder.as_mut().expect("encoder present");
        if want_br != applied_bitrate && rejected_at.is_none() {
            let result = enc.set_bitrate(want_br);
            let mut stats = shared.stats.lock().unwrap();
            if result.is_ok() {
                applied_bitrate = want_br;
                stats.configured_bitrate_bps = want_br;
            } else {
                stats.bitrate_rejections += 1;
                rejected_at = Some(Instant::now());
            }
        }
        if keyframe_req.swap(false, Ordering::AcqRel) {
            let _ = enc.request_keyframe();
        }
        // VFR 下以真实采集单调时钟计算 100ns 单位 PTS（严格递增），让编码器码控与解码器时钟准确感知闲置间隔。
        let raw_pts = (frame
            .captured_at
            .saturating_duration_since(stream_start)
            .as_nanos()
            / 100) as i64;
        let pts_100ns = raw_pts.max(last_pts_100ns + 1);
        last_pts_100ns = pts_100ns;
        let started = Instant::now();
        #[cfg(windows)]
        if let Some(texture) = &frame.texture {
            let custom_dynamic = std::env::var_os("MRD_ENABLE_CUSTOM_DYNAMIC_SEI").is_some();
            let dynamic_hdr = custom_dynamic
                && controls.allow_hdr_passthrough.load(Ordering::Relaxed)
                && controls.dynamic_hdr_metadata.load(Ordering::Acquire)
                && enc.pixel_format() == PixelFormat::P010
                && active_transfer == HdrTransfer::Pq;
            let target_peak = controls.hdr_target_peak_nits.load(Ordering::Relaxed);
            enc.configure_dynamic_hdr(dynamic_hdr, target_peak);
            if dynamic_hdr {
                if let Some(stats) = enc.analyze_texture(texture) {
                    if let Some(meta) =
                        crate::hdr_meta::DynamicHdrMeta::from_stats(stats, target_peak)
                    {
                        enc.push_sei(crate::hdr_meta::build_hdr10plus_sei_nal(&meta));
                        enc.push_sei(crate::hdr_meta::build_hdr_vivid_sei_nal(&meta));
                    }
                }
            }
        }
        #[cfg(windows)]
        let encoded = if let Some(texture) = &frame.texture {
            match enc.encode_texture(texture, pts_100ns) {
                Ok(out) if !out.is_empty() || pending_gpu < 24 => {
                    pending_gpu = if out.is_empty() { pending_gpu + 1 } else { 0 };
                    shared.stats.lock().unwrap().gpu_inputs += 1;
                    Ok(out)
                }
                other => {
                    shared.stats.lock().unwrap().gpu_fallback = Some(other.err().map_or_else(
                        || "no GPU output after 24 samples".into(),
                        |e| e.to_string(),
                    ));
                    shared.disable_gpu.store(true, Ordering::Release);
                    encoder = None;
                    keyframe_req.store(true, Ordering::Release);
                    continue;
                }
            }
        } else {
            enc.encode(&frame.data, pts_100ns)
        };
        #[cfg(not(windows))]
        let encoded = enc.encode(&frame.data, pts_100ns);
        let outputs = match encoded {
            Ok(outputs) => outputs,
            Err(e) => {
                // 部分硬件 MFT（实测 Surface Intel Quick Sync H.264 MFT）会在 `open()` 成功后
                // 于首帧 `ProcessOutput` 报 0x8000FFFF (E_UNEXPECTED)。在 Auto 模式下且尚未产出
                // 任何有效帧时自动回落到软件编码器，保证起流成功；显式指定 Hardware 时不静默回落。
                let cur_pref = *controls.encoder_preference.lock().unwrap();
                if cur_pref == EncoderPreference::Auto
                    && enc.kind() == EncoderKind::Hardware
                    && !encoder_emitted_any
                    && !hw_fallback_to_sw
                {
                    hw_fallback_to_sw = true;
                    shared.disable_gpu.store(true, Ordering::Release);
                    {
                        let mut stats = shared.stats.lock().unwrap();
                        if stats.gpu_fallback.is_none() {
                            stats.gpu_fallback = Some(format!(
                                "hardware encoder {} failed before first frame: {e}",
                                enc.name()
                            ));
                        }
                        stats.encoder_restarts += 1;
                    }
                    encoder = None;
                    keyframe_req.store(true, Ordering::Release);
                    continue;
                }
                fail(&shared, &stop, PipelineError::Encode(e));
                return;
            }
        };
        if !outputs.is_empty() {
            encoder_emitted_any = true;
        }
        shared.encode_ms.record(started.elapsed());
        // RD18/RD21.14：本帧编码耗时喂给 live 指标；Host 按窗口**均值**判过载
        // （最大值对偶发尖峰太敏感，会让 ABR 无条件降码率/降档）。
        controls
            .live_encode_us_sum
            .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        controls.live_encode_count.fetch_add(1, Ordering::Relaxed);
        let latency = frame.captured_at.elapsed();
        for out in outputs {
            write_out(&shared, &mut sink, &out, &stop);
            shared.latency_ms.record(latency);
        }
        let _ = frame.repeated;
    }

    if let Some(mut enc) = encoder {
        if let Ok(rest) = enc.flush() {
            for out in rest {
                write_out(&shared, &mut sink, &out, &stop);
            }
        }
    }
}

fn write_out(shared: &Shared, sink: &mut Sink, out: &EncodedFrame, stop: &AtomicBool) {
    {
        let mut stats = shared.stats.lock().unwrap();
        stats.encoded_frames += 1;
        stats.encoded_bytes += out.data.len() as u64;
        if out.keyframe {
            stats.keyframes += 1;
        }
    }
    if let Err(e) = sink(out) {
        fail(
            shared,
            stop,
            PipelineError::Internal(format!("sink write failed: {e}")),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{BgraFrame, EncoderKind};
    use std::sync::atomic::AtomicUsize;

    struct FakeSource {
        frame: BgraFrame,
        calls: usize,
        /// 第 N 次调用返回的错误。
        fail_at: Option<(usize, CaptureError)>,
        /// 每隔多少次调用才给 Fresh（其余 Unchanged，模拟静止画面）。
        fresh_every: usize,
        has_frame: bool,
        /// Fresh 时改变像素内容（验证新像素真的被转换而非吃缓存）。
        vary: bool,
    }

    impl FrameSource for FakeSource {
        fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
            self.calls += 1;
            if let Some((n, err)) = &self.fail_at {
                if self.calls == *n {
                    return Err(err.clone());
                }
            }
            std::thread::sleep(Duration::from_millis(timeout_ms.min(5) as u64));
            // 首次调用必给一帧（与 DXGI 一致：Duplication 建立后立即给出当前桌面）。
            if self.calls == 1 || self.calls.is_multiple_of(self.fresh_every) {
                self.has_frame = true;
                if self.vary {
                    let v = (self.calls % 251) as u8;
                    self.frame.data.fill(v);
                }
                Ok(FrameStatus::Fresh)
            } else {
                Ok(FrameStatus::Unchanged)
            }
        }
        fn frame(&self) -> &BgraFrame {
            &self.frame
        }
        fn has_frame(&self) -> bool {
            self.has_frame
        }
    }

    struct FakeEncoder {
        w: u32,
        h: u32,
        n: u32,
        gop: u32,
        /// 该假编码器接受的输入格式；用于验证 4:4:4 → 4:2:0 回落。
        format: PixelFormat,
    }

    impl Encoder for FakeEncoder {
        fn kind(&self) -> EncoderKind {
            EncoderKind::Software
        }
        fn name(&self) -> &str {
            "fake"
        }
        fn pixel_format(&self) -> PixelFormat {
            self.format
        }
        fn encode(&mut self, nv12: &[u8], pts: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
            assert_eq!(nv12.len(), self.format.frame_len(self.w, self.h));
            let key = self.n.is_multiple_of(self.gop);
            self.n += 1;
            let nal = if key { 0x65 } else { 0x41 };
            Ok(vec![EncodedFrame {
                data: vec![0, 0, 0, 1, nal, 1, 2, 3],
                keyframe: key,
                pts_100ns: pts,
            }])
        }
        fn request_keyframe(&mut self) -> Result<(), EncodeError> {
            self.n = 0;
            Ok(())
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
            Ok(vec![])
        }
    }

    #[test]
    fn timing_window_is_bounded() {
        let window = TimingWindow::default();
        for n in 0..10000 {
            window.record(Duration::from_millis(n));
        }
        assert_eq!(window.0.lock().unwrap().len(), 4096);
        assert_eq!(window.summary().2, 9999.0);
    }

    #[test]
    fn rejected_bitrate_is_not_applied_or_retried_each_frame() {
        let rate = Arc::new(AtomicU32::new(cfg().bitrate_bps));
        let next = rate.clone();
        let stats = run_adaptive(
            cfg(),
            Box::new(|| Ok(source(320, 240, 1, None))),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(move |_| {
                next.store(2_000_000, Ordering::Relaxed);
                Ok(())
            }),
            Duration::from_millis(400),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            rate,
            Arc::new(AtomicU32::new(30)),
        )
        .unwrap();
        assert_eq!(stats.bitrate_rejections, 1);
        assert_eq!(stats.configured_bitrate_bps, cfg().bitrate_bps);
    }

    fn cfg() -> PipelineConfig {
        PipelineConfig {
            fps: 50,
            max_width: 640,
            max_height: 360,
            bitrate_bps: 1_000_000,
            gop: 10,
            preference: EncoderPreference::Auto,
            pixel_format: PixelFormat::Nv12,
            codec: VideoCodec::H264,
        }
    }

    #[test]
    fn initial_applied_snapshot_matches_p010_hdr_negotiation() {
        let mut c = cfg();
        c.pixel_format = PixelFormat::P010;
        c.codec = VideoCodec::Hevc;
        let controls = DynamicStreamControls::from_config(&c);
        let (codec, fmt, transfer, reason, _) = controls.applied_snapshot();
        assert_eq!(codec, VideoCodec::Hevc);
        assert_eq!(fmt, PixelFormat::P010);
        assert_eq!(transfer, HdrTransfer::Pq);
        assert!(reason.is_none());
    }

    fn source(
        w: u32,
        h: u32,
        fresh_every: usize,
        fail_at: Option<(usize, CaptureError)>,
    ) -> Box<dyn FrameSource> {
        Box::new(FakeSource {
            frame: BgraFrame::new(w, h),
            calls: 0,
            fail_at,
            fresh_every,
            has_frame: false,
            vary: false,
        })
    }

    fn encoder_factory(opens: Arc<AtomicUsize>) -> EncoderFactory {
        Box::new(move |c: &EncoderConfig| {
            opens.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakeEncoder {
                w: c.width,
                h: c.height,
                n: 0,
                gop: c.gop,
                format: PixelFormat::Nv12,
            }) as Box<dyn Encoder>)
        })
    }

    #[test]
    fn queue_drops_oldest_and_never_blocks_producer() {
        let q = DropOldestQueue::new(2);
        assert_eq!(q.push(1), 0);
        assert_eq!(q.push(2), 0);
        assert_eq!(q.push(3), 1);
        assert_eq!(q.len(), 2);
        assert!(matches!(q.pop(Duration::ZERO), PopResult::Item(2)));
        assert!(matches!(q.pop(Duration::ZERO), PopResult::Item(3)));
        assert!(matches!(
            q.pop(Duration::from_millis(5)),
            PopResult::Timeout
        ));
        q.close();
        assert!(matches!(q.pop(Duration::ZERO), PopResult::Closed));
    }

    #[test]
    fn yuv444_request_falls_back_to_nv12_when_encoder_only_does_420() {
        // 假编码器只接受 NV12（等同于只有 4:2:0 的硬件 MFT）：请求 4:4:4 必须诚实回落，
        // 而不是把 4:4:4 缓冲塞进 4:2:0 编码器。
        let opens = Arc::new(AtomicUsize::new(0));
        let stats = run(
            PipelineConfig {
                pixel_format: PixelFormat::Yuv444,
                ..cfg()
            },
            Box::new(|| Ok(source(1280, 720, 4, None))),
            encoder_factory(opens.clone()),
            Box::new(|_| Ok(())),
            Duration::from_millis(600),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(stats.pixel_format, "nv12");
        assert!(stats.encoded_frames >= 1);
        // 首帧重建一次 + 格式回落后再重建一次，不会无限重建。
        assert!(
            (1..=3).contains(&opens.load(Ordering::SeqCst)),
            "opens={}",
            opens.load(Ordering::SeqCst)
        );
    }

    fn encoder_factory_accepting(fmt: PixelFormat, opens: Arc<AtomicUsize>) -> EncoderFactory {
        Box::new(move |c: &EncoderConfig| {
            opens.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakeEncoder {
                w: c.width,
                h: c.height,
                n: 0,
                gop: c.gop,
                format: fmt,
            }) as Box<dyn Encoder>)
        })
    }

    #[test]
    fn yuv444_stays_444_when_encoder_accepts_it() {
        let opens = Arc::new(AtomicUsize::new(0));
        let stats = run(
            PipelineConfig {
                pixel_format: PixelFormat::Yuv444,
                ..cfg()
            },
            Box::new(|| Ok(source(1280, 720, 4, None))),
            encoder_factory_accepting(PixelFormat::Yuv444, opens.clone()),
            Box::new(|_| Ok(())),
            Duration::from_millis(600),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(stats.pixel_format, "yuv444");
        assert!(stats.encoded_frames >= 1);
        // 假编码器接受 4:4:4，格式与请求一致：只应在首帧建一次编码器。
        assert_eq!(opens.load(Ordering::SeqCst), 1);
    }
    /// 记录每帧编码输入首字节的假编码器（验证像素是否真的更新）。
    struct StampEncoder {
        inner: FakeEncoder,
        stamps: Arc<Mutex<Vec<u8>>>,
    }

    impl Encoder for StampEncoder {
        fn kind(&self) -> EncoderKind {
            self.inner.kind()
        }
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn pixel_format(&self) -> PixelFormat {
            self.inner.pixel_format()
        }
        fn encode(&mut self, nv12: &[u8], pts: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
            self.stamps
                .lock()
                .unwrap()
                .push(nv12.first().copied().unwrap_or(0));
            self.inner.encode(nv12, pts)
        }
        fn request_keyframe(&mut self) -> Result<(), EncodeError> {
            self.inner.request_keyframe()
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
            self.inner.flush()
        }
    }

    /// RD21.5 回归：画面变化（Fresh 帧）必须重新转换像素，绝不能吃尺寸相同的旧缓存
    /// （旧实现全模式复用缓存，真机症状是画面冻在首帧、2fps 幻灯片、输入像没反应）。
    #[test]
    fn fresh_frames_reconvert_new_pixels_not_cached() {
        let stamps = Arc::new(Mutex::new(Vec::<u8>::new()));
        let st2 = stamps.clone();
        let factory: EncoderFactory = Box::new(move |c: &EncoderConfig| {
            Ok(Box::new(StampEncoder {
                inner: FakeEncoder {
                    w: c.width,
                    h: c.height,
                    n: 0,
                    gop: c.gop,
                    format: PixelFormat::Nv12,
                },
                stamps: st2.clone(),
            }) as Box<dyn Encoder>)
        });
        let stats = run(
            cfg(),
            Box::new(move || {
                Ok(Box::new(FakeSource {
                    frame: BgraFrame::new(1280, 720),
                    calls: 0,
                    fail_at: None,
                    fresh_every: 1,
                    has_frame: false,
                    vary: true,
                }) as Box<dyn FrameSource>)
            }),
            factory,
            Box::new(|_| Ok(())),
            Duration::from_millis(400),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let stamps = stamps.lock().unwrap();
        assert!(stats.encoded_frames >= 3, "frames={}", stats.encoded_frames);
        let distinct: std::collections::HashSet<u8> = stamps.iter().copied().collect();
        assert!(
            distinct.len() > 1,
            "fresh frames must carry new pixels, stamps={stamps:?}"
        );
    }

    #[test]
    fn input_boost_reactivates_full_fps_window() {
        let controls = DynamicStreamControls::from_config(&cfg());
        assert!(!controls.input_boost_active());
        controls.note_input();
        assert!(
            controls.input_boost_active(),
            "input must boost within window"
        );
        // 人为把最后输入时间往后推，超过 150ms 窗口后应自动失效。
        let old = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - VRR_INPUT_BOOST_MS
            - 10;
        controls.last_input_ms.store(old, Ordering::Relaxed);
        assert!(!controls.input_boost_active());
    }

    #[test]
    fn static_screen_emits_steady_repeats_at_tick_rate() {
        let opens = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Mutex::new(Vec::<bool>::new()));
        let w2 = written.clone();
        let stats = run(
            cfg(),
            Box::new(move || Ok(source(1280, 720, 1000, None))),
            encoder_factory(opens.clone()),
            Box::new(move |f| {
                w2.lock().unwrap().push(f.keyframe);
                Ok(())
            }),
            Duration::from_millis(1200),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        // Phase 2 VRR：静止桌面降到 5fps 保活（50fps×1.2s 仅约 6 帧），节省带宽与 GPU。
        assert!(
            (3..=15).contains(&stats.encoded_frames),
            "static screen should emit 5fps keepalive, got {}",
            stats.encoded_frames
        );
        assert!(
            stats.skipped_idle >= 20,
            "static screen should skip most ticks, skipped={}",
            stats.skipped_idle
        );
        assert!(stats.captured_repeated >= 3);
        assert!(stats.keyframes >= 1);
        assert_eq!((stats.output_width, stats.output_height), (640, 360));
        assert_eq!(stats.encoder_name, "fake");
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert!(written.lock().unwrap()[0], "first frame must be a keyframe");
    }

    #[test]
    fn static_screen_vfr_wakes_immediately_on_keyframe_request() {
        let keyframe_req = Arc::new(AtomicBool::new(false));
        let kr2 = keyframe_req.clone();
        let keyframes = Arc::new(AtomicUsize::new(0));
        let kf2 = keyframes.clone();
        std::thread::spawn(move || {
            // 在静止期中途连续触发两次关键帧请求，必须立刻唤醒编码，不等 500ms 保活间隔。
            std::thread::sleep(Duration::from_millis(180));
            kr2.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(150));
            kr2.store(true, Ordering::Release);
        });
        let stats = run_with_controls(
            cfg(),
            Box::new(move || Ok(source(1280, 720, 1000, None))),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(move |f| {
                if f.keyframe {
                    kf2.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }),
            Duration::from_millis(650),
            Arc::new(AtomicBool::new(false)),
            keyframe_req,
        )
        .unwrap();
        assert!(
            keyframes.load(Ordering::SeqCst) >= 3,
            "first frame + 2 keyframe requests must produce >=3 keyframes, got {}",
            keyframes.load(Ordering::SeqCst)
        );
        // Phase 2 VRR：静止保活 + 输入关键帧请求立即唤醒，总帧数受 5fps 保活约束。
        assert!(
            (3..=16).contains(&stats.encoded_frames),
            "VRR keepalive + keyframe wake expected, got {}",
            stats.encoded_frames
        );
    }

    #[test]
    fn active_motion_stays_at_full_rate_without_idle_skips() {
        let stats = run(
            cfg(),
            // 与 cfg() 的 640×360 对齐：debug 构建下 1280×720 软件转换在并行测试时会把
            // 实际出帧数压到阈值附近，缩小输入只去掉调度抖动，不改变「持续出帧 vs VFR 保活」语义。
            Box::new(move || Ok(source(640, 360, 1, None))),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            // 800ms 窗口吸收 debug 构建下启动开销（500ms 时编码数在临界线附近抖动）。
            Duration::from_millis(800),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(stats.skipped_idle, 0);
        // debug 构建下双线性转换较慢、节拍会落后于墙钟：下限只区分「持续出帧」与
        // 「VFR 保活的个位数帧」两个量级（release 下应接近 40）。
        assert!(
            stats.encoded_frames >= 10,
            "active motion should stay at full fps, got {}",
            stats.encoded_frames
        );
    }

    #[test]
    fn recoverable_capture_error_rebuilds_source_and_continues() {
        let builds = Arc::new(AtomicUsize::new(0));
        let b2 = builds.clone();
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                let fail = if n == 0 {
                    Some((5, CaptureError::AccessLost))
                } else {
                    None
                };
                Ok(source(1280, 720, 1, fail))
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(900),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(builds.load(Ordering::SeqCst) >= 2);
        assert_eq!(stats.capture_recoveries, 1);
        assert!(stats
            .last_capture_error
            .unwrap()
            .starts_with("capture_access_lost"));
        assert!(
            stats.encoded_frames > 5,
            "must keep producing after recovery"
        );
    }

    #[test]
    fn secure_desktop_blocks_without_fake_frames_then_recovers() {
        let builds = Arc::new(AtomicUsize::new(0));
        let b2 = builds.clone();
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                match n {
                    0 => Ok(source(
                        1280,
                        720,
                        1,
                        Some((3, CaptureError::SecureDesktop("Winlogon".into()))),
                    )),
                    1 => Err(CaptureError::SecureDesktop("Winlogon".into())),
                    _ => Ok(source(1280, 720, 1, None)),
                }
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(1500),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(
            stats.capture_blocked_ms >= 100,
            "blocked={}",
            stats.capture_blocked_ms
        );
        assert!(stats.capture_recoveries >= 1);
        assert!(stats.encoded_frames > 3);
    }

    #[test]
    fn unrecoverable_capture_error_aborts_with_code() {
        let err = run(
            cfg(),
            Box::new(|| {
                Ok(source(
                    1280,
                    720,
                    1,
                    Some((2, CaptureError::Os("boom".into()))),
                ))
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert_eq!(err.code(), "capture_os_error");
    }

    #[test]
    fn non_interactive_session_fails_fast_before_threads() {
        // 非瞬态错误仍应快速失败（不白起线程、不无限等待）。
        let started = Instant::now();
        let err = run(
            cfg(),
            Box::new(|| Err(CaptureError::NotInteractiveSession)),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert_eq!(err.code(), "not_interactive_session");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn missing_display_at_session_start_waits_then_streams_when_display_returns() {
        // 被控端交互会话被远程桌面会话接管：会话断开时 DXGI 输出整体消失（NoSuchDisplay），
        // 重连/解锁后 display 0 又回来。旧实现会话一启动就 Err → 整个查看器会话永久 0 帧；
        // 现在应退避重试，显示器回来后自动开始出帧。
        let builds = Arc::new(AtomicUsize::new(0));
        let b2 = builds.clone();
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                if n < 3 {
                    Err(CaptureError::NoSuchDisplay(0))
                } else {
                    Ok(source(1280, 720, 1, None))
                }
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(2600),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(
            builds.load(Ordering::SeqCst) >= 4,
            "must keep retrying while display is gone, builds={}",
            builds.load(Ordering::SeqCst)
        );
        assert!(
            stats.encoded_frames > 0,
            "must stream once the display comes back"
        );
    }

    #[test]
    fn missing_display_retry_stops_promptly_on_stop_flag() {
        // 会话被关闭/查看器断开时，等待中的退避重试必须被 stop 及时打断。
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let waiter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            s2.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let err = run(
            cfg(),
            Box::new(|| Err(CaptureError::NoSuchDisplay(0))),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_secs(30),
            stop,
        )
        .unwrap_err();
        let _ = waiter.join();
        assert_eq!(err.code(), "no_such_display");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stop must interrupt backoff wait, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn mid_session_display_disappear_recovers_without_killing_session() {
        // 会话中途显示器暂时消失（远程会话断开/重连）也要按可恢复处理，重建采集源后继续出帧。
        let builds = Arc::new(AtomicUsize::new(0));
        let b2 = builds.clone();
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                let fail = if n == 0 {
                    Some((4, CaptureError::NoSuchDisplay(0)))
                } else {
                    None
                };
                Ok(source(1280, 720, 1, fail))
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(1200),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(builds.load(Ordering::SeqCst) >= 2);
        assert_eq!(stats.capture_recoveries, 1);
        assert!(stats
            .last_capture_error
            .unwrap_or_default()
            .starts_with("no_such_display"));
        assert!(
            stats.encoded_frames > 4,
            "must keep streaming after display returns"
        );
    }

    #[test]
    fn resolution_change_restarts_encoder_with_new_size() {
        let builds = Arc::new(AtomicUsize::new(0));
        let b2 = builds.clone();
        let opens = Arc::new(AtomicUsize::new(0));
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(source(1280, 720, 1, Some((6, CaptureError::AccessLost))))
                } else {
                    Ok(source(1024, 768, 1, None))
                }
            }),
            encoder_factory(opens.clone()),
            Box::new(|_| Ok(())),
            Duration::from_millis(1200),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 2);
        assert_eq!(stats.encoder_restarts, 1);
        assert_eq!((stats.output_width, stats.output_height), (480, 360));
    }

    #[test]
    fn encoder_open_failure_is_reported() {
        let err = run(
            cfg(),
            Box::new(|| Ok(source(1280, 720, 1, None))),
            Box::new(|_| Err(EncodeError::NoEncoder("none".into()))),
            Box::new(|_| Ok(())),
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert_eq!(err.code(), "no_encoder");
    }

    #[test]
    fn stop_flag_ends_run_early() {
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            s2.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        run(
            cfg(),
            Box::new(|| Ok(source(1280, 720, 1, None))),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_secs(30),
            stop,
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    struct FailingHwEncoder;

    impl Encoder for FailingHwEncoder {
        fn kind(&self) -> EncoderKind {
            EncoderKind::Hardware
        }
        fn name(&self) -> &str {
            "Fake QSV H.264 MFT"
        }
        fn encode(&mut self, _nv12: &[u8], _pts: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
            Err(EncodeError::Os("ProcessOutput: 0x8000FFFF".into()))
        }
        fn request_keyframe(&mut self) -> Result<(), EncodeError> {
            Ok(())
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
            Ok(vec![])
        }
    }

    #[test]
    fn auto_mode_falls_back_to_software_when_hw_encoder_fails_before_first_frame() {
        let mut c = cfg();
        c.preference = EncoderPreference::Auto;
        let hw_attempts = Arc::new(AtomicUsize::new(0));
        let sw_attempts = Arc::new(AtomicUsize::new(0));
        let (hw_c, sw_c) = (hw_attempts.clone(), sw_attempts.clone());
        let stats = run(
            c,
            Box::new(|| Ok(source(1280, 720, 1, None))),
            Box::new(move |ec: &EncoderConfig| {
                if ec.preference == EncoderPreference::Software {
                    sw_c.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(FakeEncoder {
                        w: ec.width,
                        h: ec.height,
                        n: 0,
                        gop: ec.gop,
                        format: ec.pixel_format,
                    }))
                } else {
                    hw_c.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(FailingHwEncoder))
                }
            }),
            Box::new(|_| Ok(())),
            Duration::from_millis(220),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("Auto mode should fall back to software after HW first-frame ProcessOutput error");
        assert_eq!(hw_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(sw_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(stats.encoder_kind, "software");
        assert_eq!(stats.encoder_name, "fake");
        assert!(stats.encoded_frames >= 1);
        assert!(stats.encoder_restarts >= 1);
        assert!(stats
            .gpu_fallback
            .as_deref()
            .is_some_and(|s| s.contains("0x8000FFFF")));
    }

    #[test]
    fn explicit_hardware_mode_does_not_fallback_on_first_frame_error() {
        let mut c = cfg();
        c.preference = EncoderPreference::Hardware;
        let err = run(
            c,
            Box::new(|| Ok(source(1280, 720, 1, None))),
            Box::new(|_ec: &EncoderConfig| Ok(Box::new(FailingHwEncoder))),
            Box::new(|_| Ok(())),
            Duration::from_millis(200),
            Arc::new(AtomicBool::new(false)),
        )
        .expect_err("explicit Hardware mode must not silently fall back to software");
        assert!(matches!(err, PipelineError::Encode(EncodeError::Os(_))));
    }

    struct CountingSource {
        inner: FakeSource,
        active: Arc<AtomicUsize>,
        thread_ids: Arc<Mutex<Vec<std::thread::ThreadId>>>,
        recorded: bool,
    }

    impl Drop for CountingSource {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl FrameSource for CountingSource {
        fn next_frame(&mut self, timeout_ms: u32) -> Result<FrameStatus, CaptureError> {
            if !self.recorded {
                self.recorded = true;
                self.thread_ids
                    .lock()
                    .unwrap()
                    .push(std::thread::current().id());
            }
            self.inner.next_frame(timeout_ms)
        }
        fn frame(&self) -> &BgraFrame {
            self.inner.frame()
        }
        fn has_frame(&self) -> bool {
            self.inner.has_frame()
        }
    }

    #[test]
    fn transient_recovery_drops_old_source_before_recreating() {
        let active = Arc::new(AtomicUsize::new(0));
        let builds = Arc::new(AtomicUsize::new(0));
        let active_at_recreate = Arc::new(Mutex::new(Vec::new()));
        let thread_ids = Arc::new(Mutex::new(Vec::new()));

        let (a2, b2, obs2, tids2) = (
            active.clone(),
            builds.clone(),
            active_at_recreate.clone(),
            thread_ids.clone(),
        );
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                let cur_active = a2.load(Ordering::SeqCst);
                if n > 0 {
                    obs2.lock().unwrap().push(cur_active);
                }
                a2.fetch_add(1, Ordering::SeqCst);
                let fail = if n == 0 {
                    Some((4, CaptureError::AccessLost))
                } else {
                    None
                };
                Ok(Box::new(CountingSource {
                    inner: FakeSource {
                        frame: BgraFrame::new(1280, 720),
                        calls: 0,
                        fail_at: fail,
                        fresh_every: 1,
                        has_frame: false,
                        vary: false,
                    },
                    active: a2.clone(),
                    thread_ids: tids2.clone(),
                    recorded: false,
                }))
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(700),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(stats.capture_recoveries >= 1);
        let obs = active_at_recreate.lock().unwrap().clone();
        assert!(!obs.is_empty(), "expected at least one source rebuild");
        assert!(
            obs.iter().all(|&count| count == 0),
            "old source must be dropped before make_source() runs, saw active counts: {obs:?}"
        );
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[cfg(windows)]
    #[test]
    fn transient_recovery_respawns_fresh_capture_thread() {
        let active = Arc::new(AtomicUsize::new(0));
        let builds = Arc::new(AtomicUsize::new(0));
        let thread_ids = Arc::new(Mutex::new(Vec::new()));
        let (a2, b2, tids2) = (active.clone(), builds.clone(), thread_ids.clone());
        let stats = run(
            cfg(),
            Box::new(move || {
                let n = b2.fetch_add(1, Ordering::SeqCst);
                a2.fetch_add(1, Ordering::SeqCst);
                let fail = if n == 0 {
                    Some((3, CaptureError::AccessLost))
                } else {
                    None
                };
                Ok(Box::new(CountingSource {
                    inner: FakeSource {
                        frame: BgraFrame::new(1280, 720),
                        calls: 0,
                        fail_at: fail,
                        fresh_every: 1,
                        has_frame: false,
                        vary: false,
                    },
                    active: a2.clone(),
                    thread_ids: tids2.clone(),
                    recorded: false,
                }))
            }),
            encoder_factory(Arc::new(AtomicUsize::new(0))),
            Box::new(|_| Ok(())),
            Duration::from_millis(700),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(stats.capture_recoveries >= 1);
        let tids = thread_ids.lock().unwrap().clone();
        assert!(
            tids.len() >= 2,
            "expected >=2 capture thread runs: {tids:?}"
        );
        assert_ne!(
            tids[0], tids[1],
            "Windows capture recovery must respawn a fresh OS thread"
        );
    }
}
