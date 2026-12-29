//! RD6 自适应码率与帧率控制器（AIMD，平台无关）。
//!
//! - 弱网信号（Viewer 请求关键帧表示丢包 / 发送队列积压 / RTT > 180ms）：
//!   码率快速乘性下降（×0.75，下限 `min_bitrate_bps`）；持续降档时同步降低帧率（60→30→15）；
//! - 稳定期（连续 5 秒无丢包且 RTT < 120ms）：
//!   码率缓步加性/比例回升（+15%，上限 `max_bitrate_bps`），恢复到 70% 码率后回升帧率。
//!
//! RD18 起以 [`AdaptiveController`] 取代纯 AIMD：新增**分辨率阶梯**、真实 RTT / 编码过载 /
//! 解码队列三类信号，以及升档滞回与回退冷却。`AbrController` 保留为历史实现与单测基线。

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbrTarget {
    pub bitrate_bps: u32,
    pub fps: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AbrConfig {
    pub min_bitrate_bps: u32,
    pub max_bitrate_bps: u32,
    pub min_fps: u32,
    pub max_fps: u32,
    pub high_rtt_ms: u64,
    pub low_rtt_ms: u64,
    pub step_down_cooldown: Duration,
    pub step_up_interval: Duration,
}

impl AbrConfig {
    pub fn for_target(max_bitrate_bps: u32, max_fps: u32) -> Self {
        let min_bitrate = (max_bitrate_bps / 5).clamp(500_000, max_bitrate_bps);
        let min_fps = max_fps.clamp(1, 15);
        Self {
            min_bitrate_bps: min_bitrate,
            max_bitrate_bps,
            min_fps,
            max_fps: max_fps.max(1),
            high_rtt_ms: 180,
            low_rtt_ms: 120,
            step_down_cooldown: Duration::from_secs(2),
            step_up_interval: Duration::from_secs(5),
        }
    }
}

pub struct AbrController {
    cfg: AbrConfig,
    current: AbrTarget,
    last_change: Instant,
    last_congestion: Instant,
}

impl AbrController {
    pub fn new(cfg: AbrConfig) -> Self {
        let now = Instant::now();
        Self {
            current: AbrTarget {
                bitrate_bps: cfg.max_bitrate_bps,
                fps: cfg.max_fps,
            },
            cfg,
            last_change: now.checked_sub(Duration::from_secs(10)).unwrap_or(now),
            last_congestion: now.checked_sub(Duration::from_secs(10)).unwrap_or(now),
        }
    }

    pub fn current(&self) -> AbrTarget {
        self.current
    }

    /// 收到丢包 / 关键帧请求 / 队列拥塞信号时触发快速降档；若目标发生变化返回 `Some(new_target)`。
    pub fn on_congestion(&mut self, now: Instant) -> Option<AbrTarget> {
        self.last_congestion = now;
        if now.saturating_duration_since(self.last_change) < self.cfg.step_down_cooldown {
            return None;
        }
        let next_br =
            ((self.current.bitrate_bps as f64 * 0.75) as u32).max(self.cfg.min_bitrate_bps);
        // 码率已经降到一半以下时，同步降帧率保画质
        let next_fps =
            if next_br <= self.cfg.max_bitrate_bps / 2 && self.current.fps > self.cfg.min_fps {
                if self.current.fps > 30 {
                    30
                } else {
                    self.cfg.min_fps
                }
            } else {
                self.current.fps
            };
        self.apply(
            AbrTarget {
                bitrate_bps: next_br,
                fps: next_fps,
            },
            now,
        )
    }

    /// 周期性采样 RTT（例如每次 Pong）：高 RTT 降档，稳定低 RTT 缓步回升。
    pub fn on_rtt(&mut self, rtt_ms: u64, now: Instant) -> Option<AbrTarget> {
        if rtt_ms >= self.cfg.high_rtt_ms {
            return self.on_congestion(now);
        }
        if rtt_ms > self.cfg.low_rtt_ms {
            return None;
        }
        if now.saturating_duration_since(self.last_congestion) < self.cfg.step_up_interval
            || now.saturating_duration_since(self.last_change) < self.cfg.step_up_interval
        {
            return None;
        }
        if self.current.bitrate_bps >= self.cfg.max_bitrate_bps
            && self.current.fps >= self.cfg.max_fps
        {
            return None;
        }
        let next_br =
            ((self.current.bitrate_bps as f64 * 1.15) as u32).min(self.cfg.max_bitrate_bps);
        let next_fps = if next_br >= (self.cfg.max_bitrate_bps as f64 * 0.7) as u32 {
            self.cfg.max_fps
        } else {
            self.current.fps
        };
        self.apply(
            AbrTarget {
                bitrate_bps: next_br,
                fps: next_fps,
            },
            now,
        )
    }

    fn apply(&mut self, next: AbrTarget, now: Instant) -> Option<AbrTarget> {
        if next == self.current {
            return None;
        }
        self.current = next;
        self.last_change = now;
        Some(next)
    }
}

/// 清晰度预设（供插件 UI 与 `desktop_host_start` 使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualityPreset {
    /// 规范档位名（`720p60` / `2k120` / `4k90` …）。
    pub name: &'static str,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

impl QualityPreset {
    /// 该档位所需的 H.264 Level（Table A-1 推导；**仅作提示**，真实值以编码器写进 SPS 的为准）。
    pub fn level_idc(&self) -> u8 {
        required_level_idc(self.width, self.height, self.fps, self.bitrate_bps)
    }
}

/// RD18：全档位表（720p / 1080p / 2K / 4K × 30 / 60 / 90 / 120）。
///
/// 4K120 暂不提供：它需要 H.264 Level 6.0（4K@120 的宏块速率 3.89 M MB/s），
/// 多数浏览器硬解与消费级硬件编码器不支持，开放只会得到「能选但解不出来」。
/// 码率是**建议初值**，真机按 Phase 5 实测校准。
pub const PRESETS: &[QualityPreset] = &[
    QualityPreset {
        name: "540p24",
        width: 960,
        height: 540,
        fps: 24,
        bitrate_bps: 1_500_000,
    },
    QualityPreset {
        name: "720p30",
        width: 1280,
        height: 720,
        fps: 30,
        bitrate_bps: 2_500_000,
    },
    QualityPreset {
        name: "900p30",
        width: 1600,
        height: 900,
        fps: 30,
        bitrate_bps: 3_500_000,
    },
    QualityPreset {
        name: "720p60",
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 4_000_000,
    },
    QualityPreset {
        name: "720p90",
        width: 1280,
        height: 720,
        fps: 90,
        bitrate_bps: 5_500_000,
    },
    QualityPreset {
        name: "720p120",
        width: 1280,
        height: 720,
        fps: 120,
        bitrate_bps: 7_000_000,
    },
    QualityPreset {
        name: "720p144",
        width: 1280,
        height: 720,
        fps: 144,
        bitrate_bps: 8_500_000,
    },
    QualityPreset {
        name: "1080p30",
        width: 1920,
        height: 1080,
        fps: 30,
        bitrate_bps: 4_000_000,
    },
    QualityPreset {
        name: "1080p60",
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 10_000_000,
    },
    QualityPreset {
        name: "1080p90",
        width: 1920,
        height: 1080,
        fps: 90,
        bitrate_bps: 14_000_000,
    },
    QualityPreset {
        name: "1080p120",
        width: 1920,
        height: 1080,
        fps: 120,
        bitrate_bps: 18_000_000,
    },
    QualityPreset {
        name: "1080p144",
        width: 1920,
        height: 1080,
        fps: 144,
        bitrate_bps: 22_000_000,
    },
    QualityPreset {
        name: "2k30",
        width: 2560,
        height: 1440,
        fps: 30,
        bitrate_bps: 8_000_000,
    },
    QualityPreset {
        name: "2k60",
        width: 2560,
        height: 1440,
        fps: 60,
        bitrate_bps: 16_000_000,
    },
    QualityPreset {
        name: "2k90",
        width: 2560,
        height: 1440,
        fps: 90,
        bitrate_bps: 22_000_000,
    },
    QualityPreset {
        name: "2k120",
        width: 2560,
        height: 1440,
        fps: 120,
        bitrate_bps: 28_000_000,
    },
    QualityPreset {
        name: "2k144",
        width: 2560,
        height: 1440,
        fps: 144,
        bitrate_bps: 34_000_000,
    },
    QualityPreset {
        name: "4k30",
        width: 3840,
        height: 2160,
        fps: 30,
        bitrate_bps: 14_000_000,
    },
    QualityPreset {
        name: "4k60",
        width: 3840,
        height: 2160,
        fps: 60,
        bitrate_bps: 26_000_000,
    },
    QualityPreset {
        name: "4k90",
        width: 3840,
        height: 2160,
        fps: 90,
        bitrate_bps: 36_000_000,
    },
];

/// 旧预设名 → 规范档位名（向后兼容；旧邀请串 / 旧 UI 仍可用）。
const PRESET_ALIASES: &[(&str, &str)] = &[
    ("smooth", "720p30"),
    ("hd", "1080p30"),
    ("high_fps", "1080p60"),
    ("qhd", "2k30"),
    ("original", "4k60"),
];

/// 全部规范档位名（UI 下拉 / JSON Schema enum 用）。
pub fn preset_names() -> Vec<&'static str> {
    PRESETS.iter().map(|p| p.name).collect()
}

fn canonical_preset_key(raw: &str) -> String {
    let key = raw.trim().to_ascii_lowercase();
    if let Some((_, target)) = PRESET_ALIASES.iter().find(|(alias, _)| *alias == key) {
        return (*target).to_string();
    }
    // `1440p60` / `2160p90` 这类写法归一到 `2k60` / `4k90`。
    for (from, to) in [("1440p", "2k"), ("2160p", "4k")] {
        if let Some(rest) = key.strip_prefix(from) {
            return format!("{to}{rest}");
        }
    }
    key
}

pub fn parse_preset(name: &str) -> Option<QualityPreset> {
    let key = canonical_preset_key(name);
    PRESETS.iter().copied().find(|p| p.name == key)
}

/// H.264 Table A-1：`(level_idc, MaxMBPS, MaxFS, MaxBR[Main/Baseline, kbit/s])`。
///
/// 数值与 Chromium `media/video/h264_level_limits.cc` 一致；`level_idc` 用十进制
/// （3.1=31、4.0=40、4.2=42、5.1=51、5.2=52、6.0=60）。
const H264_LEVELS: &[(u8, u32, u32, u32)] = &[
    (31, 108_000, 3_600, 14_000),
    (32, 216_000, 5_120, 20_000),
    (40, 245_760, 8_192, 20_000),
    (41, 245_760, 8_192, 50_000),
    (42, 522_240, 8_704, 50_000),
    (50, 589_824, 22_080, 135_000),
    (51, 983_040, 36_864, 240_000),
    (52, 2_073_600, 36_864, 240_000),
    (60, 4_177_920, 139_264, 240_000),
    (61, 8_355_840, 139_264, 480_000),
    (62, 16_711_680, 139_264, 800_000),
];

/// 给定分辨率 / 帧率 / 码率，返回满足 Table A-1 的最小 `level_idc`（找不到时返回最高档 62）。
pub fn required_level_idc(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> u8 {
    let mbs = width.div_ceil(16).max(1) * height.div_ceil(16).max(1);
    let mbps = mbs.saturating_mul(fps.max(1));
    let kbps = bitrate_bps / 1000;
    for (idc, max_mbps, max_fs, max_br) in H264_LEVELS {
        if mbs <= *max_fs && mbps <= *max_mbps && kbps <= *max_br {
            return *idc;
        }
    }
    62
}

// ---------------------------------------------------------------------------
// RD18：阶梯式自适应控制器（分辨率 + 帧率 + 码率）
// ---------------------------------------------------------------------------

/// 自适应阶梯（**从高到低**）。
///
/// 按「代价」（像素 × 帧率）**严格不增**排序——每往下一档，CPU 与带宽负担都真的变小。
/// 这一点很关键：按「先降分辨率」排会出现 `2k60 → 1080p120` 这种**负担反而上升**的降档。
/// 只包含 `PRESETS` 里真实存在的档位。
pub const LADDER_NAMES: &[&str] = &[
    "4k90", "2k144", "4k60", "2k120", "2k90", "1080p144", "4k30", "1080p120", "2k60", "1080p90",
    "720p144", "1080p60", "2k30", "720p120", "720p90", "1080p30", "720p60", "900p30", "720p30",
    "540p24",
];

/// 解析阶梯（跳过任何不认识的档位名，保证 `LADDER_NAMES` 与 `PRESETS` 漂移时也不 panic）。
pub fn ladder() -> Vec<QualityPreset> {
    LADDER_NAMES
        .iter()
        .filter_map(|name| parse_preset(name))
        .collect()
}

/// 控制器当前输出的目标档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualityTarget {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

/// Phase B：当前窗口识别出的主要瓶颈类别（驱动差异化调节，避免把所有问题一锅端）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottleneckKind {
    None,
    Network,
    Encoder,
    Decoder,
    Both,
}

impl BottleneckKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Network => "network",
            Self::Encoder => "encoder",
            Self::Decoder => "decoder",
            Self::Both => "both",
        }
    }
}

/// ABR 策略模式：支持独立开关做 A/B 对照与一键回退到 Phase A 迟滞策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbrPolicy {
    /// Phase A 原有迟滞策略（可通过 `MRD_ABR_LEGACY=1` 回退）。
    Legacy,
    /// Phase B 瓶颈分类驱动策略（相对 min-RTT、2×250ms 降 20%、5s 稳定上探 5%、3s 重建冷却）。
    BottleneckAware,
}

/// 一个采样窗口内的信号（Host 每 250ms 汇总一次）。
#[derive(Debug, Clone, Copy, Default)]
pub struct Signals {
    /// 丢帧 / Viewer 请求关键帧 / datagram 发送失败，任一发生即为真。
    pub congestion: bool,
    /// Viewer 回报的 RTT（毫秒）；没有数据时为 `None`。
    pub rtt_ms: Option<u64>,
    /// 本窗口内单帧编码耗时最大值（毫秒）；没有数据时为 `None`。
    pub encode_ms_max: Option<f64>,
    /// Viewer 浏览器侧解码队列长度；没有数据时为 `None`。
    pub decode_queue: Option<u32>,
    /// RD21.20：写端队列等待延迟 EMA（ms）；TCP 模式无数据为 `None`。
    pub queue_delay_ms: Option<u32>,
    /// Phase B：当前编码是否处于 4:4:4（YUV444）模式；解码端过载时优先关闭 4:4:4。
    pub is_yuv444: bool,
    /// Phase B：底层链路/路径是否发生切换（重置 min-RTT 与队列延迟基线，避免永久锁低档）。
    pub path_changed: bool,
    /// 本窗口新增 QUIC 拥塞事件数（显著突发丢包时计入网络拥塞）。
    pub transport_loss_events: u64,
    /// QUIC 实测净交付速率（bps；桌面静止时可能偏低，仅作诊断与参考）。
    pub delivered_bps: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct AdaptiveConfig {
    /// ABR 策略模式（`Legacy` 或 `BottleneckAware`）。
    pub policy: AbrPolicy,
    /// RTT 高于它按拥塞处理（`Legacy` 直接使用；`BottleneckAware` 以相对 `min_rtt` 增量为主，
    /// 仅在绝对 RTT 达到 `2 * high_rtt_ms` 时兜底）。
    pub high_rtt_ms: u64,
    /// RTT 低于它才允许升档（`Legacy` 使用）。
    pub low_rtt_ms: u64,
    /// Phase B：相对滑动最小 RTT 的增量阈值（ms），用于区分「稳定高延迟中继/校园网」与「真实排队拥塞」。
    pub rtt_inflation_ms: u64,
    /// 单帧编码耗时超过它视为 CPU/媒体引擎过载（直接降档，降分辨率/帧率才真正减负）。
    pub cpu_overload_ms: f64,
    /// 解码队列超过它视为 Viewer 解不动。
    pub decode_queue_limit: u32,
    /// 两次降档之间的冷却。
    pub step_down_cooldown: Duration,
    /// 稳定多久才允许升档。
    pub step_up_interval: Duration,
    /// Phase B：分辨率/帧率/色度重建之间的最小冷却（默认 3s）。
    pub reconfig_cooldown: Duration,
    /// 刚降下来的档位，多久之内不许升回去（防震荡）。
    pub retry_backoff: Duration,
    /// 档内码率比例的下限（降到下限后改为降档）。
    pub min_scale: f64,
    /// 升档后的试探码率比例。
    pub probe_scale: f64,
    /// Phase B：按流量计费模式（移动网络限制上探，1 Mbps ≈ 450 MB/h）。
    pub metered: bool,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            policy: AbrPolicy::Legacy,
            high_rtt_ms: 180,
            low_rtt_ms: 120,
            rtt_inflation_ms: 60,
            // 120fps 的帧预算是 8.33ms；编码超过 12ms 说明这一档根本跑不动。
            cpu_overload_ms: 12.0,
            decode_queue_limit: 6,
            step_down_cooldown: Duration::from_secs(4),
            step_up_interval: Duration::from_secs(20),
            reconfig_cooldown: Duration::from_secs(8),
            retry_backoff: Duration::from_secs(120),
            min_scale: 0.5,
            probe_scale: 0.85,
            metered: false,
        }
    }
}

impl AdaptiveConfig {
    /// Phase B 瓶颈分类策略预设：2×250ms 拥塞降 20%，稳定 5s 上探 5%，清晰度优先（min_scale=0.20、重建冷却 10s）。
    pub fn phase_b() -> Self {
        Self {
            policy: AbrPolicy::BottleneckAware,
            high_rtt_ms: 180,
            low_rtt_ms: 120,
            rtt_inflation_ms: 60,
            cpu_overload_ms: 12.0,
            decode_queue_limit: 6,
            step_down_cooldown: Duration::from_millis(500),
            step_up_interval: Duration::from_secs(5),
            reconfig_cooldown: Duration::from_secs(10),
            retry_backoff: Duration::from_secs(45),
            min_scale: 0.20,
            probe_scale: 0.85,
            metered: false,
        }
    }

    /// 运行时策略开关：默认启用 Phase B；设 `MRD_ABR_LEGACY=1` 一键回退至 Phase A 策略；
    /// 设 `MRD_ABR_METERED=1` 启用按流量计费模式（限制上探）。
    pub fn from_env() -> Self {
        let legacy = std::env::var("MRD_ABR_LEGACY")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        let mut cfg = if legacy {
            Self::default()
        } else {
            Self::phase_b()
        };
        if std::env::var("MRD_ABR_METERED")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false)
        {
            cfg.metered = true;
        }
        cfg
    }
}

/// 阶梯式自适应控制器。
///
/// 降档快（2s 冷却）、升档慢（稳定 10s + 回退冷却 60s），档内再用码率比例做细调：
/// 先把码率比例乘性降到下限，仍不够再降一档（降分辨率/帧率）。
pub struct AdaptiveController {
    ladder: Vec<QualityPreset>,
    cfg: AdaptiveConfig,
    /// 用户请求的档位（**最高**允许的档位，索引最小）。
    best_index: usize,
    /// 最低允许降到的档位（索引最大）。
    worst_index: usize,
    index: usize,
    scale: f64,
    last_change: Instant,
    last_congestion: Instant,
    /// （刚降下来的档位索引, 降档时刻）——用于回退冷却。
    last_step_down: Option<(usize, Instant)>,
    /// 解码队列过限连续窗口数（≥2 才判真过载，防单窗抖动误降档）。
    decode_over_streak: u32,
    /// 编码耗时过限连续窗口数（≥3 才判真过载，防偶发尖峰误降档）。
    encode_over_streak: u8,
    /// RD21.18：上次档位（index）变化时刻，8s 冷却防分辨率横跳。
    last_tier_change: Option<Instant>,
    /// RD21.20：队列延迟探针驱动的帧率上限（RustDesk VideoQoS 式）：启动 30fps 爬升，
    /// 过载时先降 fps_cap（源头少采、保延迟），恢复后逐步放回请求上限。
    fps_cap: u32,
    /// 最近 20 个队列延迟样本（基线 = 窗口最小值，量「超额延迟」）。
    delay_window: std::collections::VecDeque<u32>,
    fps_bad: u8,
    fps_good: u8,
    /// Phase B：滑动最小 RTT 基线与更新时间（每 30s 允许缓慢重估，路径切换时立即重置）。
    min_rtt_ms: Option<u64>,
    min_rtt_updated_at: Option<Instant>,
    /// Phase B：连续拥塞窗口计数（持续 2 个 250ms 窗口触发 -20% 减码）。
    congestion_streak: u8,
    /// Phase B：最近一次识别出的主要瓶颈类别。
    last_bottleneck: BottleneckKind,
    /// Phase B：解码过载且当前为 4:4:4 时置位，通知宿主优先关闭 4:4:4 回退 4:2:0。
    disable_444_pending: bool,
    /// 最近拥塞触发时记录的带宽天花板（bps）与时刻，用于阻尼上探、避免 2–3 分钟周期性冲顶崩溃。
    congested_ceiling_bps: Option<u32>,
    last_ceiling_hit: Option<Instant>,
    /// 温和冷启动/切档爬坡状态：未遇到拥塞时每秒 +25% 快速收敛至预设上限或天花板。
    startup_ramp: bool,
}

impl AdaptiveController {
    /// 以用户请求的档位为上限启动；`floor` 为最低允许降到的档位名（默认阶梯最低档）。
    pub fn new(requested: QualityPreset, cfg: AdaptiveConfig) -> Self {
        Self::with_floor(requested, None, cfg)
    }

    /// 以「分辨率 / 帧率」请求启动：取阶梯里**代价不超过请求且最接近**的一档作为上限。
    ///
    /// 请求不在阶梯上（例如自定义 `maxWidth/maxHeight/maxFps`）时也能用。
    pub fn for_target(width: u32, height: u32, fps: u32, cfg: AdaptiveConfig) -> Self {
        Self::for_target_with_source(width, height, fps, u32::MAX, u32::MAX, cfg)
    }

    /// 同 [`Self::for_target`]，但把阶梯**钳制到源分辨率**。
    ///
    /// 源只有 2560×1440 时，4K 档位根本达不到（`fit_even` 不放大），降档落到 4K30 只会
    /// 白白损失帧率——真机实测中曾出现从 2K90 掉到 4K30 的情况。源尺寸未知时传 `u32::MAX`。
    pub fn for_target_with_source(
        width: u32,
        height: u32,
        fps: u32,
        src_width: u32,
        src_height: u32,
        cfg: AdaptiveConfig,
    ) -> Self {
        let full = ladder();
        // 只保留分辨率不超过源的档位；源比所有档位都小时至少保留最低档。
        let mut ladder: Vec<QualityPreset> = full
            .iter()
            .copied()
            .filter(|p| p.width <= src_width && p.height <= src_height)
            .collect();
        if ladder.is_empty() {
            ladder.push(*full.last().expect("阶梯不能为空"));
        }
        let want = width as u64 * height as u64 * fps.max(1) as u64;
        // P1-10：选档同时约束宽/高/帧率，避免 1080p 源按「面积×帧率」被选成 720p120。
        let best = ladder
            .iter()
            .position(|p| p.width <= width && p.height <= height && p.fps <= fps.max(1))
            .or_else(|| {
                ladder
                    .iter()
                    .position(|p| p.width as u64 * p.height as u64 * p.fps as u64 <= want)
            })
            .unwrap_or(ladder.len().saturating_sub(1));
        let worst = ladder.len().saturating_sub(1).max(best);
        // 初始不人为强压 30fps（由实际拥塞/队列延迟探针驱动降帧），避免局域网起步锁 30fps。
        let fps_cap = u32::MAX;
        let now = Instant::now();
        Self {
            ladder,
            cfg,
            best_index: best,
            worst_index: worst,
            index: best,
            scale: 1.0,
            last_change: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
            last_congestion: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
            last_step_down: None,
            decode_over_streak: 0,
            encode_over_streak: 0,
            last_tier_change: None,
            fps_cap,
            delay_window: std::collections::VecDeque::new(),
            fps_bad: 0,
            fps_good: 0,
            min_rtt_ms: None,
            min_rtt_updated_at: None,
            congestion_streak: 0,
            last_bottleneck: BottleneckKind::None,
            disable_444_pending: false,
            congested_ceiling_bps: None,
            last_ceiling_hit: None,
            startup_ramp: false,
        }
    }

    pub fn with_floor(
        requested: QualityPreset,
        floor: Option<QualityPreset>,
        cfg: AdaptiveConfig,
    ) -> Self {
        let ladder = ladder();
        let best_index = ladder.iter().position(|p| *p == requested).unwrap_or(0);
        let worst_index = floor
            .and_then(|f| ladder.iter().position(|p| *p == f))
            .unwrap_or(ladder.len().saturating_sub(1));
        let worst_index = worst_index.max(best_index);
        let fps_cap = u32::MAX;
        let now = Instant::now();
        Self {
            ladder,
            cfg,
            best_index,
            worst_index,
            index: best_index,
            scale: 1.0,
            last_change: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
            last_congestion: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
            last_step_down: None,
            decode_over_streak: 0,
            encode_over_streak: 0,
            last_tier_change: None,
            fps_cap,
            delay_window: std::collections::VecDeque::new(),
            fps_bad: 0,
            fps_good: 0,
            min_rtt_ms: None,
            min_rtt_updated_at: None,
            congestion_streak: 0,
            last_bottleneck: BottleneckKind::None,
            disable_444_pending: false,
            congested_ceiling_bps: None,
            last_ceiling_hit: None,
            startup_ramp: false,
        }
    }

    /// 温和冷启动或手动切档后保留已学安全带宽（避免首秒/切到 2K 瞬间盲打高码率）。
    pub fn with_initial_bitrate_hint(&mut self, hint_bps: u32) {
        let preset_bps = self.ladder[self.index].bitrate_bps.max(1);
        let next_scale =
            (hint_bps.max(500_000) as f64 / preset_bps as f64).clamp(self.cfg.min_scale, 1.0);
        self.scale = next_scale;
        self.startup_ramp = next_scale < 0.99;
    }

    pub fn congested_ceiling_bps(&self) -> Option<u32> {
        self.congested_ceiling_bps
    }

    pub fn current(&self) -> QualityTarget {
        let p = self.ladder[self.index];
        QualityTarget {
            width: p.width,
            height: p.height,
            fps: p.fps.min(self.fps_cap),
            bitrate_bps: ((p.bitrate_bps as f64) * self.scale).max(500_000.0) as u32,
        }
    }

    pub fn tier_index(&self) -> usize {
        self.index
    }

    pub fn scale(&self) -> f64 {
        self.scale
    }

    pub fn policy(&self) -> AbrPolicy {
        self.cfg.policy
    }

    pub fn last_bottleneck(&self) -> BottleneckKind {
        self.last_bottleneck
    }

    pub fn min_rtt_ms(&self) -> Option<u64> {
        self.min_rtt_ms
    }

    /// 消费「解码过载请关闭 4:4:4 回退 4:2:0」信号（一次消费后复位）。
    pub fn take_disable_444(&mut self) -> bool {
        std::mem::take(&mut self.disable_444_pending)
    }

    /// 链路切换或路径变化时重置 RTT / 队列延迟基线，避免中继或弱网后永久锁低档。
    pub fn reset_path_baseline(&mut self) {
        self.min_rtt_ms = None;
        self.min_rtt_updated_at = None;
        self.delay_window.clear();
        self.congestion_streak = 0;
        self.fps_bad = 0;
        self.fps_good = 0;
        self.last_step_down = None;
        self.congested_ceiling_bps = None;
        self.last_ceiling_hit = None;
    }

    pub fn set_metered(&mut self, metered: bool) {
        self.cfg.metered = metered;
    }

    /// 汇总一个窗口的信号；目标变化时返回 `Some(新目标)`。
    pub fn on_signals(&mut self, s: &Signals, now: Instant) -> Option<QualityTarget> {
        if s.path_changed {
            self.reset_path_baseline();
        }
        if self.cfg.policy == AbrPolicy::BottleneckAware {
            return self.on_signals_bottleneck_aware(s, now);
        }
        self.on_signals_legacy(s, now)
    }

    fn on_signals_bottleneck_aware(&mut self, s: &Signals, now: Instant) -> Option<QualityTarget> {
        // 1) 更新滑动最小 RTT 基线（30s 后允许缓慢重估，避免切网/中继后基线陈旧）。
        let rtt_inflated = if let Some(rtt) = s.rtt_ms {
            let stale = self
                .min_rtt_updated_at
                .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(30));
            let base = match self.min_rtt_ms {
                None => {
                    self.min_rtt_ms = Some(rtt);
                    self.min_rtt_updated_at = Some(now);
                    rtt
                }
                Some(prev) if rtt <= prev => {
                    self.min_rtt_ms = Some(rtt);
                    self.min_rtt_updated_at = Some(now);
                    rtt
                }
                Some(prev) if stale => {
                    // 缓慢向上跟踪新路径的稳定基线（取 1/2 折中，防止瞬间尖峰污染基线）
                    let next_base = (prev + rtt) / 2;
                    self.min_rtt_ms = Some(next_base);
                    self.min_rtt_updated_at = Some(now);
                    next_base
                }
                Some(prev) => prev,
            };
            rtt.saturating_sub(base) >= self.cfg.rtt_inflation_ms
        } else {
            false
        };

        // 2) 更新发送等待延迟窗口（基于相对最小基线的超额延迟）
        let mut delay_elevated = false;
        let mut delay_healthy = false;
        if let Some(qd) = s.queue_delay_ms {
            self.delay_window.push_back(qd);
            if self.delay_window.len() > 20 {
                self.delay_window.pop_front();
            }
            let baseline = self.delay_window.iter().min().copied().unwrap_or(qd);
            let excess = qd.saturating_sub(baseline);
            if excess >= 2000 {
                let before = self.current();
                self.fps_cap = (before.fps / 2).max(5);
                self.fps_bad = 0;
                self.fps_good = 0;
                self.congestion_streak = 0;
                self.last_congestion = now;
                self.last_bottleneck = BottleneckKind::Network;
                let after = self.current();
                if after != before {
                    self.last_change = now;
                    return Some(after);
                }
            } else if excess >= 100 || qd >= 250 {
                // 持续高排队延迟会把 20 窗 min 基线整体抬高，使 excess 归零；
                // 对超出互动预算（250ms）的绝对排队延迟必须持续视为拥塞，防止 ABR 误升码率。
                delay_elevated = true;
                self.fps_good = 0;
            } else if excess < 50 && qd < 120 {
                delay_healthy = true;
            }
        }

        // 3) 识别三类瓶颈：编码慢（连续 3 窗防抖）、解码慢、网络拥塞
        let budget_ms = 1000.0 / self.current().fps.max(1) as f64;
        let encode_limit = self.cfg.cpu_overload_ms.max(budget_ms * 0.9);
        if let Some(m) = s.encode_ms_max {
            if m > encode_limit {
                self.encode_over_streak = self.encode_over_streak.saturating_add(1);
            } else {
                self.encode_over_streak = 0;
            }
        }
        let enc_bad = self.encode_over_streak >= 3;

        if let Some(q) = s.decode_queue {
            if q > self.cfg.decode_queue_limit {
                self.decode_over_streak = self.decode_over_streak.saturating_add(1);
            } else {
                self.decode_over_streak = 0;
            }
        }
        let dec_bad = self.decode_over_streak >= 2;

        let extreme_abs_rtt = s
            .rtt_ms
            .is_some_and(|r| r >= self.cfg.high_rtt_ms.saturating_mul(2));
        // 忽略偶发轻微探测拥塞事件（如 BBR 正常探顶 1–4 次/250ms），仅在持续显著突发时判拥塞。
        let heavy_transport_loss = s.transport_loss_events >= 5;
        let net_bad = s.congestion
            || rtt_inflated
            || delay_elevated
            || extreme_abs_rtt
            || heavy_transport_loss;

        self.last_bottleneck = match (net_bad, enc_bad, dec_bad) {
            (false, false, false) => BottleneckKind::None,
            (true, false, false) => BottleneckKind::Network,
            (false, true, false) => BottleneckKind::Encoder,
            (false, false, true) => BottleneckKind::Decoder,
            _ => BottleneckKind::Both,
        };

        let reconfig_cool = self
            .last_tier_change
            .is_some_and(|at| now.saturating_duration_since(at) < self.cfg.reconfig_cooldown);

        // 4) 按瓶颈类别差异化决策（单一控制环，不叠加两套调节）
        if dec_bad {
            self.last_congestion = now;
            self.congestion_streak = 0;
            if s.is_yuv444 {
                // 解码慢优先停 4:4:4（回退 4:2:0 立刻释放色度解码负载，不必盲降分辨率）
                self.disable_444_pending = true;
                self.decode_over_streak = 0;
                self.last_tier_change = Some(now);
                self.last_change = now;
                return None;
            }
            if !reconfig_cool {
                let before = self.current();
                self.decode_over_streak = 0;
                self.step_down(now);
                let after = self.current();
                return (after != before).then_some(after);
            }
            return None;
        }

        if enc_bad {
            self.last_congestion = now;
            self.congestion_streak = 0;
            if !reconfig_cool {
                let before = self.current();
                self.encode_over_streak = 0;
                self.step_down(now);
                let after = self.current();
                return (after != before).then_some(after);
            }
            return None;
        }

        if net_bad {
            self.last_congestion = now;
            self.congestion_streak = self.congestion_streak.saturating_add(1);
            // 持续两个 250ms 拥塞窗再动作，过滤单窗偶发毛刺
            if self.congestion_streak < 2 {
                return None;
            }
            self.congestion_streak = 0;
            if now.saturating_duration_since(self.last_change) < self.cfg.step_down_cooldown {
                return None;
            }
            let before = self.current();
            self.startup_ramp = false;
            self.congested_ceiling_bps = Some(
                self.congested_ceiling_bps
                    .map_or(before.bitrate_bps, |prev| prev.min(before.bitrate_bps)),
            );
            self.last_ceiling_hit = Some(now);
            if self.scale > self.cfg.min_scale + 1e-6 {
                // 带宽突降快速减码 20%
                self.scale = (self.scale * 0.80).max(self.cfg.min_scale);
                self.last_change = now;
            } else if !reconfig_cool && self.index < self.worst_index {
                self.step_down(now);
            } else if before.fps > 10 {
                self.fps_cap = (before.fps * 4 / 5).max(10);
                self.last_change = now;
            }
            let after = self.current();
            return (after != before).then_some(after);
        }

        // 5) 稳定无拥塞窗口：先清拥塞连窗，允许低延迟下逐步放回 fps_cap
        self.congestion_streak = 0;
        // P1-10：TCP 等无 queue_delay_ms 样本的链路，只要 RTT 稳定偏低同样允许恢复 fps_cap。
        let rtt_healthy_for_fps =
            s.queue_delay_ms.is_none() && s.rtt_ms.is_some_and(|r| r <= self.cfg.low_rtt_ms);
        if delay_healthy || rtt_healthy_for_fps {
            self.fps_good = (self.fps_good + 1).min(3);
            if self.fps_good >= 2 && self.fps_cap < self.ladder[self.best_index].fps {
                let before = self.current();
                self.fps_cap =
                    (self.fps_cap.saturating_mul(5) / 4 + 1).min(self.ladder[self.best_index].fps);
                self.fps_good = 0;
                let after = self.current();
                if after != before {
                    self.last_change = now;
                    return Some(after);
                }
            }
        }

        // 稳定探测上行：
        // - 冷启动爬坡期（无拥塞历史）：每 1s 上探 +25%，快速收敛到链路可用带宽；
        // - 常态稳定期：每 5s 上探 +5%，若逼近 `0.85 * congested_ceiling_bps` 则暂缓上探，
        //   持续健康满 30s 后逐步放宽天花板 15%，抑制 2–3 分钟一次的周期性冲顶崩溃。
        s.rtt_ms?;
        let (up_interval, up_factor) = if self.startup_ramp {
            (Duration::from_secs(1), 1.25)
        } else {
            (self.cfg.step_up_interval, 1.05)
        };
        if now.saturating_duration_since(self.last_congestion) < up_interval
            || now.saturating_duration_since(self.last_change) < up_interval
        {
            return None;
        }
        if let (Some(ceil), Some(hit_at)) = (self.congested_ceiling_bps, self.last_ceiling_hit) {
            if now.saturating_duration_since(hit_at) >= Duration::from_secs(30) {
                let relaxed = ((ceil as f64) * 1.15) as u32;
                if relaxed >= self.ladder[self.best_index].bitrate_bps {
                    self.congested_ceiling_bps = None;
                    self.last_ceiling_hit = None;
                } else {
                    self.congested_ceiling_bps = Some(relaxed);
                    self.last_ceiling_hit = Some(now);
                }
            }
        }
        let before = self.current();
        let soft_cap_bps = self
            .congested_ceiling_bps
            .map(|c| ((c as f64) * 0.85).max(500_000.0) as u32);
        let max_scale_for_tier = if self.cfg.metered {
            0.75
        } else if let Some(cap_bps) = soft_cap_bps {
            let tier_bps = self.ladder[self.index].bitrate_bps.max(1) as f64;
            (cap_bps as f64 / tier_bps).clamp(self.cfg.min_scale, 1.0)
        } else {
            1.0
        };
        if self.scale < max_scale_for_tier - 1e-6 {
            self.scale = (self.scale * up_factor).min(max_scale_for_tier);
            if self.scale >= max_scale_for_tier - 1e-6 {
                self.startup_ramp = false;
            }
            self.last_change = now;
        } else if self.cfg.metered {
            // 按流量计费模式：不向上跨档
            return None;
        } else if soft_cap_bps.is_some() {
            // 已逼近历史拥塞天花板：等待 30s 健康放宽后再跨档试探，防止反复冲顶降级。
            return None;
        } else if self.index > self.best_index && !reconfig_cool {
            let up = self.step_up_index();
            let blocked = self.last_step_down.is_some_and(|(idx, at)| {
                up <= idx && now.saturating_duration_since(at) < self.cfg.retry_backoff
            });
            if blocked {
                return None;
            }
            self.index = up;
            self.scale = self.cfg.probe_scale;
            self.last_tier_change = Some(now);
            self.last_change = now;
        }
        let after = self.current();
        (after != before).then_some(after)
    }

    fn on_signals_legacy(&mut self, s: &Signals, now: Instant) -> Option<QualityTarget> {
        let rtt_high = s.rtt_ms.is_some_and(|r| r >= self.cfg.high_rtt_ms);
        let mut congested = s.congestion || rtt_high;
        // 编码过载阈值相对当前档帧预算：30fps 时单帧预算 33ms，编码 13ms 只是抖动不是过载；
        // 固定 12ms 阈值会把任何 ≥60fps 档位偶发尖峰判成过载并一路降到底（真机实测）。
        let budget_ms = 1000.0 / self.current().fps.max(1) as f64;
        let encode_limit = self.cfg.cpu_overload_ms.max(budget_ms * 0.9);
        let encode_over = s.encode_ms_max.is_some_and(|m| m > encode_limit);
        // RD21.18：按「上报次数」累计——宿主只在新 ViewerStats 到达的那拍传 Some(q)，
        // 其余拍传 None（不清零也不累加）。连续 3 次过限上报才判真过载。
        // 旧实现按 tick 对持有值累加，单次上报就能凑满连窗、误判降档横跳。
        if let Some(q) = s.decode_queue {
            if q > self.cfg.decode_queue_limit {
                self.decode_over_streak = self.decode_over_streak.saturating_add(1);
            } else {
                self.decode_over_streak = 0;
            }
        }
        let decode_bad = self.decode_over_streak >= 3;

        // RD21.20：队列延迟探针（RustDesk VideoQoS 式）——超额延迟（窗口基线以上）驱动
        // fps_cap：≥2s 立即减半；≥150ms 连 3 窗先降码率、码率见底再降 fps_cap；
        // <50ms 连 2 窗逐步放回请求上限。返回目标变化立即生效（源头少采帧、钳延迟）。
        let mut delay_fps_cut = false;
        if let Some(qd) = s.queue_delay_ms {
            self.delay_window.push_back(qd);
            if self.delay_window.len() > 20 {
                self.delay_window.pop_front();
            }
            let baseline = self.delay_window.iter().min().copied().unwrap_or(qd);
            let excess = qd.saturating_sub(baseline);
            let before = self.current();
            if excess >= 2000 {
                self.fps_cap = (before.fps / 2).max(5);
                self.fps_bad = 0;
                self.fps_good = 0;
                self.last_congestion = now;
                let after = self.current();
                if after != before {
                    self.last_change = now;
                    return Some(after);
                }
            } else if excess >= 150 || qd >= 250 {
                self.fps_bad = (self.fps_bad + 1).min(3);
                self.fps_good = 0;
                if self.fps_bad >= 3 {
                    self.fps_bad = 0;
                    congested = true;
                    if self.scale <= self.cfg.min_scale + 1e-6 {
                        delay_fps_cut = true;
                    }
                }
            } else if excess < 50 && qd < 120 {
                self.fps_bad = 0;
                self.fps_good = (self.fps_good + 1).min(3);
                if self.fps_good >= 2 && self.fps_cap < self.ladder[self.best_index].fps {
                    self.fps_cap = (self.fps_cap.saturating_mul(5) / 4 + 1)
                        .min(self.ladder[self.best_index].fps);
                    self.fps_good = 0;
                    let after = self.current();
                    if after != before {
                        self.last_change = now;
                        return Some(after);
                    }
                }
            }
        }

        if congested || decode_bad || encode_over {
            if congested || decode_bad {
                self.last_congestion = now;
            }
            if now.saturating_duration_since(self.last_change) < self.cfg.step_down_cooldown {
                return None;
            }
            let before = self.current();
            // RD21.18：档位变化冷却 8s（防分辨率反复横跳）；冷却期内改走码率比例细调。
            let tier_cool = self
                .last_tier_change
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(8));
            if decode_bad && !congested && !tier_cool {
                // 解码跟不上：降码率救不了（解码负载由分辨率/帧率决定），直接降一档。
                self.step_down(now);
            } else if self.scale > self.cfg.min_scale + 1e-6 {
                // RD21.19：下探放缓（0.65→0.7）+ 冷却拉长，抑制周期性质量泵振（糊↔清循环）。
                self.scale = (self.scale * 0.7).max(self.cfg.min_scale);
                self.last_change = now;
            } else if delay_fps_cut {
                // 码率已见底：先降帧率上限（源头少采）而非降分辨率（RustDesk 式）。
                self.fps_cap = (before.fps * 4 / 5).max(5);
                self.last_change = now;
            } else if !tier_cool {
                self.step_down(now);
            }
            let after = self.current();
            return (after != before).then_some(after);
        }

        // 稳定：RTT 必须已知且偏低，否则不升档（没有 RTT 数据时保守处理）。
        let rtt_ok = s.rtt_ms.is_some_and(|r| r <= self.cfg.low_rtt_ms);
        if !rtt_ok {
            return None;
        }
        if now.saturating_duration_since(self.last_congestion) < self.cfg.step_up_interval
            || now.saturating_duration_since(self.last_change) < self.cfg.step_up_interval
        {
            return None;
        }
        let before = self.current();
        if self.scale < 1.0 - 1e-6 {
            self.scale = (self.scale * 1.15).min(1.0);
            self.last_change = now;
        } else if self.index > self.best_index {
            if self
                .last_tier_change
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(8))
            {
                return None;
            }
            let up = self.step_up_index();
            let blocked = self.last_step_down.is_some_and(|(idx, at)| {
                up <= idx && now.saturating_duration_since(at) < self.cfg.retry_backoff
            });
            if blocked {
                return None;
            }
            self.index = up;
            self.scale = self.cfg.probe_scale;
            self.last_change = now;
        }
        let after = self.current();
        (after != before).then_some(after)
    }

    fn step_up_index(&self) -> usize {
        if self.index <= self.best_index {
            return self.best_index;
        }
        let cur = self.ladder[self.index];
        // 升档优先回到同分辨率更高帧率（与 step_down 对称），其次回退到上一档。
        ((self.best_index)..self.index)
            .rev()
            .find(|&i| {
                let p = self.ladder[i];
                p.width == cur.width && p.height == cur.height && p.fps > cur.fps
            })
            .unwrap_or(self.index - 1)
    }

    fn step_down(&mut self, now: Instant) {
        let from = self.index;
        let prev_bps = self.current().bitrate_bps;
        if self.index < self.worst_index {
            let cur = self.ladder[self.index];
            // 降档优先同分辨率降帧率（如 1080p60 -> 1080p30），其次降分辨率且不反向拉高帧率，
            // 彻底避免 1080p60 直接掉到 720p120 瞬间糊成 720p。
            let next_idx = ((self.index + 1)..=self.worst_index)
                .find(|&i| {
                    let p = self.ladder[i];
                    p.width == cur.width && p.height == cur.height && p.fps < cur.fps
                })
                .or_else(|| {
                    ((self.index + 1)..=self.worst_index).find(|&i| self.ladder[i].fps <= cur.fps)
                })
                .unwrap_or(self.index + 1);
            self.index = next_idx;
            self.last_step_down = Some((from, now));
            self.last_tier_change = Some(now);
            // 保持码率单调连续：绝不能把 scale 重置回 1.0，否则会出现降档后目标码率反而升高的震荡。
            let next_preset_bps = self.ladder[next_idx].bitrate_bps.max(1) as f64;
            self.scale = (prev_bps as f64 / next_preset_bps).clamp(self.cfg.min_scale, 0.90);
        } else {
            self.scale = self.cfg.min_scale;
        }
        self.last_change = now;
    }
}

/// Phase B：多会话资源准入预算（前台交互优先于后台桌面墙预览；各会话独立隔离，绝不串用不同权限画面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAdmissionBudget {
    /// 允许并发的总会话上限（含前台与后台预览）。
    pub max_sessions: usize,
    /// 总出口带宽预算（bps，默认 60 Mbps）。
    pub max_total_bitrate_bps: u64,
    /// 总像素吞吐预算（像素/秒，默认 500 MP/s ≈ 2 路 4K60）。
    pub max_total_pixels_per_sec: u64,
}

impl Default for SessionAdmissionBudget {
    fn default() -> Self {
        Self {
            max_sessions: 16,
            max_total_bitrate_bps: 60_000_000,
            max_total_pixels_per_sec: 500_000_000,
        }
    }
}

/// 准入决策结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// 允许接入，按给定上限运行（前台保持全档，后台预览在资源紧张时降档）。
    Allow {
        max_width: u32,
        max_height: u32,
        max_fps: u32,
        max_bitrate_bps: u32,
    },
    /// 拒绝接入（返回明确原因）。
    Reject(&'static str),
}

impl SessionAdmissionBudget {
    /// 根据当前活跃前台/后台预览会话数与请求角色计算准入与预算上限。
    ///
    /// 原则：
    /// - 前台交互会话优先于桌面墙预览：资源紧张时先压低后台预览，不因后台预览而误拒前台；
    /// - 仅当后台预览已触及总会话上限或总预算耗尽时，拒绝新增后台预览。
    pub fn evaluate(
        &self,
        is_foreground: bool,
        active_foreground: usize,
        active_wall_previews: usize,
        used_bitrate_bps: u64,
        used_pixels_per_sec: u64,
    ) -> AdmissionDecision {
        let total = active_foreground + active_wall_previews;
        if total >= self.max_sessions {
            return AdmissionDecision::Reject("too_many_viewers");
        }
        if is_foreground {
            // 前台会话优先：按剩余总出口做温和保底，不因后台预览压死前台
            let remaining_bps = self
                .max_total_bitrate_bps
                .saturating_sub(used_bitrate_bps)
                .max(8_000_000)
                .min(u32::MAX as u64) as u32;
            return AdmissionDecision::Allow {
                max_width: 3840,
                max_height: 2160,
                max_fps: 120,
                max_bitrate_bps: remaining_bps,
            };
        }
        // 后台桌面墙预览：总预算已超 85% 时降级为极轻预览，超过 100% 时拒绝新增后台预览
        if used_bitrate_bps >= self.max_total_bitrate_bps
            || used_pixels_per_sec >= self.max_total_pixels_per_sec
        {
            return AdmissionDecision::Reject("resource_budget_exhausted_for_preview");
        }
        if active_foreground > 0
            || used_bitrate_bps >= self.max_total_bitrate_bps * 70 / 100
            || used_pixels_per_sec >= self.max_total_pixels_per_sec * 70 / 100
        {
            // 前台活跃或负载较高：桌面墙预览自动降为 640×360 @ 1fps / 400kbps
            AdmissionDecision::Allow {
                max_width: 640,
                max_height: 360,
                max_fps: 1,
                max_bitrate_bps: 400_000,
            }
        } else {
            AdmissionDecision::Allow {
                max_width: 960,
                max_height: 540,
                max_fps: 2,
                max_bitrate_bps: 800_000,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abr_steps_down_on_congestion_and_recovers_on_stable_low_rtt() {
        let cfg = AbrConfig::for_target(6_000_000, 60);
        let mut abr = AbrController::new(cfg);
        let t0 = Instant::now();

        let d1 = abr.on_congestion(t0).expect("must step down");
        assert_eq!(d1.bitrate_bps, 4_500_000);
        assert_eq!(d1.fps, 60);

        // 冷却期内不重复降档
        assert!(abr.on_congestion(t0 + Duration::from_secs(1)).is_none());

        // 持续拥塞降到一半以下，帧率降至 30
        let d2 = abr.on_congestion(t0 + Duration::from_secs(3)).unwrap();
        assert_eq!(d2.bitrate_bps, 3_375_000);
        let d3 = abr.on_congestion(t0 + Duration::from_secs(6)).unwrap();
        assert!(d3.bitrate_bps <= 3_000_000);
        assert_eq!(d3.fps, 30);

        // 稳定低 RTT 5 秒后开始回升
        assert!(abr.on_rtt(20, t0 + Duration::from_secs(8)).is_none());
        let up = abr.on_rtt(20, t0 + Duration::from_secs(12)).unwrap();
        assert!(up.bitrate_bps > d3.bitrate_bps);
    }

    #[test]
    fn presets_map_to_expected_resolutions() {
        assert_eq!(parse_preset("smooth").unwrap().width, 1280);
        assert_eq!(parse_preset("1080p30").unwrap().height, 1080);
        assert_eq!(parse_preset("1080p60").unwrap().fps, 60);
        assert_eq!(parse_preset("2k30").unwrap().width, 2560);
        assert_eq!(parse_preset("original").unwrap().width, 3840);
        assert_eq!(parse_preset("4k60").unwrap().fps, 60);
        assert!(parse_preset("unknown").is_none());
    }

    #[test]
    fn every_resolution_offers_30_60_90_120_and_2k_has_60() {
        for (w, h) in [(1280, 720), (1920, 1080), (2560, 1440)] {
            for fps in [30, 60, 90, 120, 144] {
                let name = match (w, h) {
                    (1280, 720) => format!("720p{fps}"),
                    (1920, 1080) => format!("1080p{fps}"),
                    _ => format!("2k{fps}"),
                };
                let p = parse_preset(&name).unwrap_or_else(|| panic!("missing preset {name}"));
                assert_eq!((p.width, p.height, p.fps), (w, h, fps), "{name}");
            }
        }
        // 4K 只给到 90：4K120 / 4K144 需要 Level 6.0+，暂不开放。
        assert!(parse_preset("4k30").is_some());
        assert!(parse_preset("4k60").is_some());
        assert!(parse_preset("4k90").is_some());
        assert!(parse_preset("4k120").is_none());
        assert!(parse_preset("4k144").is_none());
        // 2K144 / 1440p144 别名可解析，且刚好落在 H.264 Level 5.2 上限（2,073,600 MB/s）。
        assert_eq!(parse_preset("1440p144").unwrap().name, "2k144");
        assert_eq!(parse_preset("2k144").unwrap().level_idc(), 52);
        assert_eq!(parse_preset("2k60").unwrap().fps, 60);
        assert_eq!(preset_names().len(), PRESETS.len());
    }

    #[test]
    fn legacy_aliases_and_1440p_2160p_spellings_still_resolve() {
        assert_eq!(parse_preset("smooth").unwrap().name, "720p30");
        assert_eq!(parse_preset("hd").unwrap().name, "1080p30");
        assert_eq!(parse_preset("high_fps").unwrap().name, "1080p60");
        assert_eq!(parse_preset("qhd").unwrap().name, "2k30");
        assert_eq!(parse_preset("original").unwrap().name, "4k60");
        assert_eq!(parse_preset("1440p60").unwrap().name, "2k60");
        assert_eq!(parse_preset("2160p90").unwrap().name, "4k90");
        assert_eq!(parse_preset("  2K90  ").unwrap().name, "2k90");
    }

    #[test]
    fn required_level_matches_table_a1() {
        // 720p30 = Level 3.1；1080p30 = 4.0；1080p60 = 4.2；1080p120 = 5.1。
        assert_eq!(required_level_idc(1280, 720, 30, 3_000_000), 31);
        assert_eq!(required_level_idc(1920, 1080, 30, 6_000_000), 40);
        assert_eq!(required_level_idc(1920, 1080, 60, 10_000_000), 42);
        assert_eq!(required_level_idc(1920, 1080, 120, 18_000_000), 51);
        // 2K60 = 5.1；2K90/120 = 5.2。
        assert_eq!(required_level_idc(2560, 1440, 60, 18_000_000), 51);
        assert_eq!(required_level_idc(2560, 1440, 90, 25_000_000), 52);
        assert_eq!(required_level_idc(2560, 1440, 120, 32_000_000), 52);
        // 4K30 = 5.1；4K60 = 5.2；4K90 = 6.0（这也是不开放 4K120 的原因）。
        assert_eq!(required_level_idc(3840, 2160, 30, 20_000_000), 51);
        assert_eq!(required_level_idc(3840, 2160, 60, 35_000_000), 52);
        assert_eq!(required_level_idc(3840, 2160, 90, 50_000_000), 60);
        // 预设自带的 level 提示与函数一致。
        assert_eq!(parse_preset("2k120").unwrap().level_idc(), 52);
    }

    #[test]
    fn ladder_is_ordered_and_covers_every_preset() {
        let l = ladder();
        assert_eq!(l.len(), LADDER_NAMES.len(), "阶梯里不能有解析不出来的档位");
        // 阶梯必须覆盖全部预设（否则某个档位永远升不到）。
        for p in PRESETS {
            assert!(l.contains(p), "阶梯缺少档位 {}", p.name);
        }
        // 从高到低：码率与像素×帧率的「代价」不应出现明显倒挂。
        for w in l.windows(2) {
            let cost = |p: &QualityPreset| p.width as u64 * p.height as u64 * p.fps as u64;
            assert!(
                cost(&w[0]) >= cost(&w[1]),
                "{} 应不低于 {}",
                w[0].name,
                w[1].name
            );
        }
    }

    fn sig(congestion: bool, rtt: Option<u64>) -> Signals {
        Signals {
            congestion,
            rtt_ms: rtt,
            ..Default::default()
        }
    }

    #[test]
    fn adaptive_scales_bitrate_then_steps_down_a_tier() {
        let cfg = AdaptiveConfig::default();
        let mut c = AdaptiveController::new(parse_preset("2k90").unwrap(), cfg);
        c.fps_cap = u32::MAX; // 隔离 fps_cap 启动爬升语义，本测试只验证档位/码率阶梯
        let t0 = Instant::now();
        assert_eq!(c.current().fps, 90);

        // 第一次拥塞：只降码率比例，档位不变。
        let first = c.on_signals(&sig(true, Some(40)), t0).expect("必须降");
        assert_eq!((first.width, first.height, first.fps), (2560, 1440, 90));
        assert!(first.bitrate_bps < 40_000_000);

        // 冷却期内不重复降档。
        assert!(c
            .on_signals(&sig(true, Some(40)), t0 + Duration::from_secs(1))
            .is_none());

        // 持续拥塞：比例降到底后降一档（分辨率/帧率下降）。
        let mut now = t0;
        let mut last = first;
        for _ in 0..8 {
            now += Duration::from_secs(3);
            if let Some(next) = c.on_signals(&sig(true, Some(40)), now) {
                last = next;
            }
        }
        assert!(
            last.width < 2560 || last.fps < 90,
            "持续拥塞必须降档，实际 {last:?}"
        );
    }

    #[test]
    fn adaptive_uses_real_rtt_for_both_directions() {
        let cfg = AdaptiveConfig::default();
        let mut c = AdaptiveController::new(parse_preset("1080p60").unwrap(), cfg);
        let t0 = Instant::now();

        // 高 RTT 按拥塞处理。
        let down = c
            .on_signals(&sig(false, Some(400)), t0)
            .expect("高 RTT 必须降");
        assert!(down.bitrate_bps < 20_000_000);

        // 没有 RTT 数据时绝不升档（保守）。
        assert!(c
            .on_signals(&sig(false, None), t0 + Duration::from_secs(30))
            .is_none());

        // 低 RTT + 稳定足够久才回升。
        let up = c.on_signals(&sig(false, Some(20)), t0 + Duration::from_secs(120));
        assert!(up.is_some(), "稳定低 RTT 120s 后应回升");
    }

    #[test]
    fn adaptive_drops_tier_on_sustained_cpu_overload() {
        let cfg = AdaptiveConfig::default();
        let mut c = AdaptiveController::new(parse_preset("2k120").unwrap(), cfg);
        c.fps_cap = u32::MAX; // 隔离 fps_cap 启动爬升，专测编码过载阶梯
        let t0 = Instant::now();
        let s = Signals {
            congestion: false,
            rtt_ms: Some(30),
            encode_ms_max: Some(30.0),
            ..Default::default()
        };
        // RD21.13：编码过载单独出现先降码率比例（不直接降档，避免偶发尖峰误杀画质）；
        // 码率降到下限仍过载才降档。连续喂过载信号必须最终降档。
        let mut dropped_tier = false;
        for i in 0..8 {
            if let Some(r) = c.on_signals(&s, t0 + Duration::from_secs(i * 3)) {
                if r.fps < 120 || r.width < 2560 {
                    dropped_tier = true;
                }
            }
        }
        assert!(
            dropped_tier,
            "持续编码过载必须最终降档，末态={:?}",
            c.current()
        );
    }

    #[test]
    fn adaptive_reacts_to_viewer_decode_queue() {
        let cfg = AdaptiveConfig::default();
        let mut c = AdaptiveController::new(parse_preset("1080p120").unwrap(), cfg);
        let t0 = Instant::now();
        let s = Signals {
            congestion: false,
            rtt_ms: Some(30),
            decode_queue: Some(12),
            ..Default::default()
        };
        // RD21.18：按上报次数累计，前两次单报不降档，第三次确认后降档。
        assert!(c.on_signals(&s, t0).is_none(), "首次上报不应立即降档");
        assert!(c.on_signals(&s, t0 + Duration::from_secs(3)).is_none());
        let next = c
            .on_signals(&s, t0 + Duration::from_secs(6))
            .expect("连续三次解码过长必须降档");
        assert!(next.fps <= 90, "实际 {next:?}");
    }

    /// RD21.20：队列延迟探针——基线建立后超额延迟 ≥2s 立即减半 fps_cap；
    /// 连续低延迟后逐步放回（不超过请求上限）。
    #[test]
    fn queue_delay_drives_fps_cap() {
        let mut c =
            AdaptiveController::new(parse_preset("1080p60").unwrap(), AdaptiveConfig::default());
        // 初始不再人为锁 30fps，直连起步即满帧 60fps。
        assert_eq!(c.current().fps, 60);
        let t0 = Instant::now();
        let sig_q = |ms: u32| Signals {
            congestion: false,
            rtt_ms: Some(20),
            queue_delay_ms: Some(ms),
            ..Default::default()
        };
        // 先喂局域网 0ms 低基线两窗。
        let _ = c.on_signals(&sig_q(0), t0);
        let _ = c.on_signals(&sig_q(0), t0 + Duration::from_millis(250));
        // 超额 2s+ → 立即减半（60 -> 30）。
        let cut = c
            .on_signals(&sig_q(3000), t0 + Duration::from_millis(500))
            .expect("severe queue delay must cut fps");
        assert_eq!(cut.fps, 30, "actual {cut:?}");
        // 局域网回到 0ms 后连续两窗应开始放回 fps_cap（不再因 0ms 被当 None 而永锁低帧）。
        let _ = c.on_signals(&sig_q(0), t0 + Duration::from_millis(750));
        let rec = c
            .on_signals(&sig_q(0), t0 + Duration::from_millis(1000))
            .expect("0ms LAN queue delay must recover fps_cap");
        assert!(rec.fps > 30, "actual {rec:?}");
    }

    #[test]
    fn adaptive_never_exceeds_requested_tier_and_respects_backoff() {
        let cfg = AdaptiveConfig::default();
        let mut c = AdaptiveController::new(parse_preset("1080p30").unwrap(), cfg);
        let t0 = Instant::now();
        // 连续稳定很久也不许升到比用户请求更高的档位。
        for i in 0..40 {
            let _ = c.on_signals(&sig(false, Some(10)), t0 + Duration::from_secs(i * 15));
        }
        assert_eq!(c.current().fps, 30, "不得超出用户请求的档位");

        // 降档后 60s 内即使稳定也不许升回原档位（回退冷却）；码率比例可以先回升。
        let mut d =
            AdaptiveController::new(parse_preset("2k90").unwrap(), AdaptiveConfig::default());
        let t1 = Instant::now();
        for i in 0..6 {
            let _ = d.on_signals(&sig(true, Some(40)), t1 + Duration::from_secs(i * 3));
        }
        let dropped = d.tier_index();
        assert!(dropped > 3, "持续拥塞应已降档，index={dropped}");
        for i in 0..10 {
            let at = t1 + Duration::from_secs(20 + i * 3);
            let _ = d.on_signals(&sig(false, Some(20)), at);
            assert!(
                d.tier_index() >= dropped,
                "回退冷却（60s）内不应升档，t={}s index={}",
                20 + i * 3,
                d.tier_index()
            );
        }
    }

    #[test]
    fn adaptive_clamps_ladder_to_source_resolution() {
        // 源只有 2560×1440：4K 档位达不到（fit_even 不放大），必须从阶梯里排除，
        // 否则降档会落到 4K30 这种「分辨率没变、只白丢帧率」的档位（真机踩到）。
        let mut c = AdaptiveController::for_target_with_source(
            2560,
            1440,
            90,
            2560,
            1440,
            AdaptiveConfig::default(),
        );
        let t0 = Instant::now();
        let mut last = c.current();
        for i in 0..12 {
            let now = t0 + Duration::from_secs(i * 3);
            if let Some(next) = c.on_signals(&sig(true, Some(40)), now) {
                last = next;
            }
        }
        assert!(
            last.width <= 2560 && last.height <= 1440,
            "降档不能超过源分辨率：{last:?}"
        );
        assert!(
            last.width < 2560 || last.fps < 90,
            "持续拥塞应降分辨率或帧率：{last:?}"
        );

        // 源比所有档位都小时至少保留最低档，不会 panic。
        let tiny = AdaptiveController::for_target_with_source(
            640,
            360,
            30,
            640,
            360,
            AdaptiveConfig::default(),
        );
        assert!(tiny.current().width <= 1280);
    }

    #[test]
    fn phase_b_network_two_windows_cuts_20pct_and_recovers_5pct_after_5s() {
        let mut c =
            AdaptiveController::new(parse_preset("1080p60").unwrap(), AdaptiveConfig::phase_b());
        c.fps_cap = u32::MAX;
        let t0 = Instant::now();

        // 建立校园网/中继高基线 RTT=140ms（稳定无膨胀不应被判拥塞）
        assert!(c.on_signals(&sig(false, Some(140)), t0).is_none());
        assert_eq!(c.min_rtt_ms(), Some(140));
        assert_eq!(c.last_bottleneck(), BottleneckKind::None);

        // 单窗 RTT 膨胀（+80ms = 220ms）不立即降码（抗毛刺）
        assert!(c
            .on_signals(&sig(false, Some(220)), t0 + Duration::from_millis(250))
            .is_none());
        assert_eq!(c.last_bottleneck(), BottleneckKind::Network);

        // 连续第二窗拥塞 → 降 20%（10 Mbps → 8 Mbps）
        let cut = c
            .on_signals(&sig(false, Some(220)), t0 + Duration::from_millis(500))
            .expect("2x250ms congestion must cut 20%");
        assert_eq!(cut.bitrate_bps, 8_000_000);

        // 恢复到稳定基线 140ms，4s 内不上探，满 5s 后上探 5%（8 Mbps → 8.4 Mbps）
        assert!(c
            .on_signals(&sig(false, Some(140)), t0 + Duration::from_secs(4))
            .is_none());
        let up = c
            .on_signals(&sig(false, Some(140)), t0 + Duration::from_secs(6))
            .expect("5s stable at baseline RTT=140ms must probe up 5%");
        assert_eq!(up.bitrate_bps, 8_400_000);
    }

    #[test]
    fn phase_b_encoder_bottleneck_drops_tier_directly_with_3s_cooldown() {
        let mut c =
            AdaptiveController::new(parse_preset("1080p60").unwrap(), AdaptiveConfig::phase_b());
        c.fps_cap = u32::MAX;
        let t0 = Instant::now();
        let enc_over = Signals {
            rtt_ms: Some(25),
            encode_ms_max: Some(36.0), // > 60fps(16.67ms) 与 30fps(33.33ms) 帧预算
            ..Default::default()
        };
        // 前 2 窗防抖不立即降档，连续第 3 窗确认编码过载后降档，且 1080p60 优先降为 1080p30 而非 720p120
        assert!(c.on_signals(&enc_over, t0).is_none());
        assert!(c
            .on_signals(&enc_over, t0 + Duration::from_millis(250))
            .is_none());
        let d1 = c
            .on_signals(&enc_over, t0 + Duration::from_millis(500))
            .expect("3 consecutive encoder overload windows should step down tier");
        assert_eq!(c.last_bottleneck(), BottleneckKind::Encoder);
        assert_eq!(
            (d1.width, d1.height, d1.fps),
            (1920, 1080, 30),
            "actual {d1:?}"
        );

        // 10s 重建冷却内不连续降档
        assert!(c
            .on_signals(&enc_over, t0 + Duration::from_secs(1))
            .is_none());
        assert!(c
            .on_signals(&enc_over, t0 + Duration::from_secs(2))
            .is_none());
        // 满 10s 后允许再次降档（1s/2s 已累计 2 窗，第 3 窗 at 11s 触发）。
        let d2 = [11_000u64, 11_250, 11_500]
            .into_iter()
            .find_map(|ms| c.on_signals(&enc_over, t0 + Duration::from_millis(ms)));
        assert!(d2.is_some());
    }

    #[test]
    fn phase_b_decoder_bottleneck_disables_444_first_then_steps_down() {
        let mut c =
            AdaptiveController::new(parse_preset("1080p60").unwrap(), AdaptiveConfig::phase_b());
        c.fps_cap = u32::MAX;
        let t0 = Instant::now();
        let dec_444 = Signals {
            rtt_ms: Some(20),
            decode_queue: Some(10),
            is_yuv444: true,
            ..Default::default()
        };
        // 第 1 次过限不触发，第 2 次确认解码过载 → 优先关闭 4:4:4 而非立刻降分辨率
        assert!(c.on_signals(&dec_444, t0).is_none());
        assert!(c
            .on_signals(&dec_444, t0 + Duration::from_millis(250))
            .is_none());
        assert_eq!(c.last_bottleneck(), BottleneckKind::Decoder);
        assert!(c.take_disable_444(), "must disable 4:4:4 first");
        assert!(!c.take_disable_444(), "flag should reset after take");
        assert_eq!(c.current().width, 1920);

        // 回到 NV12 后若解码仍过载（且 10s 冷却已过），再降分辨率/帧率档位
        let dec_nv12 = Signals {
            rtt_ms: Some(20),
            decode_queue: Some(10),
            is_yuv444: false,
            ..Default::default()
        };
        assert!(c
            .on_signals(&dec_nv12, t0 + Duration::from_secs(11))
            .is_none());
        let stepped = c
            .on_signals(&dec_nv12, t0 + Duration::from_secs(12))
            .expect("sustained decoder overload on NV12 must step down tier");
        assert!(stepped.width < 1920 || stepped.fps < 60);
    }

    #[test]
    fn phase_b_metered_caps_probing_and_path_change_resets_baseline() {
        let mut cfg = AdaptiveConfig::phase_b();
        cfg.metered = true;
        let mut c = AdaptiveController::new(parse_preset("720p30").unwrap(), cfg);
        let t0 = Instant::now();
        // 先压低码率至 0.64×（两次拥塞周期）
        let _ = c.on_signals(&sig(true, Some(30)), t0);
        let _ = c.on_signals(&sig(true, Some(30)), t0 + Duration::from_millis(250));
        let _ = c.on_signals(&sig(true, Some(30)), t0 + Duration::from_secs(1));
        let _ = c.on_signals(&sig(true, Some(30)), t0 + Duration::from_millis(1250));
        assert!(c.scale() < 0.70);

        // 稳定很长时间：metered 模式限制码率比例上探不超过 0.75
        for i in 1..=20 {
            let _ = c.on_signals(&sig(false, Some(30)), t0 + Duration::from_secs(10 * i));
        }
        assert!(
            c.scale() <= 0.75 + 1e-6,
            "metered must cap scale <= 0.75, got {}",
            c.scale()
        );

        // 路径切换重置 min_rtt 基线
        let switch = Signals {
            rtt_ms: Some(95),
            path_changed: true,
            ..Default::default()
        };
        let _ = c.on_signals(&switch, t0 + Duration::from_secs(300));
        assert_eq!(c.min_rtt_ms(), Some(95));
    }

    #[test]
    fn session_admission_prioritizes_foreground_over_wall_previews() {
        let budget = SessionAdmissionBudget::default();
        // 前台存在时，桌面墙预览自动降为 640x360@1fps / 400kbps
        assert_eq!(
            budget.evaluate(false, 1, 2, 12_000_000, 124_000_000),
            AdmissionDecision::Allow {
                max_width: 640,
                max_height: 360,
                max_fps: 1,
                max_bitrate_bps: 400_000,
            }
        );
        // 预算耗尽时拒绝新增后台预览，但仍允许前台交互接入
        assert_eq!(
            budget.evaluate(false, 1, 4, 60_000_000, 200_000_000),
            AdmissionDecision::Reject("resource_budget_exhausted_for_preview")
        );
        match budget.evaluate(true, 0, 4, 60_000_000, 200_000_000) {
            AdmissionDecision::Allow {
                max_bitrate_bps, ..
            } => assert!(max_bitrate_bps >= 8_000_000),
            other => panic!("foreground must not be blocked by wall previews: {other:?}"),
        }
    }

    #[test]
    fn sustained_high_queue_delay_stays_elevated_and_reduces_bitrate() {
        for cfg in [AdaptiveConfig::phase_b(), AdaptiveConfig::default()] {
            let mut c = AdaptiveController::for_target(1920, 1080, 60, cfg);
            let before = c.current().bitrate_bps;
            let t0 = Instant::now();
            let mut reduced = false;
            // 连续 25 拍（> 20 窗基线长度）保持 350ms 排队延迟：旧实现 min 基线滑到 350ms 后
            // excess 归零会误判健康并升码率；修复后仍须识别为拥塞并降码。
            for i in 0..25 {
                let s = Signals {
                    rtt_ms: Some(6),
                    queue_delay_ms: Some(350),
                    ..Default::default()
                };
                if let Some(next) = c.on_signals(&s, t0 + Duration::from_millis(i * 300)) {
                    if next.bitrate_bps < before {
                        reduced = true;
                    }
                }
            }
            assert!(
                reduced,
                "sustained 350ms queue delay must reduce bitrate ({:?})",
                cfg.policy
            );
            assert!(c.current().bitrate_bps < before);
        }
    }

    #[test]
    fn step_down_never_increases_bitrate() {
        let mut c =
            AdaptiveController::new(parse_preset("2k60").unwrap(), AdaptiveConfig::phase_b());
        c.fps_cap = u32::MAX;
        let t0 = Instant::now();
        // 将 2k60 压低到 min_scale (0.20 * 16M = 3.2M)
        c.scale = 0.20;
        let before = c.current().bitrate_bps;
        c.step_down(t0);
        let after = c.current().bitrate_bps;
        assert!(
            after <= before,
            "step_down must keep bitrate monotonic: before={before} after={after}"
        );
    }

    #[test]
    fn cold_start_hint_ramps_quickly_and_ceiling_damps_oscillation() {
        let mut c =
            AdaptiveController::new(parse_preset("2k60").unwrap(), AdaptiveConfig::phase_b());
        c.with_initial_bitrate_hint(6_000_000);
        assert_eq!(c.current().bitrate_bps, 6_000_000);
        let t0 = Instant::now();
        let healthy = sig(false, Some(6));
        let r1 = c
            .on_signals(&healthy, t0 + Duration::from_secs(1))
            .expect("startup ramp must climb +25% after 1s");
        assert_eq!(r1.bitrate_bps, 7_500_000);

        // 触发两次拥塞窗后记录拥塞天花板 7.5M，码率降至 6.0M
        let _ = c.on_signals(&sig(true, Some(6)), t0 + Duration::from_millis(1250));
        let cut = c
            .on_signals(&sig(true, Some(6)), t0 + Duration::from_millis(1500))
            .expect("congestion cuts bitrate");
        assert_eq!(c.congested_ceiling_bps(), Some(7_500_000));
        assert_eq!(cut.bitrate_bps, 6_000_000);

        // 5s 稳定后软上限 0.85 * 7.5M = 6.375M，抑制瞬间冲回 7.5M 反复震荡
        let up = c
            .on_signals(&healthy, t0 + Duration::from_secs(7))
            .expect("should recover slightly below ceiling");
        assert!(
            up.bitrate_bps <= 6_375_000,
            "ceiling damping must cap probe <= 6.375M, got {}",
            up.bitrate_bps
        );
    }

    #[test]
    fn phase_b_preserves_2k_resolution_via_min_scale_before_stepping_down() {
        let mut c =
            AdaptiveController::new(parse_preset("2k60").unwrap(), AdaptiveConfig::phase_b());
        c.fps_cap = u32::MAX;
        let t0 = Instant::now();
        // 连续 4 次降码（16M -> 12.8 -> 10.24 -> 8.19 -> 6.55 Mbps）仍保持 2560x1440 分辨率
        for i in 0..8 {
            let _ = c.on_signals(&sig(true, Some(6)), t0 + Duration::from_millis(i * 300));
        }
        assert_eq!(c.current().width, 2560);
        assert_eq!(c.current().height, 1440);
        assert!(c.current().bitrate_bps < 10_000_000);
    }
}
