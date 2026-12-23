//! Phase 2：动态 RS FEC 控制器与统一码率预算。
//!
//! 接收端每秒回报数据分片/缺失分片计数，发送端按最近 10 秒最高缺失率选择
//! `RS(8 + F, 8)` 最小冗余度 `F ∈ {0, 1, 2}`，使恢复失败概率（二项分布尾概率）
//! 不高于 `1e-3`。当缺失消失后，降档需经过 10s 起、逐次翻倍、封顶 160s 的退避期，
//! 避免链路抖动时反复丢失冗余。FEC 开销从编码器净码率中扣除，媒体与冗余共享同一预算。

use serde::{Deserialize, Serialize};

/// 数据分片数。
pub const FEC_BLOCK_SHARDS: u32 = 8;
/// 最大校验分片数（25% 冗余）。
pub const FEC_MAX_PARITY: u8 = 2;
/// 恢复失败概率目标上限。
pub const TARGET_RECOVERY_FAILURE: f64 = 1e-3;
/// 统计窗口秒数。
pub const LOSS_WINDOW_SECS: usize = 10;
/// 基础退避释放期（毫秒）。
pub const BASE_RELEASE_MS: u64 = 10_000;
/// 最大退避释放期（毫秒）。
pub const MAX_RELEASE_MS: u64 = 160_000;

/// Viewer 每秒上报的 FEC 观测窗口（增量为一个 1 秒窗口）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FecSummary {
    /// 递增序号，用于丢弃重复/乱序包。
    pub seq: u32,
    /// 本窗口内观测到的数据分片数（仅数据分片，不含校验分片）。
    pub data_shards: u32,
    /// 本窗口内丢失的数据分片数（含 FEC 已恢复与未恢复）。
    pub missing_shards: u32,
    /// 本窗口内由 FEC 成功恢复的数据分片数。
    pub recovered_shards: u32,
}

impl FecSummary {
    /// 基本合法性校验，拒绝异常大的计数包。
    pub fn is_sane(&self) -> bool {
        self.data_shards <= 2_000_000
            && self.missing_shards <= 2_000_000
            && self.recovered_shards <= self.missing_shards
    }
}

/// 一次 FEC 控制器决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecDecision {
    /// 每个 8 分片块使用的校验分片数（0 / 1 / 2）。
    pub parity_per_block: u8,
    /// 冗余百分比（0 / 12 / 25）。
    pub redundancy_percent: u8,
    /// 当前编码器可用的净媒体码率（扣除 FEC 开销）。
    pub media_bitrate_bps: u32,
}

/// 二项分布尾概率：n 个分片中丢失数超过 `parity` 的概率。
pub fn binomial_tail_loss(p: f64, n: u32, parity: u8) -> f64 {
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    if parity as u32 >= n {
        return 0.0;
    }
    let mut tail = 0.0;
    let mut cmk = 1.0; // C(n, k)
    for k in 0..=n {
        if k > parity as u32 {
            let q = 1.0 - p;
            let prob = cmk * p.powi(k as i32) * q.powi((n - k) as i32);
            tail += prob;
        }
        if k < n {
            cmk = cmk * (n - k) as f64 / (k + 1) as f64;
        }
    }
    tail.clamp(0.0, 1.0)
}

/// 按给定丢包率选择最小校验分片数，使 8 分片块恢复失败概率 <= 目标。
pub fn choose_parity(loss: f64) -> u8 {
    for parity in 0..=FEC_MAX_PARITY {
        if binomial_tail_loss(loss, FEC_BLOCK_SHARDS, parity) <= TARGET_RECOVERY_FAILURE {
            return parity;
        }
    }
    FEC_MAX_PARITY
}

/// 根据校验分片数计算净媒体码率预算。
pub fn budget_media_bitrate(total_bitrate_bps: u32, parity: u8) -> u32 {
    let parity = parity.min(FEC_MAX_PARITY) as u64;
    if parity == 0 {
        return total_bitrate_bps;
    }
    // RS(8+F, 8) 总开销 = (8 + F) / 8；另预留 5% 给包头/重传波动。
    let redundant = (total_bitrate_bps as u64).saturating_mul(8) / (8 + parity);
    redundant.saturating_mul(95).saturating_div(100) as u32
}

/// 动态 FEC 控制器（Host 侧，单会话）。
#[derive(Debug, Clone)]
pub struct DynamicFecController {
    /// 最近 10 秒窗口的最大丢包率（0..=1）。
    window_loss: [f64; LOSS_WINDOW_SECS],
    window_pos: usize,
    window_filled: usize,
    last_seq: Option<u32>,
    parity: u8,
    /// 无丢失持续时间起点（毫秒时间戳）。
    clean_since_ms: Option<u64>,
    /// 当前退避等级 0..=4。
    backoff_level: u32,
    base_bitrate_bps: u32,
    enabled_transport: bool,
    decision: FecDecision,
}

impl DynamicFecController {
    pub fn new(base_bitrate_bps: u32, enabled_transport: bool) -> Self {
        let mut s = Self {
            window_loss: [0.0; LOSS_WINDOW_SECS],
            window_pos: 0,
            window_filled: 0,
            last_seq: None,
            parity: 0,
            clean_since_ms: None,
            backoff_level: 0,
            base_bitrate_bps,
            enabled_transport,
            decision: FecDecision {
                parity_per_block: 0,
                redundancy_percent: 0,
                media_bitrate_bps: base_bitrate_bps,
            },
        };
        s.recompute_budget();
        s
    }

    /// 更新 ABR 给出的总预算（不含 FEC 扣除）。
    pub fn set_base_bitrate(&mut self, base_bitrate_bps: u32) {
        self.base_bitrate_bps = base_bitrate_bps;
        self.recompute_budget();
    }

    /// 是否启用冗余（非可靠数据报传输或显式禁用时为 false）。
    pub fn set_enabled_transport(&mut self, enabled: bool) {
        self.enabled_transport = enabled;
        if !enabled {
            self.parity = 0;
            self.clean_since_ms = None;
            self.backoff_level = 0;
        }
        self.recompute_budget();
    }

    pub fn parity(&self) -> u8 {
        self.parity
    }

    pub fn decision(&self) -> FecDecision {
        self.decision
    }

    /// 最近 10 秒最高缺失率。
    pub fn worst_loss(&self) -> f64 {
        self.window_loss[..self.window_filled]
            .iter()
            .copied()
            .fold(0.0, f64::max)
    }

    /// 应用一个观测窗口并更新冗余决策。
    ///
    /// `now_ms` 为单调时钟毫秒时间戳。
    pub fn on_summary(&mut self, summary: FecSummary, now_ms: u64) -> FecDecision {
        if !summary.is_sane() {
            return self.decision;
        }
        if let Some(last) = self.last_seq {
            let diff = summary.seq.wrapping_sub(last);
            if diff == 0 || diff >= 0x8000_0000 {
                return self.decision;
            }
        }
        self.last_seq = Some(summary.seq);

        let observed = summary.data_shards.saturating_add(summary.missing_shards);
        let loss = if observed == 0 {
            0.0
        } else {
            (summary.missing_shards as f64 / observed as f64).clamp(0.0, 1.0)
        };
        self.window_loss[self.window_pos] = loss;
        self.window_pos = (self.window_pos + 1) % LOSS_WINDOW_SECS;
        self.window_filled = (self.window_filled + 1).min(LOSS_WINDOW_SECS);

        if summary.missing_shards == 0 && summary.recovered_shards == 0 {
            if self.clean_since_ms.is_none() {
                self.clean_since_ms = Some(now_ms);
            }
        } else {
            self.clean_since_ms = None;
        }
        self.update_parity(now_ms);
        self.decision
    }

    /// 周期调用，用于在无新摘要到达时也能按退避期释放冗余。
    pub fn tick(&mut self, now_ms: u64) -> FecDecision {
        self.update_parity(now_ms);
        self.decision
    }

    fn update_parity(&mut self, now_ms: u64) {
        if !self.enabled_transport {
            self.parity = 0;
            self.recompute_budget();
            return;
        }
        let desired = choose_parity(self.worst_loss());
        if desired > self.parity {
            // 链路恶化：立即加冗余，重新开始无丢失计时。
            // 注意：不得在这里清零 backoff_level——一次抖动就把 40s/80s/160s 退避打回 10s，
            // 会让退避在真实抖动链路上永远无法升级。
            self.parity = desired;
            self.clean_since_ms = None;
        } else if desired < self.parity {
            // 仅在最近 10 秒完全无丢失并经过退避期后逐级降档。
            let release_ms = self.release_interval_ms();
            if self.worst_loss() == 0.0 {
                if self.clean_since_ms.is_none() {
                    self.clean_since_ms = Some(now_ms);
                }
                if let Some(clean_since) = self.clean_since_ms {
                    if now_ms.saturating_sub(clean_since) >= release_ms {
                        self.parity = self.parity.saturating_sub(1).max(desired);
                        self.backoff_level = (self.backoff_level + 1).min(4);
                        self.clean_since_ms = Some(now_ms);
                    }
                }
            }
        } else if self.parity == 0 && desired == 0 && self.worst_loss() == 0.0 {
            // 退避等级只在 parity 已经回落到 0 且持续稳定无丢失满当前释放期后才重置。
            if self.clean_since_ms.is_none() {
                self.clean_since_ms = Some(now_ms);
            }
            if let Some(clean_since) = self.clean_since_ms {
                let release_ms = self.release_interval_ms();
                if now_ms.saturating_sub(clean_since) >= release_ms {
                    self.backoff_level = 0;
                    self.clean_since_ms = Some(now_ms);
                }
            }
        }
        self.recompute_budget();
    }

    fn release_interval_ms(&self) -> u64 {
        BASE_RELEASE_MS
            .saturating_mul(1u64 << self.backoff_level.min(4))
            .min(MAX_RELEASE_MS)
    }

    fn recompute_budget(&mut self) {
        let media = budget_media_bitrate(self.base_bitrate_bps, self.parity);
        self.decision = FecDecision {
            parity_per_block: self.parity,
            redundancy_percent: match self.parity {
                0 => 0,
                1 => 12,
                _ => 25,
            },
            media_bitrate_bps: media,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(seq: u32, data: u32, missing: u32, recovered: u32) -> FecSummary {
        FecSummary {
            seq,
            data_shards: data,
            missing_shards: missing,
            recovered_shards: recovered,
        }
    }

    #[test]
    fn binomial_tail_matches_reference_values() {
        // n=8, parity=0: 至少丢 1 个的概率 1-(1-p)^8
        let p: f64 = 0.01;
        let expected = 1.0 - (1.0 - p).powi(8);
        assert!((binomial_tail_loss(p, 8, 0) - expected).abs() < 1e-12);
        assert_eq!(binomial_tail_loss(0.0, 8, 0), 0.0);
        assert!((binomial_tail_loss(1.0, 8, 2) - 1.0).abs() < 1e-12);
        assert!(binomial_tail_loss(0.01, 8, 0) > 1e-3);
        assert!(binomial_tail_loss(0.01, 8, 1) > 1e-3);
        assert!(binomial_tail_loss(0.01, 8, 2) < 1e-3);
        assert!(binomial_tail_loss(0.005, 8, 1) < 1e-3);
    }

    #[test]
    fn choose_parity_picks_minimum_valid_f() {
        assert_eq!(choose_parity(0.0), 0);
        assert_eq!(choose_parity(0.0001), 0);
        assert_eq!(choose_parity(0.005), 1);
        assert_eq!(choose_parity(0.01), 2);
        assert_eq!(choose_parity(0.08), 2);
        assert_eq!(choose_parity(0.9), 2);
    }

    #[test]
    fn budget_deducts_fec_overhead() {
        assert_eq!(budget_media_bitrate(8_000_000, 0), 8_000_000);
        // 8/(9) * 0.95 ≈ 0.8444
        assert_eq!(budget_media_bitrate(8_000_000, 1), 6_755_555);
        // 8/(10) * 0.95 = 0.76
        assert_eq!(budget_media_bitrate(8_000_000, 2), 6_080_000);
    }

    #[test]
    fn loss_raises_parity_immediately_and_reduces_media_budget() {
        let mut c = DynamicFecController::new(8_000_000, true);
        let d0 = c.on_summary(summary(1, 1000, 0, 0), 0);
        assert_eq!(d0.parity_per_block, 0);
        assert_eq!(d0.media_bitrate_bps, 8_000_000);

        let d1 = c.on_summary(summary(2, 1000, 50, 20), 1_000);
        assert_eq!(d1.parity_per_block, 2);
        assert_eq!(d1.redundancy_percent, 25);
        assert_eq!(d1.media_bitrate_bps, 6_080_000);
    }

    #[test]
    fn duplicate_or_out_of_order_summary_is_ignored() {
        let mut c = DynamicFecController::new(4_000_000, true);
        c.on_summary(summary(10, 1000, 60, 10), 0);
        assert_eq!(c.parity(), 2);
        let before = c.decision();
        let ignored = c.on_summary(summary(10, 1000, 0, 0), 1000);
        assert_eq!(ignored, before);
        let stale = c.on_summary(summary(9, 1000, 0, 0), 2000);
        assert_eq!(stale, before);
    }

    #[test]
    fn clean_windows_hold_parity_then_exponential_backoff() {
        let mut c = DynamicFecController::new(4_000_000, true);
        // 一次高丢失触发 2 级冗余。
        c.on_summary(summary(1, 1000, 200, 100), 0);
        assert_eq!(c.parity(), 2);
        // 连续 10 个无丢失窗口把 10s 最高桶清零。
        for i in 0..10 {
            c.on_summary(summary(2 + i, 1000, 0, 0), 1_000 + i as u64 * 1_000);
        }
        assert_eq!(c.parity(), 2);
        // 清理时刻从最后一个有丢失窗口移出后的窗口开始；直接推进到 10s 退避后。
        let clean_at = c.clean_since_ms.unwrap();
        let d = c.tick(clean_at + BASE_RELEASE_MS - 1);
        assert_eq!(d.parity_per_block, 2);
        let d = c.tick(clean_at + BASE_RELEASE_MS);
        assert_eq!(d.parity_per_block, 1);
        // 下一次降档退避翻倍到 20s。
        let d = c.tick(clean_at + BASE_RELEASE_MS + 19_999);
        assert_eq!(d.parity_per_block, 1);
        let d = c.tick(clean_at + BASE_RELEASE_MS + 20_000);
        assert_eq!(d.parity_per_block, 0);
        assert_eq!(d.media_bitrate_bps, 4_000_000);
    }

    #[test]
    fn backoff_only_resets_after_stable_clean_parity_zero_and_reaches_40_80_160s() {
        let mut c = DynamicFecController::new(8_000_000, true);
        // 首次高丢包：立即 2 级冗余。
        c.on_summary(summary(1, 1000, 200, 100), 0);
        assert_eq!(c.parity(), 2);
        // 10 个无丢失窗口清空丢包窗口。
        for i in 0..10 {
            c.on_summary(summary(2 + i, 1000, 0, 0), 1_000 + i as u64 * 1_000);
        }
        let clean_at = c.clean_since_ms.unwrap();
        let t1 = clean_at + BASE_RELEASE_MS;
        assert_eq!(c.tick(t1).parity_per_block, 1);
        assert_eq!(c.backoff_level, 1);
        let t2 = t1 + BASE_RELEASE_MS * 2;
        assert_eq!(c.tick(t2).parity_per_block, 0);
        assert_eq!(c.backoff_level, 2);

        // parity==0 稳定期未满就再次抖动：backoff 不得被清零。
        let _ = c.on_summary(summary(20, 1000, 200, 100), t2 + 5_000);
        assert_eq!(c.parity(), 2);
        assert_eq!(c.backoff_level, 2, "抖动不得重置退避等级");
        // 重新清空 10 个窗口，下一次降档必须等待 40s（level 2）。
        let base = t2 + 6_000;
        for i in 0..10 {
            c.on_summary(summary(21 + i, 1000, 0, 0), base + i as u64 * 1_000);
        }
        assert_eq!(c.parity(), 2);
        let clean2 = c.clean_since_ms.unwrap();
        assert_eq!(
            c.tick(clean2 + 39_999).parity_per_block,
            2,
            "level 2 释放期为 40s"
        );
        let t3 = clean2 + 40_000;
        assert_eq!(c.tick(t3).parity_per_block, 1);
        assert_eq!(c.backoff_level, 3);
        // level 3 → 80s
        assert_eq!(c.tick(t3 + 79_999).parity_per_block, 1);
        let t4 = t3 + 80_000;
        assert_eq!(c.tick(t4).parity_per_block, 0);
        assert_eq!(c.backoff_level, 4);
        // level 4 → 160s 稳定后才重置退避等级
        assert_eq!(c.tick(t4 + 159_999).parity_per_block, 0);
        assert_eq!(c.backoff_level, 4, "160s 未满不得重置");
        let _ = c.tick(t4 + 160_000);
        assert_eq!(c.backoff_level, 0);
    }

    #[test]
    fn non_datagram_transport_disables_fec() {
        let mut c = DynamicFecController::new(5_000_000, false);
        let d = c.on_summary(summary(1, 1000, 500, 0), 1_000);
        assert_eq!(d.parity_per_block, 0);
        assert_eq!(d.media_bitrate_bps, 5_000_000);
    }

    #[test]
    fn invalid_summary_is_ignored() {
        let mut c = DynamicFecController::new(3_000_000, true);
        let d = c.on_summary(summary(1, 100, 200, 250), 0);
        assert_eq!(d.parity_per_block, 0);
        assert_eq!(c.worst_loss(), 0.0);
    }
}
