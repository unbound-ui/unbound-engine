use std::collections::{BTreeMap, BTreeSet, VecDeque};

use unbound_engine_core::{Blake3Hasher, LayeredWorldHash, WorldHashDiagnostic};

use crate::protocol::{
    ChecksumHeartbeat, InputAckEntry, LayeredChecksumExchange, NetPacket, RedundantInputPacket,
};
use crate::snapshot_ring::{InputPredictor, RepeatLastConfirmedPredictor};
use crate::transport::NetTransport;
use crate::types::{
    FrameInputSet, NetError, NetInputBytes, PPM_SCALE, PlayerHandle, RollbackConfig,
};

pub const DEFAULT_TIME_SYNC_WINDOW_SIZE: usize = 16;
pub const MIN_TIME_SYNC_WINDOW_SIZE: usize = 3;
pub const MAX_TIME_SYNC_WINDOW_SIZE: usize = 128;
pub const DEFAULT_TIME_SYNC_TICK_DURATION_US: u64 = 16_667;
pub const MAX_TIME_SYNC_DRIFT_PPM: i32 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncConfig {
    pub tick_duration_us: u64,
    pub window_size: usize,
    pub min_samples_for_lock: usize,
    pub rtt_alpha_ppm: u32,
    pub jitter_alpha_ppm: u32,
    pub offset_alpha_ppm: u32,
    pub outlier_jitter_multiplier: u32,
    pub outlier_min_margin_us: u64,
    pub max_consecutive_outliers: u16,
    pub max_drift_ppm: i32,
    pub hold_frame_threshold_us: u64,
}

impl TimeSyncConfig {
    #[must_use]
    pub const fn default_60hz() -> Self {
        Self {
            tick_duration_us: DEFAULT_TIME_SYNC_TICK_DURATION_US,
            window_size: DEFAULT_TIME_SYNC_WINDOW_SIZE,
            min_samples_for_lock: 4,
            rtt_alpha_ppm: 125_000,
            jitter_alpha_ppm: 62_500,
            offset_alpha_ppm: 125_000,
            outlier_jitter_multiplier: 4,
            outlier_min_margin_us: 20_000,
            max_consecutive_outliers: 5,
            max_drift_ppm: 10_000,
            hold_frame_threshold_us: DEFAULT_TIME_SYNC_TICK_DURATION_US / 2,
        }
    }

    pub fn validate(&self) -> Result<(), NetError> {
        if self.tick_duration_us == 0 {
            return Err(NetError::InvalidConfig {
                field: "tick_duration_us",
                reason: "must be >= 1".to_string(),
            });
        }
        if !(MIN_TIME_SYNC_WINDOW_SIZE..=MAX_TIME_SYNC_WINDOW_SIZE).contains(&self.window_size) {
            return Err(NetError::InvalidConfig {
                field: "window_size",
                reason: format!(
                    "must be in {MIN_TIME_SYNC_WINDOW_SIZE}..={MAX_TIME_SYNC_WINDOW_SIZE}, got {}",
                    self.window_size
                ),
            });
        }
        if !(1..=self.window_size).contains(&self.min_samples_for_lock) {
            return Err(NetError::InvalidConfig {
                field: "min_samples_for_lock",
                reason: format!(
                    "must be in 1..={}, got {}",
                    self.window_size, self.min_samples_for_lock
                ),
            });
        }
        if !(1..=PPM_SCALE).contains(&self.rtt_alpha_ppm) {
            return Err(NetError::InvalidConfig {
                field: "rtt_alpha_ppm",
                reason: format!("must be in 1..={PPM_SCALE}, got {}", self.rtt_alpha_ppm),
            });
        }
        if !(1..=PPM_SCALE).contains(&self.jitter_alpha_ppm) {
            return Err(NetError::InvalidConfig {
                field: "jitter_alpha_ppm",
                reason: format!("must be in 1..={PPM_SCALE}, got {}", self.jitter_alpha_ppm),
            });
        }
        if !(1..=PPM_SCALE).contains(&self.offset_alpha_ppm) {
            return Err(NetError::InvalidConfig {
                field: "offset_alpha_ppm",
                reason: format!("must be in 1..={PPM_SCALE}, got {}", self.offset_alpha_ppm),
            });
        }
        if self.outlier_jitter_multiplier == 0 {
            return Err(NetError::InvalidConfig {
                field: "outlier_jitter_multiplier",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.max_consecutive_outliers == 0 {
            return Err(NetError::InvalidConfig {
                field: "max_consecutive_outliers",
                reason: "must be >= 1".to_string(),
            });
        }
        if !(0..=MAX_TIME_SYNC_DRIFT_PPM).contains(&self.max_drift_ppm) {
            return Err(NetError::InvalidConfig {
                field: "max_drift_ppm",
                reason: format!(
                    "must be in 0..={MAX_TIME_SYNC_DRIFT_PPM}, got {}",
                    self.max_drift_ppm
                ),
            });
        }
        if self.hold_frame_threshold_us == 0 {
            return Err(NetError::InvalidConfig {
                field: "hold_frame_threshold_us",
                reason: "must be >= 1".to_string(),
            });
        }
        Ok(())
    }
}

impl Default for TimeSyncConfig {
    fn default() -> Self {
        Self::default_60hz()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncSample {
    pub local_send_us: u64,
    pub remote_recv_us: u64,
    pub remote_send_us: u64,
    pub local_recv_us: u64,
}

impl TimeSyncSample {
    #[must_use]
    pub const fn new(
        local_send_us: u64,
        remote_recv_us: u64,
        remote_send_us: u64,
        local_recv_us: u64,
    ) -> Self {
        Self {
            local_send_us,
            remote_recv_us,
            remote_send_us,
            local_recv_us,
        }
    }

    #[must_use]
    pub const fn from_ping_pong(
        local_send_us: u64,
        remote_time_us: u64,
        local_recv_us: u64,
    ) -> Self {
        Self {
            local_send_us,
            remote_recv_us: remote_time_us,
            remote_send_us: remote_time_us,
            local_recv_us,
        }
    }

    #[must_use]
    pub fn raw_rtt_us(&self) -> Option<u64> {
        let local_elapsed = self.local_recv_us.checked_sub(self.local_send_us)?;
        let remote_processing = self.remote_send_us.checked_sub(self.remote_recv_us)?;
        local_elapsed.checked_sub(remote_processing)
    }

    #[must_use]
    pub fn raw_offset_us(&self) -> Option<i64> {
        self.raw_rtt_us()?;
        let t1 = i128::from(self.local_send_us);
        let t2 = i128::from(self.remote_recv_us);
        let t3 = i128::from(self.remote_send_us);
        let t4 = i128::from(self.local_recv_us);
        let doubled_offset = (t2 - t1) + (t3 - t4);
        let offset = rounded_div_i128(doubled_offset, 2);
        i64::try_from(offset).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncSampleVerdict {
    Accepted { rtt_us: u64, offset_us: i64 },
    AcceptedResync { rtt_us: u64, offset_us: i64 },
    RejectedInvalidTimestamps,
    RejectedOutOfOrder,
    RejectedOutlier { rtt_us: u64, threshold_us: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeSyncHint {
    #[default]
    Steady,
    HoldOneFrame,
    CatchUpOneFrame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeSyncSnapshot {
    pub is_synchronized: bool,
    pub accepted_samples: u64,
    pub rejected_outliers: u64,
    pub rejected_invalid: u64,
    pub rejected_out_of_order: u64,
    pub resync_count: u64,
    pub last_rtt_us: u64,
    pub min_rtt_us: u64,
    pub median_rtt_us: u64,
    pub smoothed_rtt_us: u64,
    pub jitter_us: u64,
    pub clock_offset_us: i64,
    pub drift_ppm: i32,
    pub anchor_local_us: u64,
    pub recommended_tick_offset: i64,
    pub hint: TimeSyncHint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AcceptedTimeSyncSample {
    local_recv_us: u64,
    rtt_us: u64,
    offset_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeSyncEstimator {
    config: TimeSyncConfig,
    window: VecDeque<AcceptedTimeSyncSample>,
    accepted_samples: u64,
    rejected_outliers: u64,
    rejected_invalid: u64,
    rejected_out_of_order: u64,
    resync_count: u64,
    consecutive_outliers: u16,
    last_accepted_local_us: Option<u64>,
    last_rtt_us: u64,
    smoothed_rtt_us: u64,
    jitter_us: u64,
    clock_offset_us: i64,
    drift_ppm: i32,
    anchor_local_us: u64,
}

impl TimeSyncEstimator {
    pub fn new(config: TimeSyncConfig) -> Result<Self, NetError> {
        config.validate()?;
        Ok(Self {
            config,
            window: VecDeque::with_capacity(config.window_size),
            accepted_samples: 0,
            rejected_outliers: 0,
            rejected_invalid: 0,
            rejected_out_of_order: 0,
            resync_count: 0,
            consecutive_outliers: 0,
            last_accepted_local_us: None,
            last_rtt_us: 0,
            smoothed_rtt_us: 0,
            jitter_us: 0,
            clock_offset_us: 0,
            drift_ppm: 0,
            anchor_local_us: 0,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &TimeSyncConfig {
        &self.config
    }

    #[must_use]
    pub fn is_synchronized(&self) -> bool {
        self.window.len() >= self.config.min_samples_for_lock
    }

    #[must_use]
    pub const fn accepted_samples(&self) -> u64 {
        self.accepted_samples
    }

    #[must_use]
    pub const fn smoothed_rtt_us(&self) -> u64 {
        self.smoothed_rtt_us
    }

    #[must_use]
    pub const fn jitter_us(&self) -> u64 {
        self.jitter_us
    }

    #[must_use]
    pub const fn clock_offset_us(&self) -> i64 {
        self.clock_offset_us
    }

    #[must_use]
    pub const fn drift_ppm(&self) -> i32 {
        self.drift_ppm
    }

    pub fn reset(&mut self) {
        self.window.clear();
        self.accepted_samples = 0;
        self.rejected_outliers = 0;
        self.rejected_invalid = 0;
        self.rejected_out_of_order = 0;
        self.resync_count = 0;
        self.consecutive_outliers = 0;
        self.last_accepted_local_us = None;
        self.last_rtt_us = 0;
        self.smoothed_rtt_us = 0;
        self.jitter_us = 0;
        self.clock_offset_us = 0;
        self.drift_ppm = 0;
        self.anchor_local_us = 0;
    }

    pub fn record_sample(&mut self, sample: TimeSyncSample) -> TimeSyncSampleVerdict {
        let (Some(rtt_us), Some(offset_us)) = (sample.raw_rtt_us(), sample.raw_offset_us()) else {
            self.rejected_invalid = self.rejected_invalid.saturating_add(1);
            return TimeSyncSampleVerdict::RejectedInvalidTimestamps;
        };

        if let Some(last_local_us) = self.last_accepted_local_us
            && sample.local_recv_us < last_local_us
        {
            self.rejected_out_of_order = self.rejected_out_of_order.saturating_add(1);
            return TimeSyncSampleVerdict::RejectedOutOfOrder;
        }

        if self.is_synchronized() {
            let threshold_us = self.outlier_rtt_threshold_us();
            if rtt_us > threshold_us {
                self.consecutive_outliers = self.consecutive_outliers.saturating_add(1);
                if self.consecutive_outliers <= self.config.max_consecutive_outliers {
                    self.rejected_outliers = self.rejected_outliers.saturating_add(1);
                    return TimeSyncSampleVerdict::RejectedOutlier {
                        rtt_us,
                        threshold_us,
                    };
                }
                self.apply_resync(sample.local_recv_us, rtt_us, offset_us);
                return TimeSyncSampleVerdict::AcceptedResync { rtt_us, offset_us };
            }
        }

        self.consecutive_outliers = 0;
        self.apply_accepted_sample(sample.local_recv_us, rtt_us, offset_us);
        TimeSyncSampleVerdict::Accepted { rtt_us, offset_us }
    }

    #[must_use]
    pub fn predict_offset_us_at(&self, local_time_us: u64) -> i64 {
        if self.accepted_samples == 0 {
            return 0;
        }
        let dt_us = i128::from(local_time_us) - i128::from(self.anchor_local_us);
        let drift_delta = rounded_div_i128(
            dt_us.saturating_mul(i128::from(self.drift_ppm)),
            i128::from(PPM_SCALE),
        );
        let predicted = i128::from(self.clock_offset_us).saturating_add(drift_delta);
        predicted.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    #[must_use]
    pub fn predict_remote_time_us(&self, local_time_us: u64) -> u64 {
        let offset = self.predict_offset_us_at(local_time_us);
        let remote = i128::from(local_time_us) + i128::from(offset);
        remote.clamp(0, i128::from(u64::MAX)) as u64
    }

    #[must_use]
    pub fn predict_tick_offset_at(&self, local_time_us: u64) -> i64 {
        if self.accepted_samples == 0 || self.config.tick_duration_us == 0 {
            return 0;
        }
        let offset_us = self.predict_offset_us_at(local_time_us);
        let ticks = rounded_div_i128(
            i128::from(offset_us),
            i128::from(self.config.tick_duration_us),
        );
        ticks.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    #[must_use]
    pub fn predict_remote_tick(&self, local_tick: u64, local_time_us: u64) -> u64 {
        let tick_offset = self.predict_tick_offset_at(local_time_us);
        let remote = i128::from(local_tick) + i128::from(tick_offset);
        remote.clamp(0, i128::from(u64::MAX)) as u64
    }

    #[must_use]
    pub fn time_sync_hint_at(&self, local_time_us: u64) -> TimeSyncHint {
        if !self.is_synchronized() {
            return TimeSyncHint::Steady;
        }
        let offset_us = self.predict_offset_us_at(local_time_us);
        let threshold = i64::try_from(self.config.hold_frame_threshold_us).unwrap_or(i64::MAX);
        if offset_us <= -threshold {
            TimeSyncHint::HoldOneFrame
        } else if offset_us >= threshold {
            TimeSyncHint::CatchUpOneFrame
        } else {
            TimeSyncHint::Steady
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> TimeSyncSnapshot {
        let min_rtt_us = self.window.iter().map(|s| s.rtt_us).min().unwrap_or(0);
        let median_rtt_us = self.median_rtt_us();
        let recommended_tick_offset = self.predict_tick_offset_at(self.anchor_local_us);
        let hint = self.time_sync_hint_at(self.anchor_local_us);
        TimeSyncSnapshot {
            is_synchronized: self.is_synchronized(),
            accepted_samples: self.accepted_samples,
            rejected_outliers: self.rejected_outliers,
            rejected_invalid: self.rejected_invalid,
            rejected_out_of_order: self.rejected_out_of_order,
            resync_count: self.resync_count,
            last_rtt_us: self.last_rtt_us,
            min_rtt_us,
            median_rtt_us,
            smoothed_rtt_us: self.smoothed_rtt_us,
            jitter_us: self.jitter_us,
            clock_offset_us: self.clock_offset_us,
            drift_ppm: self.drift_ppm,
            anchor_local_us: self.anchor_local_us,
            recommended_tick_offset,
            hint,
        }
    }

    #[must_use]
    pub fn deterministic_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.config.tick_duration_us);
        hasher.write_u64(self.config.window_size as u64);
        hasher.write_u64(self.config.min_samples_for_lock as u64);
        hasher.write_u32(self.config.rtt_alpha_ppm);
        hasher.write_u32(self.config.jitter_alpha_ppm);
        hasher.write_u32(self.config.offset_alpha_ppm);
        hasher.write_u32(self.config.outlier_jitter_multiplier);
        hasher.write_u64(self.config.outlier_min_margin_us);
        hasher.write_u64(u64::from(self.config.max_consecutive_outliers));
        hasher.write_i64(i64::from(self.config.max_drift_ppm));
        hasher.write_u64(self.config.hold_frame_threshold_us);
        hasher.write_u64(self.accepted_samples);
        hasher.write_u64(self.rejected_outliers);
        hasher.write_u64(self.rejected_invalid);
        hasher.write_u64(self.rejected_out_of_order);
        hasher.write_u64(self.resync_count);
        hasher.write_u64(u64::from(self.consecutive_outliers));
        hasher.write_u64(self.last_rtt_us);
        hasher.write_u64(self.smoothed_rtt_us);
        hasher.write_u64(self.jitter_us);
        hasher.write_i64(self.clock_offset_us);
        hasher.write_i64(i64::from(self.drift_ppm));
        hasher.write_u64(self.anchor_local_us);
        hasher.write_u64(self.window.len() as u64);
        for sample in &self.window {
            hasher.write_u64(sample.local_recv_us);
            hasher.write_u64(sample.rtt_us);
            hasher.write_i64(sample.offset_us);
        }
        hasher.finalize()
    }

    fn apply_resync(&mut self, local_recv_us: u64, rtt_us: u64, offset_us: i64) {
        self.window.clear();
        self.consecutive_outliers = 0;
        self.resync_count = self.resync_count.saturating_add(1);
        self.accepted_samples = self.accepted_samples.saturating_add(1);
        self.last_accepted_local_us = Some(local_recv_us);
        self.last_rtt_us = rtt_us;
        self.smoothed_rtt_us = rtt_us;
        self.jitter_us = 0;
        self.clock_offset_us = offset_us;
        self.drift_ppm = 0;
        self.anchor_local_us = local_recv_us;
        self.push_window_sample(AcceptedTimeSyncSample {
            local_recv_us,
            rtt_us,
            offset_us,
        });
    }

    fn apply_accepted_sample(&mut self, local_recv_us: u64, rtt_us: u64, offset_us: i64) {
        if self.window.is_empty() {
            self.smoothed_rtt_us = rtt_us;
            self.jitter_us = 0;
            self.clock_offset_us = offset_us;
            self.drift_ppm = 0;
        } else {
            let rtt_delta = rtt_us.abs_diff(self.smoothed_rtt_us);
            self.smoothed_rtt_us =
                ewma_u64(self.smoothed_rtt_us, rtt_us, self.config.rtt_alpha_ppm);
            self.jitter_us = ewma_u64(self.jitter_us, rtt_delta, self.config.jitter_alpha_ppm);
            let prior_offset = self.predict_offset_us_at(local_recv_us);
            self.clock_offset_us = ewma_i64(prior_offset, offset_us, self.config.offset_alpha_ppm);
        }

        self.accepted_samples = self.accepted_samples.saturating_add(1);
        self.last_accepted_local_us = Some(local_recv_us);
        self.last_rtt_us = rtt_us;
        self.anchor_local_us = local_recv_us;
        self.push_window_sample(AcceptedTimeSyncSample {
            local_recv_us,
            rtt_us,
            offset_us,
        });
        self.recompute_drift_ppm();
    }

    fn push_window_sample(&mut self, sample: AcceptedTimeSyncSample) {
        if self.window.len() == self.config.window_size {
            self.window.pop_front();
        }
        self.window.push_back(sample);
    }

    fn median_rtt_us(&self) -> u64 {
        if self.window.is_empty() {
            return 0;
        }
        let mut rtts = [0_u64; MAX_TIME_SYNC_WINDOW_SIZE];
        let count = self.window.len().min(MAX_TIME_SYNC_WINDOW_SIZE);
        for (dst, sample) in rtts[..count].iter_mut().zip(self.window.iter()) {
            *dst = sample.rtt_us;
        }
        rtts[..count].sort_unstable();
        median_sorted_u64(&rtts[..count])
    }

    fn mad_rtt_us(&self, median_rtt_us: u64) -> u64 {
        if self.window.is_empty() {
            return 0;
        }
        let mut devs = [0_u64; MAX_TIME_SYNC_WINDOW_SIZE];
        let count = self.window.len().min(MAX_TIME_SYNC_WINDOW_SIZE);
        for (dst, sample) in devs[..count].iter_mut().zip(self.window.iter()) {
            *dst = sample.rtt_us.abs_diff(median_rtt_us);
        }
        devs[..count].sort_unstable();
        median_sorted_u64(&devs[..count])
    }

    fn outlier_rtt_threshold_us(&self) -> u64 {
        let median_rtt = self.median_rtt_us();
        let baseline_rtt = median_rtt.min(self.smoothed_rtt_us);
        let mult = u64::from(self.config.outlier_jitter_multiplier);
        let jitter_band = self.jitter_us.saturating_mul(mult);
        let mad_band = self.mad_rtt_us(median_rtt).saturating_mul(mult);
        let margin = jitter_band
            .max(mad_band)
            .max(self.config.outlier_min_margin_us);
        baseline_rtt.saturating_add(margin)
    }

    fn recompute_drift_ppm(&mut self) {
        let min_for_drift = self.config.min_samples_for_lock.max(3);
        if self.window.len() < min_for_drift {
            self.drift_ppm = 0;
            return;
        }
        let Some(first) = self.window.front() else {
            self.drift_ppm = 0;
            return;
        };
        let x0 = i128::from(first.local_recv_us);
        let y0 = i128::from(first.offset_us);
        let n = self.window.len() as i128;

        let mut sum_x: i128 = 0;
        let mut sum_y: i128 = 0;
        let mut sum_xx: i128 = 0;
        let mut sum_xy: i128 = 0;

        for sample in &self.window {
            let dx = i128::from(sample.local_recv_us) - x0;
            let dy = i128::from(sample.offset_us) - y0;
            sum_x = sum_x.saturating_add(dx);
            sum_y = sum_y.saturating_add(dy);
            sum_xx = sum_xx.saturating_add(dx.saturating_mul(dx));
            sum_xy = sum_xy.saturating_add(dx.saturating_mul(dy));
        }

        let denominator = n
            .saturating_mul(sum_xx)
            .saturating_sub(sum_x.saturating_mul(sum_x));
        if denominator <= 0 {
            return;
        }
        let cov_num = n
            .saturating_mul(sum_xy)
            .saturating_sub(sum_x.saturating_mul(sum_y));
        let scaled_num = cov_num.saturating_mul(i128::from(PPM_SCALE));
        let raw_ppm = rounded_div_i128(scaled_num, denominator);
        let limit = i128::from(self.config.max_drift_ppm);
        self.drift_ppm = raw_ppm.clamp(-limit, limit) as i32;
    }
}

fn median_sorted_u64(sorted: &[u64]) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        let sum = u128::from(sorted[mid - 1]) + u128::from(sorted[mid]);
        (sum / 2) as u64
    }
}

fn ewma_u64(prev: u64, sample: u64, alpha_ppm: u32) -> u64 {
    let scale = u128::from(PPM_SCALE);
    let alpha = u128::from(alpha_ppm.min(PPM_SCALE));
    let inv_alpha = scale - alpha;
    let num = u128::from(prev)
        .saturating_mul(inv_alpha)
        .saturating_add(u128::from(sample).saturating_mul(alpha))
        .saturating_add(scale / 2);
    (num / scale).min(u128::from(u64::MAX)) as u64
}

fn ewma_i64(prev: i64, sample: i64, alpha_ppm: u32) -> i64 {
    let scale = i128::from(PPM_SCALE);
    let alpha = i128::from(alpha_ppm.min(PPM_SCALE));
    let inv_alpha = scale - alpha;
    let num = i128::from(prev)
        .saturating_mul(inv_alpha)
        .saturating_add(i128::from(sample).saturating_mul(alpha));
    rounded_div_i128(num, scale).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn rounded_div_i128(numerator: i128, denominator: i128) -> i128 {
    if denominator == 0 {
        return 0;
    }
    let half = denominator.abs() / 2;
    let adjusted = if (numerator >= 0) == (denominator > 0) {
        numerator.saturating_add(half)
    } else {
        numerator.saturating_sub(half)
    };
    adjusted / denominator
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StallReason {
    PredictionWindowFull {
        blocked_on: PlayerHandle,
        confirmed_tick: Option<u64>,
    },
    FrameAdvantageThrottle {
        advantage: i32,
        limit: u8,
    },
    RollbackDepthLimit {
        confirmed_tick: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackRequest {
    SaveGameState {
        tick: u64,
        slot: usize,
    },
    LoadGameState {
        tick: u64,
        slot: usize,
    },
    AdvanceFrame {
        tick: u64,
        inputs: FrameInputSet,
        is_resimulation: bool,
    },
    StallFrame {
        reason: StallReason,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEvent {
    RollbackExecuted {
        from_tick: u64,
        to_tick: u64,
        depth: u64,
    },
    ChecksumVerified {
        tick: u64,
        remote: PlayerHandle,
    },
    DesyncDetected {
        tick: u64,
        remote: PlayerHandle,
        local_hash: LayeredWorldHash,
        remote_hash: LayeredWorldHash,
        diagnostic: WorldHashDiagnostic,
    },
    PeerDisconnected {
        player: PlayerHandle,
        last_heard_step: u64,
        current_step: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    pub current_tick: u64,
    pub confirmed_tick: Option<u64>,
    pub rollback_count: u64,
    pub max_rollback_depth: u64,
    pub stall_count: u64,
    pub resimulated_frames: u64,
    pub checksums_verified: u64,
    pub desync_count: u64,
}

#[derive(Debug, Clone)]
struct PeerState {
    confirmed_inputs: BTreeMap<u64, NetInputBytes>,
    contiguous_confirmed_tick: Option<u64>,
    last_acked_local_tick: Option<u64>,
    last_remote_frame_advantage: i16,
    last_heard_step: u64,
    disconnected: bool,
    time_sync: TimeSyncEstimator,
}

impl PeerState {
    fn new(time_sync: TimeSyncEstimator) -> Self {
        Self {
            confirmed_inputs: BTreeMap::new(),
            contiguous_confirmed_tick: None,
            last_acked_local_tick: None,
            last_remote_frame_advantage: 0,
            last_heard_step: 0,
            disconnected: false,
            time_sync,
        }
    }

    fn insert_confirmed(&mut self, tick: u64, input: NetInputBytes) -> bool {
        if self
            .contiguous_confirmed_tick
            .is_some_and(|confirmed| tick <= confirmed)
        {
            return false;
        }
        if self.confirmed_inputs.contains_key(&tick) {
            return false;
        }
        self.confirmed_inputs.insert(tick, input);
        self.advance_contiguous_watermark();
        true
    }

    fn advance_contiguous_watermark(&mut self) {
        let mut next = match self.contiguous_confirmed_tick {
            Some(c) => c + 1,
            None => 0,
        };
        while self.confirmed_inputs.contains_key(&next) {
            self.contiguous_confirmed_tick = Some(next);
            next += 1;
        }
    }

    fn last_confirmed_before(&self, tick: u64) -> Option<(u64, &NetInputBytes)> {
        self.confirmed_inputs
            .range(..=tick)
            .next_back()
            .map(|(&t, input)| (t, input))
    }

    fn prune_below(&mut self, min_tick: u64) {
        while let Some(entry) = self.confirmed_inputs.first_entry() {
            if *entry.key() >= min_tick {
                break;
            }
            entry.remove();
        }
    }
}

#[derive(Debug, Clone)]
pub struct RollbackSession {
    config: RollbackConfig,
    next_tick: u64,
    local_step_counter: u64,
    confirmed_tick: Option<u64>,
    earliest_mispredicted_tick: Option<u64>,
    peers: Vec<PeerState>,
    predicted_inputs: BTreeMap<(PlayerHandle, u64), NetInputBytes>,
    local_world_hashes: BTreeMap<u64, LayeredWorldHash>,
    sent_heartbeats: BTreeSet<u64>,
    remote_heartbeats: BTreeMap<(PlayerHandle, u64), ChecksumHeartbeat>,
    verified_heartbeats: BTreeSet<(PlayerHandle, u64)>,
    requested_desync_probes: BTreeSet<(PlayerHandle, u64)>,
    remote_layered_checksums: BTreeMap<(PlayerHandle, u64), LayeredWorldHash>,
    reported_desyncs: BTreeSet<(PlayerHandle, u64)>,
    outbound: Vec<(PlayerHandle, NetPacket)>,
    events: Vec<NetEvent>,
    scratch_due_local_ticks: Vec<(u64, LayeredWorldHash)>,
    scratch_candidate_hbs: Vec<(PlayerHandle, u64, ChecksumHeartbeat)>,
    scratch_candidate_layered: Vec<(PlayerHandle, u64, LayeredWorldHash)>,
    scratch_recv_buf: Vec<(PlayerHandle, NetPacket)>,
    stats: SessionStats,
}

impl RollbackSession {
    pub fn new(config: RollbackConfig) -> Result<Self, NetError> {
        config.validate()?;

        let default_time_sync = TimeSyncEstimator::new(TimeSyncConfig::default_60hz())?;
        let mut peers = Vec::with_capacity(usize::from(config.player_count));
        for _ in 0..config.player_count {
            let mut peer = PeerState::new(default_time_sync.clone());
            for delay_tick in 0..u64::from(config.input_delay) {
                peer.insert_confirmed(delay_tick, NetInputBytes::empty());
            }
            peers.push(peer);
        }

        let confirmed_tick = if config.input_delay > 0 {
            Some(u64::from(config.input_delay - 1))
        } else {
            None
        };

        let stats = SessionStats {
            confirmed_tick,
            ..SessionStats::default()
        };

        let remote_count = usize::from(config.player_count).saturating_sub(1);

        Ok(Self {
            config,
            next_tick: 0,
            local_step_counter: 0,
            confirmed_tick,
            earliest_mispredicted_tick: None,
            peers,
            predicted_inputs: BTreeMap::new(),
            local_world_hashes: BTreeMap::new(),
            sent_heartbeats: BTreeSet::new(),
            remote_heartbeats: BTreeMap::new(),
            verified_heartbeats: BTreeSet::new(),
            requested_desync_probes: BTreeSet::new(),
            remote_layered_checksums: BTreeMap::new(),
            reported_desyncs: BTreeSet::new(),
            outbound: Vec::with_capacity(remote_count.saturating_mul(2).max(4)),
            events: Vec::with_capacity(8),
            scratch_due_local_ticks: Vec::with_capacity(8),
            scratch_candidate_hbs: Vec::with_capacity(8),
            scratch_candidate_layered: Vec::with_capacity(4),
            scratch_recv_buf: Vec::with_capacity(remote_count.saturating_mul(4).max(8)),
            stats,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &RollbackConfig {
        &self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.next_tick
    }

    #[must_use]
    pub const fn confirmed_tick(&self) -> Option<u64> {
        self.confirmed_tick
    }

    #[must_use]
    pub const fn stats(&self) -> SessionStats {
        self.stats
    }

    pub fn configure_time_sync(&mut self, config: TimeSyncConfig) -> Result<(), NetError> {
        let template = TimeSyncEstimator::new(config)?;
        for peer in &mut self.peers {
            peer.time_sync = template.clone();
        }
        Ok(())
    }

    pub fn record_peer_time_sync_sample(
        &mut self,
        peer: PlayerHandle,
        sample: TimeSyncSample,
    ) -> Result<TimeSyncSampleVerdict, NetError> {
        if peer.0 >= self.config.player_count {
            return Err(NetError::UnknownPlayer {
                player: peer,
                player_count: self.config.player_count,
            });
        }
        if peer == self.config.local_player {
            return Err(NetError::InvalidConfig {
                field: "peer",
                reason: "cannot record remote time sync sample for local player".to_string(),
            });
        }
        Ok(self.peers[peer.index()].time_sync.record_sample(sample))
    }

    pub fn peer_time_sync(&self, peer: PlayerHandle) -> Result<&TimeSyncEstimator, NetError> {
        if peer.0 >= self.config.player_count {
            return Err(NetError::UnknownPlayer {
                player: peer,
                player_count: self.config.player_count,
            });
        }
        Ok(&self.peers[peer.index()].time_sync)
    }

    pub fn peer_time_sync_snapshot(
        &self,
        peer: PlayerHandle,
    ) -> Result<TimeSyncSnapshot, NetError> {
        Ok(self.peer_time_sync(peer)?.snapshot())
    }

    pub fn peer_time_sync_hint(
        &self,
        peer: PlayerHandle,
        local_time_us: u64,
    ) -> Result<TimeSyncHint, NetError> {
        Ok(self.peer_time_sync(peer)?.time_sync_hint_at(local_time_us))
    }

    pub fn drain_events(&mut self) -> Vec<NetEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn drain_events_into(&mut self, out: &mut Vec<NetEvent>) {
        out.clear();
        out.append(&mut self.events);
    }

    pub fn drain_outbound(&mut self) -> Vec<(PlayerHandle, NetPacket)> {
        std::mem::take(&mut self.outbound)
    }

    pub fn drain_outbound_into(&mut self, out: &mut Vec<(PlayerHandle, NetPacket)>) {
        out.clear();
        out.append(&mut self.outbound);
    }

    pub fn poll_transport<T: NetTransport>(&mut self, transport: &mut T) -> Result<(), NetError> {
        let local = self.config.local_player;
        let mut recv_buf = std::mem::take(&mut self.scratch_recv_buf);
        transport.poll_recv_into(local, &mut recv_buf);
        let mut recv_result = Ok(());
        for (from, packet) in recv_buf.drain(..) {
            if let Err(err) = self.receive_packet(from, packet) {
                recv_result = Err(err);
                break;
            }
        }
        recv_buf.clear();
        self.scratch_recv_buf = recv_buf;
        recv_result?;

        for (to, packet) in self.outbound.drain(..) {
            transport.send(local, to, packet);
        }
        Ok(())
    }

    pub fn flush_outbound<T: NetTransport>(&mut self, transport: &mut T) {
        let local = self.config.local_player;
        for (to, packet) in self.outbound.drain(..) {
            transport.send(local, to, packet);
        }
    }

    pub fn receive_packet(
        &mut self,
        from: PlayerHandle,
        packet: NetPacket,
    ) -> Result<(), NetError> {
        if from.0 >= self.config.player_count {
            return Err(NetError::UnknownPlayer {
                player: from,
                player_count: self.config.player_count,
            });
        }
        if from == self.config.local_player {
            return Ok(());
        }

        if let Some(peer) = self.peers.get_mut(from.index()) {
            peer.last_heard_step = self.local_step_counter;
        }

        match packet {
            NetPacket::Input(input_pkt) => {
                if input_pkt.sender != from {
                    return Err(NetError::UnknownPlayer {
                        player: input_pkt.sender,
                        player_count: self.config.player_count,
                    });
                }
                self.handle_input_packet(from, input_pkt);
            }
            NetPacket::ChecksumHeartbeat(hb) => {
                self.remote_heartbeats.entry((from, hb.tick)).or_insert(hb);
                self.reconcile_checksums();
            }
            NetPacket::DesyncProbeRequest { tick } => {
                if self.clean_confirmed_tick().is_some_and(|c| tick <= c)
                    && let Some(&layered) = self.local_world_hashes.get(&tick)
                {
                    self.outbound.push((
                        from,
                        NetPacket::LayeredChecksum(LayeredChecksumExchange { tick, layered }),
                    ));
                }
            }
            NetPacket::LayeredChecksum(exchange) => {
                self.remote_layered_checksums
                    .entry((from, exchange.tick))
                    .or_insert(exchange.layered);
                self.reconcile_checksums();
            }
        }
        Ok(())
    }

    pub fn record_confirmed_world_hash(&mut self, tick: u64, layered: LayeredWorldHash) {
        self.local_world_hashes.insert(tick, layered);
        self.reconcile_checksums();
    }

    pub fn advance_frame(
        &mut self,
        local_input: NetInputBytes,
    ) -> Result<Vec<RollbackRequest>, NetError> {
        let predictor = RepeatLastConfirmedPredictor;
        self.advance_frame_with_predictor(local_input, &predictor)
    }

    pub fn advance_frame_into(
        &mut self,
        local_input: NetInputBytes,
        out_requests: &mut Vec<RollbackRequest>,
    ) -> Result<(), NetError> {
        let predictor = RepeatLastConfirmedPredictor;
        self.advance_frame_with_predictor_into(local_input, &predictor, out_requests)
    }

    pub fn advance_frame_with_predictor<P: InputPredictor>(
        &mut self,
        local_input: NetInputBytes,
        predictor: &P,
    ) -> Result<Vec<RollbackRequest>, NetError> {
        let mut requests = Vec::with_capacity(2);
        self.advance_frame_with_predictor_into(local_input, predictor, &mut requests)?;
        Ok(requests)
    }

    pub fn advance_frame_with_predictor_into<P: InputPredictor>(
        &mut self,
        local_input: NetInputBytes,
        predictor: &P,
        out_requests: &mut Vec<RollbackRequest>,
    ) -> Result<(), NetError> {
        out_requests.clear();
        self.local_step_counter = self.local_step_counter.saturating_add(1);
        self.check_disconnect_timeouts();

        let mut saved_current_slot = false;

        if let Some(earliest) = self.earliest_mispredicted_tick.take()
            && earliest < self.next_tick
        {
            let depth = self.next_tick - earliest;
            if depth > u64::from(self.config.max_rollback_frames) {
                return Err(NetError::RollbackWindowExceeded {
                    current_tick: self.next_tick,
                    target_tick: earliest,
                    max_rollback_frames: self.config.max_rollback_frames,
                });
            }

            while let Some(entry) = self.local_world_hashes.last_entry() {
                if *entry.key() < earliest {
                    break;
                }
                entry.remove();
            }

            out_requests.push(RollbackRequest::LoadGameState {
                tick: earliest,
                slot: self.slot_for_tick(earliest),
            });

            for resim_tick in earliest..self.next_tick {
                let inputs = self.build_frame_inputs(resim_tick, predictor);
                out_requests.push(RollbackRequest::AdvanceFrame {
                    tick: resim_tick,
                    inputs,
                    is_resimulation: true,
                });
                out_requests.push(RollbackRequest::SaveGameState {
                    tick: resim_tick + 1,
                    slot: self.slot_for_tick(resim_tick + 1),
                });
            }

            saved_current_slot = true;
            self.stats.rollback_count = self.stats.rollback_count.saturating_add(1);
            self.stats.max_rollback_depth = self.stats.max_rollback_depth.max(depth);
            self.stats.resimulated_frames = self.stats.resimulated_frames.saturating_add(depth);
            self.events.push(NetEvent::RollbackExecuted {
                from_tick: self.next_tick,
                to_tick: earliest,
                depth,
            });
        }

        let unconfirmed_depth = match self.confirmed_tick {
            Some(c) => self.next_tick.saturating_sub(c + 1),
            None => self.next_tick,
        };
        if unconfirmed_depth >= u64::from(self.config.max_prediction_frames) {
            let blocked_on = self.most_lagging_remote_player();
            self.enqueue_redundant_inputs_to_remotes();
            self.stats.stall_count = self.stats.stall_count.saturating_add(1);
            out_requests.push(RollbackRequest::StallFrame {
                reason: StallReason::PredictionWindowFull {
                    blocked_on,
                    confirmed_tick: self.confirmed_tick,
                },
            });
            return Ok(());
        }

        if let Some(advantage) = self.excessive_frame_advantage() {
            self.enqueue_redundant_inputs_to_remotes();
            self.stats.stall_count = self.stats.stall_count.saturating_add(1);
            out_requests.push(RollbackRequest::StallFrame {
                reason: StallReason::FrameAdvantageThrottle {
                    advantage,
                    limit: self.config.frame_advantage_limit,
                },
            });
            return Ok(());
        }

        let target_tick = self
            .next_tick
            .saturating_add(u64::from(self.config.input_delay));
        if let Some(local_peer) = self.peers.get_mut(self.config.local_player.index()) {
            local_peer.insert_confirmed(target_tick, local_input);
        }
        self.recompute_global_confirmed_tick();
        self.enqueue_redundant_inputs_to_remotes();

        let live_tick = self.next_tick;
        if !saved_current_slot {
            out_requests.push(RollbackRequest::SaveGameState {
                tick: live_tick,
                slot: self.slot_for_tick(live_tick),
            });
        }
        let inputs = self.build_frame_inputs(live_tick, predictor);
        out_requests.push(RollbackRequest::AdvanceFrame {
            tick: live_tick,
            inputs,
            is_resimulation: false,
        });

        self.next_tick = self.next_tick.saturating_add(1);
        self.stats.current_tick = self.next_tick;
        self.reconcile_checksums();
        self.prune_old_history();

        Ok(())
    }

    fn slot_for_tick(&self, tick: u64) -> usize {
        let cap = self.config.snapshot_ring_capacity() as u64;
        (tick % cap) as usize
    }

    fn handle_input_packet(&mut self, from: PlayerHandle, packet: RedundantInputPacket) {
        let from_idx = from.index();
        if let Some(peer) = self.peers.get_mut(from_idx) {
            peer.last_remote_frame_advantage = packet.local_frame_advantage;
            if let Some(ack) = packet.ack_tick {
                peer.last_acked_local_tick = match peer.last_acked_local_tick {
                    Some(prev) => Some(prev.max(ack)),
                    None => Some(ack),
                };
            }
        }

        for entry in packet.entries {
            let inserted = if let Some(peer) = self.peers.get_mut(from_idx) {
                peer.insert_confirmed(entry.tick, entry.input)
            } else {
                false
            };

            if inserted
                && entry.tick < self.next_tick
                && let Some(predicted) = self.predicted_inputs.get(&(from, entry.tick))
                && predicted != &entry.input
            {
                self.earliest_mispredicted_tick = match self.earliest_mispredicted_tick {
                    Some(prev) => Some(prev.min(entry.tick)),
                    None => Some(entry.tick),
                };
            }
        }

        self.recompute_global_confirmed_tick();
        self.reconcile_checksums();
    }

    fn recompute_global_confirmed_tick(&mut self) {
        let mut min_confirmed: Option<u64> = None;
        for peer in &self.peers {
            let Some(c) = peer.contiguous_confirmed_tick else {
                self.confirmed_tick = None;
                self.stats.confirmed_tick = None;
                return;
            };
            min_confirmed = match min_confirmed {
                Some(prev) => Some(prev.min(c)),
                None => Some(c),
            };
        }
        self.confirmed_tick = min_confirmed;
        self.stats.confirmed_tick = min_confirmed;
    }

    fn build_frame_inputs<P: InputPredictor>(&mut self, tick: u64, predictor: &P) -> FrameInputSet {
        let mut set = FrameInputSet::new();
        for id in 0..self.config.player_count {
            let player = PlayerHandle(id);
            let input = if let Some(peer) = self.peers.get(usize::from(id)) {
                if let Some(&confirmed) = peer.confirmed_inputs.get(&tick) {
                    self.predicted_inputs.remove(&(player, tick));
                    confirmed
                } else {
                    let last = peer.last_confirmed_before(tick);
                    let predicted = predictor.predict(player, tick, last);
                    self.predicted_inputs.insert((player, tick), predicted);
                    predicted
                }
            } else {
                NetInputBytes::empty()
            };
            set.insert(player, input);
        }
        set
    }

    fn enqueue_redundant_inputs_to_remotes(&mut self) {
        let local = self.config.local_player;
        let local_idx = local.index();
        if local_idx >= self.peers.len() {
            return;
        }
        let window = usize::from(self.config.redundant_input_window);
        let player_count = self.config.player_count;

        for id in 0..player_count {
            if id == local.0 {
                continue;
            }
            let remote = PlayerHandle(id);
            let remote_peer = &self.peers[usize::from(id)];
            let start_tick = match remote_peer.last_acked_local_tick {
                Some(ack) => ack.saturating_add(1),
                None => 0,
            };
            let ack_tick = remote_peer.contiguous_confirmed_tick;
            let local_advantage = self.compute_local_frame_advantage(remote_peer);

            let local_peer = &self.peers[local_idx];
            let mut entries = Vec::with_capacity(window.min(local_peer.confirmed_inputs.len()));
            for (&tick, &input) in local_peer.confirmed_inputs.range(start_tick..).take(window) {
                entries.push(InputAckEntry { tick, input });
            }

            if !entries.is_empty() || ack_tick.is_some() {
                self.outbound.push((
                    remote,
                    NetPacket::Input(RedundantInputPacket {
                        sender: local,
                        ack_tick,
                        local_frame_advantage: local_advantage,
                        entries,
                    }),
                ));
            }
        }
    }

    fn compute_local_frame_advantage(&self, remote_peer: &PeerState) -> i16 {
        let remote_latest = remote_peer
            .contiguous_confirmed_tick
            .map_or(0, |t| t.saturating_add(1));
        let diff = self.next_tick as i64 - remote_latest as i64;
        diff.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16
    }

    fn excessive_frame_advantage(&self) -> Option<i32> {
        let limit = i32::from(self.config.frame_advantage_limit);
        let local_idx = self.config.local_player.index();
        for (idx, peer) in self.peers.iter().enumerate() {
            if idx == local_idx || peer.disconnected {
                continue;
            }
            let local_adv = i32::from(self.compute_local_frame_advantage(peer));
            let remote_adv = i32::from(peer.last_remote_frame_advantage);
            let net_advantage = (local_adv - remote_adv) / 2;
            if net_advantage > limit {
                return Some(net_advantage);
            }
        }
        None
    }

    fn most_lagging_remote_player(&self) -> PlayerHandle {
        let local_id = self.config.local_player.0;
        let mut best_player = if local_id == 0 {
            PlayerHandle(1)
        } else {
            PlayerHandle(0)
        };
        let mut best_tick = u64::MAX;
        for (idx, peer) in self.peers.iter().enumerate() {
            let player = PlayerHandle(idx as u8);
            if player.0 == local_id {
                continue;
            }
            match peer.contiguous_confirmed_tick {
                None => return player,
                Some(t) if t < best_tick => {
                    best_tick = t;
                    best_player = player;
                }
                _ => {}
            }
        }
        best_player
    }

    fn check_disconnect_timeouts(&mut self) {
        let timeout = self.config.disconnect_timeout_ticks;
        let current_step = self.local_step_counter;
        let local_idx = self.config.local_player.index();
        for (idx, peer) in self.peers.iter_mut().enumerate() {
            if idx == local_idx || peer.disconnected {
                continue;
            }
            if current_step.saturating_sub(peer.last_heard_step) >= timeout {
                peer.disconnected = true;
                self.events.push(NetEvent::PeerDisconnected {
                    player: PlayerHandle(idx as u8),
                    last_heard_step: peer.last_heard_step,
                    current_step,
                });
            }
        }
    }

    fn clean_confirmed_tick(&self) -> Option<u64> {
        let confirmed = self.confirmed_tick?;
        match self.earliest_mispredicted_tick {
            Some(0) => None,
            Some(dirty) => Some(confirmed.min(dirty - 1)),
            None => Some(confirmed),
        }
    }

    fn reconcile_checksums(&mut self) {
        let Some(confirmed) = self.clean_confirmed_tick() else {
            return;
        };

        let interval = self.config.checksum_interval_ticks;
        let local_id = self.config.local_player.0;
        let player_count = self.config.player_count;

        let mut due_local_ticks = std::mem::take(&mut self.scratch_due_local_ticks);
        due_local_ticks.clear();
        for (&tick, &layered) in self.local_world_hashes.range(..=confirmed) {
            if tick.is_multiple_of(interval) && !self.sent_heartbeats.contains(&tick) {
                due_local_ticks.push((tick, layered));
            }
        }

        for &(tick, layered) in &due_local_ticks {
            self.sent_heartbeats.insert(tick);
            let hb = ChecksumHeartbeat::from_layered(tick, &layered);
            for id in 0..player_count {
                if id != local_id {
                    self.outbound
                        .push((PlayerHandle(id), NetPacket::ChecksumHeartbeat(hb)));
                }
            }
        }
        due_local_ticks.clear();
        self.scratch_due_local_ticks = due_local_ticks;

        let mut candidate_hbs = std::mem::take(&mut self.scratch_candidate_hbs);
        candidate_hbs.clear();
        for (&(remote, tick), &hb) in &self.remote_heartbeats {
            if tick <= confirmed
                && self.local_world_hashes.contains_key(&tick)
                && !self.verified_heartbeats.contains(&(remote, tick))
                && !self.requested_desync_probes.contains(&(remote, tick))
            {
                candidate_hbs.push((remote, tick, hb));
            }
        }

        for &(remote, tick, remote_hb) in &candidate_hbs {
            let local_layered = self.local_world_hashes[&tick];
            let local_hb = ChecksumHeartbeat::from_layered(tick, &local_layered);
            if local_hb.matches(&remote_hb) {
                self.verified_heartbeats.insert((remote, tick));
                self.stats.checksums_verified = self.stats.checksums_verified.saturating_add(1);
                self.events
                    .push(NetEvent::ChecksumVerified { tick, remote });
            } else {
                self.requested_desync_probes.insert((remote, tick));
                self.outbound
                    .push((remote, NetPacket::DesyncProbeRequest { tick }));
                self.outbound.push((
                    remote,
                    NetPacket::LayeredChecksum(LayeredChecksumExchange {
                        tick,
                        layered: local_layered,
                    }),
                ));
            }
        }
        candidate_hbs.clear();
        self.scratch_candidate_hbs = candidate_hbs;

        let mut candidate_layered = std::mem::take(&mut self.scratch_candidate_layered);
        candidate_layered.clear();
        for (&(remote, tick), &layered) in &self.remote_layered_checksums {
            if tick <= confirmed
                && self.local_world_hashes.contains_key(&tick)
                && !self.reported_desyncs.contains(&(remote, tick))
            {
                candidate_layered.push((remote, tick, layered));
            }
        }

        for &(remote, tick, remote_layered) in &candidate_layered {
            let local_layered = self.local_world_hashes[&tick];
            let diagnostic = local_layered.diagnose_against(&remote_layered);
            self.reported_desyncs.insert((remote, tick));
            if !diagnostic.is_consistent() {
                self.stats.desync_count = self.stats.desync_count.saturating_add(1);
                self.events.push(NetEvent::DesyncDetected {
                    tick,
                    remote,
                    local_hash: local_layered,
                    remote_hash: remote_layered,
                    diagnostic,
                });
            }
        }
        candidate_layered.clear();
        self.scratch_candidate_layered = candidate_layered;
    }

    fn prune_old_history(&mut self) {
        let Some(confirmed) = self.confirmed_tick else {
            return;
        };
        let keep_span = u64::from(self.config.max_rollback_frames)
            + u64::from(self.config.redundant_input_window)
            + self.config.checksum_interval_ticks * 2
            + 16;
        let min_keep = confirmed.saturating_sub(keep_span);
        if min_keep == 0 {
            return;
        }

        let local_idx = self.config.local_player.index();
        let min_acked = self
            .peers
            .iter()
            .enumerate()
            .filter(|&(idx, _)| idx != local_idx)
            .filter_map(|(_, other)| other.last_acked_local_tick)
            .min()
            .unwrap_or(0);
        let local_min_keep = min_keep.min(min_acked);

        for (idx, peer) in self.peers.iter_mut().enumerate() {
            if idx == local_idx {
                peer.prune_below(local_min_keep);
            } else {
                peer.prune_below(min_keep);
            }
        }

        self.predicted_inputs
            .retain(|&(_, tick), _| tick >= min_keep);
        while let Some(entry) = self.local_world_hashes.first_entry() {
            if *entry.key() >= min_keep {
                break;
            }
            entry.remove();
        }
        while let Some(&tick) = self.sent_heartbeats.first() {
            if tick >= min_keep {
                break;
            }
            self.sent_heartbeats.pop_first();
        }
        self.remote_heartbeats
            .retain(|&(_, tick), _| tick >= min_keep);
        self.verified_heartbeats
            .retain(|&(_, tick)| tick >= min_keep);
        self.requested_desync_probes
            .retain(|&(_, tick)| tick >= min_keep);
        self.remote_layered_checksums
            .retain(|&(_, tick), _| tick >= min_keep);
        self.reported_desyncs.retain(|&(_, tick)| tick >= min_keep);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{
        Blake3Hasher, HashLayer, KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash,
    };

    use super::{NetEvent, RollbackRequest, RollbackSession, StallReason};
    use crate::snapshot_ring::RollbackSnapshotRing;
    use crate::transport::{InMemoryNetSim, NetLinkProfile};
    use crate::types::{FrameInputSet, NetInputBytes, PlayerHandle, RollbackConfig};

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ToyWorld {
        positions: Vec<i64>,
        velocities: Vec<i64>,
        tick_counter: u64,
        tamper_physics_at_tick: Option<u64>,
    }

    impl ToyWorld {
        fn new(player_count: usize) -> Self {
            Self {
                positions: vec![0; player_count],
                velocities: vec![0; player_count],
                tick_counter: 0,
                tamper_physics_at_tick: None,
            }
        }

        fn step(&mut self, tick: u64, inputs: &FrameInputSet) {
            self.tick_counter = tick + 1;
            for (idx, pos) in self.positions.iter_mut().enumerate() {
                let raw = inputs
                    .get(PlayerHandle(idx as u8))
                    .map(NetInputBytes::as_slice)
                    .unwrap_or(&[]);
                let accel = i64::from(raw.first().copied().map_or(0, u8::cast_signed));
                let boost = i64::from(raw.get(1).copied().unwrap_or(0));
                self.velocities[idx] = (self.velocities[idx] + accel).clamp(-16, 16);
                *pos += self.velocities[idx] + boost;
            }
            if self.tamper_physics_at_tick == Some(tick) {
                self.velocities[0] ^= 1;
            }
        }

        fn layered_hash(&self) -> LayeredWorldHash {
            let mut ecs = Blake3Hasher::new();
            ecs.write_u64(self.tick_counter);
            for &p in &self.positions {
                ecs.write_i64(p);
            }

            let mut physics = Blake3Hasher::new();
            for &v in &self.velocities {
                physics.write_i64(v);
            }

            LayeredWorldHash::from_layers(
                ecs.finalize(),
                physics.finalize(),
                [0; 32],
                [0; 32],
                [0; 32],
                [0; 32],
            )
        }

        fn capture_keyframe(&self, tick: u64) -> KeyframeSnapshot {
            let mut payload = Vec::new();
            payload.extend_from_slice(&self.tick_counter.to_le_bytes());
            payload.extend_from_slice(&(self.positions.len() as u64).to_le_bytes());
            for &p in &self.positions {
                payload.extend_from_slice(&p.to_le_bytes());
            }
            for &v in &self.velocities {
                payload.extend_from_slice(&v.to_le_bytes());
            }
            let layered = self.layered_hash();
            let mut layers = BTreeMap::new();
            layers.insert(
                HashLayer::Ecs,
                LayerSnapshotBlob::with_explicit_hash(
                    HashLayer::Ecs,
                    "toy_world",
                    payload,
                    layered.ecs_hash,
                ),
            );
            KeyframeSnapshot::new(tick, layered, layers, BTreeMap::new())
        }

        fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) {
            let blob = snapshot.layer_blob(HashLayer::Ecs).unwrap();
            let data = &blob.payload;
            self.tick_counter = u64::from_le_bytes(data[0..8].try_into().unwrap());
            let count = u64::from_le_bytes(data[8..16].try_into().unwrap()) as usize;
            let mut offset = 16;
            self.positions.clear();
            for _ in 0..count {
                self.positions.push(i64::from_le_bytes(
                    data[offset..offset + 8].try_into().unwrap(),
                ));
                offset += 8;
            }
            self.velocities.clear();
            for _ in 0..count {
                self.velocities.push(i64::from_le_bytes(
                    data[offset..offset + 8].try_into().unwrap(),
                ));
                offset += 8;
            }
        }
    }

    fn script_input(player: u8, tick: u64) -> NetInputBytes {
        let phase = (tick.wrapping_mul(3).wrapping_add(u64::from(player) * 7)) % 5;
        let accel: i8 = match phase {
            0 => 1,
            1 => -1,
            2 => 2,
            3 => 0,
            _ => -2,
        };
        let boost: u8 = u8::from(tick.is_multiple_of(11 + u64::from(player)));
        NetInputBytes::from_slice(&[accel.cast_unsigned(), boost]).unwrap()
    }

    struct PeerRig {
        session: RollbackSession,
        world: ToyWorld,
        ring: RollbackSnapshotRing,
        confirmed_hashes: BTreeMap<u64, LayeredWorldHash>,
        events: Vec<NetEvent>,
    }

    impl PeerRig {
        fn new(config: RollbackConfig) -> Self {
            let player_count = usize::from(config.player_count);
            let ring = RollbackSnapshotRing::new(config.max_rollback_frames).unwrap();
            let session = RollbackSession::new(config).unwrap();
            Self {
                session,
                world: ToyWorld::new(player_count),
                ring,
                confirmed_hashes: BTreeMap::new(),
                events: Vec::new(),
            }
        }

        fn step(&mut self, sim: &mut InMemoryNetSim, input_tick: u64) -> Vec<RollbackRequest> {
            self.session.poll_transport(sim).unwrap();
            let local_id = self.session.config().local_player.0;
            let input = script_input(local_id, input_tick);
            let requests = self.session.advance_frame(input).unwrap();
            for req in &requests {
                match req {
                    RollbackRequest::SaveGameState { tick, .. } => {
                        let snap = self.world.capture_keyframe(*tick);
                        self.ring.store(snap);
                    }
                    RollbackRequest::LoadGameState { tick, .. } => {
                        let snap = self.ring.get(*tick).unwrap().clone();
                        self.world.restore_keyframe(&snap);
                    }
                    RollbackRequest::AdvanceFrame { tick, inputs, .. } => {
                        self.world.step(*tick, inputs);
                        let hash = self.world.layered_hash();
                        self.session.record_confirmed_world_hash(*tick, hash);
                        self.confirmed_hashes.insert(*tick, hash);
                    }
                    RollbackRequest::StallFrame { .. } => {}
                }
            }
            self.session.flush_outbound(sim);
            self.events.extend(self.session.drain_events());
            requests
        }
    }

    fn base_config(player_count: u8, local_player: u8) -> RollbackConfig {
        RollbackConfig {
            player_count,
            local_player: PlayerHandle(local_player),
            max_rollback_frames: 16,
            input_delay: 2,
            max_prediction_frames: 12,
            checksum_interval_ticks: 15,
            disconnect_timeout_ticks: 120,
            frame_advantage_limit: 8,
            redundant_input_window: 16,
        }
    }

    #[test]
    fn zero_loss_zero_latency_two_peer_2000_ticks_zero_rollbacks() {
        let mut sim = InMemoryNetSim::new(1, NetLinkProfile::ideal()).unwrap();
        let mut p0 = PeerRig::new(base_config(2, 0));
        let mut p1 = PeerRig::new(base_config(2, 1));

        for step in 0..2000_u64 {
            p0.step(&mut sim, step);
            p1.step(&mut sim, step);
            sim.advance_tick();
        }
        p0.session.poll_transport(&mut sim).unwrap();
        p1.session.poll_transport(&mut sim).unwrap();

        assert_eq!(p0.session.stats().rollback_count, 0);
        assert_eq!(p1.session.stats().rollback_count, 0);
        assert_eq!(p0.session.stats().desync_count, 0);
        assert_eq!(p1.session.stats().desync_count, 0);
        assert!(p0.session.stats().checksums_verified > 100);
        assert!(p1.session.stats().checksums_verified > 100);

        let common_confirmed = p0
            .session
            .confirmed_tick()
            .unwrap()
            .min(p1.session.confirmed_tick().unwrap())
            .min(p0.session.current_tick() - 1)
            .min(p1.session.current_tick() - 1);
        assert!(common_confirmed >= 1995);
        for tick in 0..=common_confirmed {
            assert_eq!(p0.confirmed_hashes[&tick], p1.confirmed_hashes[&tick]);
        }
    }

    #[test]
    fn chaotic_network_converges_and_replays_bit_deterministically() {
        let profile = NetLinkProfile {
            base_latency_ticks: 3,
            jitter_ticks: 4,
            loss_rate_ppm: 100_000,
            reorder_rate_ppm: 150_000,
            duplicate_rate_ppm: 50_000,
            burst_loss_len: 2,
            blackout_windows: vec![(300, 305)],
        };

        let run_match =
            |seed: u64| -> (LayeredWorldHash, super::SessionStats, super::SessionStats) {
                let mut sim = InMemoryNetSim::new(seed, profile.clone()).unwrap();
                let mut p0 = PeerRig::new(base_config(2, 0));
                let mut p1 = PeerRig::new(base_config(2, 1));

                let mut p0_input_tick = 0_u64;
                let mut p1_input_tick = 0_u64;

                for _ in 0..1000_u64 {
                    let r0 = p0.step(&mut sim, p0_input_tick);
                    if !r0
                        .iter()
                        .any(|r| matches!(r, RollbackRequest::StallFrame { .. }))
                    {
                        p0_input_tick += 1;
                    }
                    let r1 = p1.step(&mut sim, p1_input_tick);
                    if !r1
                        .iter()
                        .any(|r| matches!(r, RollbackRequest::StallFrame { .. }))
                    {
                        p1_input_tick += 1;
                    }
                    sim.advance_tick();
                }

                let common_confirmed = p0
                    .session
                    .confirmed_tick()
                    .unwrap()
                    .min(p1.session.confirmed_tick().unwrap());
                assert!(common_confirmed >= 600);
                for tick in 0..=common_confirmed {
                    assert_eq!(
                        p0.confirmed_hashes[&tick], p1.confirmed_hashes[&tick],
                        "mismatch at confirmed tick {tick}"
                    );
                }
                assert_eq!(p0.session.stats().desync_count, 0);
                assert_eq!(p1.session.stats().desync_count, 0);
                assert!(
                    p0.session.stats().rollback_count > 0 || p1.session.stats().rollback_count > 0
                );
                assert!(p0.session.stats().max_rollback_depth <= 16);
                assert!(p1.session.stats().max_rollback_depth <= 16);

                (
                    p0.confirmed_hashes[&common_confirmed],
                    p0.session.stats(),
                    p1.session.stats(),
                )
            };

        let (hash_a, stats0_a, stats1_a) = run_match(0x5EED_2940);
        let (hash_b, stats0_b, stats1_b) = run_match(0x5EED_2940);
        assert_eq!(hash_a, hash_b);
        assert_eq!(stats0_a, stats0_b);
        assert_eq!(stats1_a, stats1_b);
    }

    #[test]
    fn single_bit_physics_tamper_triggers_layered_desync_diagnostic() {
        let mut sim = InMemoryNetSim::new(9, NetLinkProfile::ideal()).unwrap();
        let mut p0 = PeerRig::new(base_config(2, 0));
        let mut p1 = PeerRig::new(base_config(2, 1));
        p1.world.tamper_physics_at_tick = Some(45);

        for step in 0..90_u64 {
            p0.step(&mut sim, step);
            p1.step(&mut sim, step);
            sim.advance_tick();
        }

        let desync = p0.events.iter().find_map(|ev| match ev {
            NetEvent::DesyncDetected {
                tick,
                remote,
                diagnostic,
                ..
            } => Some((*tick, *remote, diagnostic.clone())),
            _ => None,
        });
        let (tick, remote, diag) = desync.expect("expected desync event on P0");
        assert_eq!(remote, PlayerHandle(1));
        assert!((45..=60).contains(&tick));
        assert_eq!(diag.first_divergent, Some(HashLayer::Physics));
        assert_eq!(diag.divergent_mask, HashLayer::Physics.bit_mask());
    }

    #[test]
    fn sustained_blackout_triggers_stall_then_clean_peer_disconnect() {
        let profile = NetLinkProfile {
            base_latency_ticks: 0,
            jitter_ticks: 0,
            loss_rate_ppm: 0,
            reorder_rate_ppm: 0,
            duplicate_rate_ppm: 0,
            burst_loss_len: 0,
            blackout_windows: vec![(10, 500)],
        };
        let mut sim = InMemoryNetSim::new(42, profile).unwrap();
        let mut cfg0 = base_config(2, 0);
        cfg0.disconnect_timeout_ticks = 40;
        let mut cfg1 = base_config(2, 1);
        cfg1.disconnect_timeout_ticks = 40;

        let mut p0 = PeerRig::new(cfg0);
        let mut p1 = PeerRig::new(cfg1);

        let mut saw_prediction_stall = false;
        for step in 0..80_u64 {
            let reqs = p0.step(&mut sim, step);
            if reqs.iter().any(|r| {
                matches!(
                    r,
                    RollbackRequest::StallFrame {
                        reason: StallReason::PredictionWindowFull { .. }
                    }
                )
            }) {
                saw_prediction_stall = true;
            }
            p1.step(&mut sim, step);
            sim.advance_tick();
        }

        assert!(saw_prediction_stall);
        assert!(p0.events.iter().any(|ev| matches!(
            ev,
            NetEvent::PeerDisconnected {
                player: PlayerHandle(1),
                ..
            }
        )));
    }

    #[test]
    fn four_peer_zero_loss_converges_identically() {
        let mut sim = InMemoryNetSim::new(3, NetLinkProfile::ideal()).unwrap();
        let mut peers: Vec<PeerRig> = (0..4).map(|id| PeerRig::new(base_config(4, id))).collect();

        for step in 0..300_u64 {
            for peer in &mut peers {
                peer.step(&mut sim, step);
            }
            sim.advance_tick();
        }

        let common_confirmed = peers
            .iter()
            .map(|p| {
                p.session
                    .confirmed_tick()
                    .unwrap()
                    .min(p.session.current_tick() - 1)
            })
            .min()
            .unwrap();
        assert!(common_confirmed >= 295);
        for tick in 0..=common_confirmed {
            let expected = peers[0].confirmed_hashes[&tick];
            for peer in &peers[1..] {
                assert_eq!(peer.confirmed_hashes[&tick], expected);
            }
        }
    }

    #[test]
    fn time_sync_estimator_converges_and_filters_outliers() {
        let cfg = super::TimeSyncConfig::default_60hz();
        let mut estimator = super::TimeSyncEstimator::new(cfg).unwrap();

        let true_offset_us: i64 = 50_000;
        let true_rtt_us: u64 = 24_000;
        let half_rtt = true_rtt_us / 2;

        for i in 0..10_u64 {
            let t1 = 1_000_000 + i * 100_000;
            let t2 = (i128::from(t1) + i128::from(half_rtt) + i128::from(true_offset_us)) as u64;
            let t3 = t2 + 2_000;
            let t4 = t1 + true_rtt_us + 2_000;
            let verdict = estimator.record_sample(super::TimeSyncSample::new(t1, t2, t3, t4));
            assert!(matches!(
                verdict,
                super::TimeSyncSampleVerdict::Accepted { .. }
            ));
        }

        let snap = estimator.snapshot();
        assert!(snap.is_synchronized);
        assert_eq!(snap.smoothed_rtt_us, true_rtt_us);
        assert_eq!(snap.jitter_us, 0);
        assert_eq!(snap.clock_offset_us, true_offset_us);
        assert_eq!(snap.drift_ppm, 0);

        let spike_t1 = 2_000_000;
        let spike_verdict = estimator.record_sample(super::TimeSyncSample::new(
            spike_t1,
            spike_t1 + 12_000 + 50_000,
            spike_t1 + 14_000 + 50_000,
            spike_t1 + 300_000,
        ));
        assert!(matches!(
            spike_verdict,
            super::TimeSyncSampleVerdict::RejectedOutlier { .. }
        ));
        assert_eq!(estimator.clock_offset_us(), true_offset_us);
        assert_eq!(estimator.snapshot().rejected_outliers, 1);
    }

    #[test]
    fn time_sync_estimator_tracks_linear_drift_deterministically() {
        let cfg = super::TimeSyncConfig::default_60hz();
        let mut est_a = super::TimeSyncEstimator::new(cfg).unwrap();
        let mut est_b = super::TimeSyncEstimator::new(cfg).unwrap();

        let base_offset_us: i64 = 10_000;
        let drift_ppm: i64 = 500;
        let rtt_us: u64 = 20_000;

        for i in 0..16_u64 {
            let t1 = 1_000_000 + i * 200_000;
            let t4 = t1 + rtt_us;
            let mid_local = t1 + rtt_us / 2;
            let elapsed = mid_local - 1_000_000;
            let current_offset = base_offset_us + ((elapsed as i64 * drift_ppm) / 1_000_000);
            let remote_mid = (mid_local as i64 + current_offset) as u64;
            let sample = super::TimeSyncSample::from_ping_pong(t1, remote_mid, t4);
            let va = est_a.record_sample(sample);
            let vb = est_b.record_sample(sample);
            assert_eq!(va, vb);
        }

        assert_eq!(est_a.snapshot(), est_b.snapshot());
        assert_eq!(est_a.deterministic_digest(), est_b.deterministic_digest());
        assert!((est_a.drift_ppm() - 500).abs() <= 5);
    }
}
