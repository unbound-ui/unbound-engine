//! 纯 CPU 确定性轻量 DSP 效果链：软限幅器（`SoftLimiter`）与单极点低通滤波器（`OnePoleLowPass`）。
//!
//! 所有输入样本与参数（含 `NaN`/`±Inf`/负采样率/负截止频率）均执行零 panic 清洗，
//! 保证输出严格有限且在确定性双跑中逐比特一致。

use std::f32::consts::TAU;

use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

/// 默认软限幅天花板（线性幅度 `1.0`，严格防止越界削波）。
pub const DEFAULT_SOFT_LIMITER_CEILING: f32 = 1.0;

/// 默认软限幅起作用阈值（低于阈值近似线性无失真，高于阈值平滑软饱和）。
pub const DEFAULT_SOFT_LIMITER_THRESHOLD: f32 = 0.7;

/// DSP 处理器允许的最小安全采样率（Hz）。
pub const MIN_DSP_SAMPLE_RATE_HZ: f32 = 8_000.0;

/// DSP 处理器允许的最大安全采样率（Hz）。
pub const MAX_DSP_SAMPLE_RATE_HZ: f32 = 192_000.0;

/// 非法采样率清洗后的默认安全采样率（Hz）。
pub const DEFAULT_DSP_SAMPLE_RATE_HZ: f32 = 48_000.0;

/// 纯 CPU 确定性软限幅器（分段线性 + `tanh` 软拐点饱和）。
///
/// - `|x| <= threshold` 区间保持线性增益无染色；
/// - `|x| > threshold` 区间按 $C^1$ 连续 `tanh` 曲线平滑压入 `[threshold, ceiling]`；
/// - 保证任意多声部叠加与非有限输入均输出严格落在 `[-ceiling, ceiling] ⊆ [-1.0, 1.0]` 且零 `NaN`/`±Inf`。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoftLimiter {
    threshold: f32,
    ceiling: f32,
    drive: f32,
}

impl Default for SoftLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_SOFT_LIMITER_THRESHOLD, DEFAULT_SOFT_LIMITER_CEILING)
    }
}

impl SoftLimiter {
    /// 按指定拐点阈值与天花板构造软限幅器（自动清洗非有限与越界参数）。
    #[must_use]
    pub fn new(threshold: f32, ceiling: f32) -> Self {
        let clean_ceiling = sanitize_ceiling(ceiling);
        let clean_threshold = sanitize_threshold(threshold, clean_ceiling);
        Self {
            threshold: clean_threshold,
            ceiling: clean_ceiling,
            drive: 1.0,
        }
    }

    /// 设置输入前级驱动增益（钳制至 `[0.1, 16.0]`，非有限或非正值回退 `1.0`）。
    #[must_use]
    pub fn with_drive(mut self, drive: f32) -> Self {
        self.drive = sanitize_drive(drive);
        self
    }

    /// 返回生效的软限幅拐点阈值。
    #[must_use]
    pub const fn threshold(&self) -> f32 {
        self.threshold
    }

    /// 返回生效的软限幅线性天花板（严格 `<= 1.0`）。
    #[must_use]
    pub const fn ceiling(&self) -> f32 {
        self.ceiling
    }

    /// 返回生效的前级驱动增益。
    #[must_use]
    pub const fn drive(&self) -> f32 {
        self.drive
    }

    /// 对单个采样执行确定性软限幅，确保输出严格有限且落在 `[-ceiling, ceiling] ⊆ [-1.0, 1.0]`。
    #[must_use]
    pub fn process_sample(&self, sample: f32) -> f32 {
        if !sample.is_finite() {
            return 0.0;
        }
        let driven = sample * self.drive;
        if !driven.is_finite() {
            return sample.signum() * self.ceiling;
        }
        let abs_x = driven.abs();
        if abs_x <= self.threshold {
            return driven.clamp(-self.ceiling, self.ceiling);
        }
        let headroom = self.ceiling - self.threshold;
        if headroom <= 1e-6 {
            return driven.signum() * self.ceiling;
        }
        let excess = abs_x - self.threshold;
        let shaped = self.threshold + headroom * (excess / headroom).tanh();
        let out = driven.signum() * shaped;
        if out.is_finite() {
            out.clamp(-self.ceiling, self.ceiling)
        } else {
            driven.signum() * self.ceiling
        }
    }

    /// 原地对采样切片执行确定性软限幅处理。
    pub fn process_slice(&self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }
}

/// 纯 CPU 确定性一阶单极点低通滤波器（`y[n] = y[n-1] + alpha * (x[n] - y[n-1])`）。
///
/// 安全清洗负采样率、零采样率、非有限截止频率与非有限输入采样，保证零 panic 与稳定高频衰减。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OnePoleLowPass {
    cutoff_hz: f32,
    sample_rate_hz: f32,
    alpha: f32,
    z1: f32,
}

impl Default for OnePoleLowPass {
    fn default() -> Self {
        Self::new(DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, DEFAULT_DSP_SAMPLE_RATE_HZ)
    }
}

impl OnePoleLowPass {
    /// 按截止频率与采样率（Hz）构造单极点低通滤波器（自动清洗非有限与非正参数）。
    #[must_use]
    pub fn new(cutoff_hz: f32, sample_rate_hz: f32) -> Self {
        let clean_sr = sanitize_sample_rate(sample_rate_hz);
        let clean_cutoff = sanitize_cutoff_hz(cutoff_hz, clean_sr);
        let alpha = compute_one_pole_alpha(clean_cutoff, clean_sr);
        Self {
            cutoff_hz: clean_cutoff,
            sample_rate_hz: clean_sr,
            alpha,
            z1: 0.0,
        }
    }

    /// 检查给定截止频率或采样率是否包含畸形值（非有限、非正或越界）。
    #[must_use]
    pub fn has_malformed_params(cutoff_hz: f32, sample_rate_hz: f32) -> bool {
        !cutoff_hz.is_finite()
            || cutoff_hz <= 0.0
            || !sample_rate_hz.is_finite()
            || sample_rate_hz <= 0.0
    }

    /// 返回当前生效的截止频率（Hz）。
    #[must_use]
    pub const fn cutoff_hz(&self) -> f32 {
        self.cutoff_hz
    }

    /// 返回当前生效的采样率（Hz）。
    #[must_use]
    pub const fn sample_rate_hz(&self) -> f32 {
        self.sample_rate_hz
    }

    /// 返回当前平滑系数 `alpha ∈ [0.0, 1.0]`。
    #[must_use]
    pub const fn alpha(&self) -> f32 {
        self.alpha
    }

    /// 返回当前内部延迟寄存器状态 `z1`。
    #[must_use]
    pub const fn state(&self) -> f32 {
        self.z1
    }

    /// 动态更新截止频率（Hz），自动清洗非有限与越界值并重算滤波系数。
    pub fn set_cutoff_hz(&mut self, cutoff_hz: f32) {
        self.cutoff_hz = sanitize_cutoff_hz(cutoff_hz, self.sample_rate_hz);
        self.alpha = compute_one_pole_alpha(self.cutoff_hz, self.sample_rate_hz);
    }

    /// 动态更新采样率（Hz），自动清洗非有限与非正值并重算滤波系数。
    pub fn set_sample_rate_hz(&mut self, sample_rate_hz: f32) {
        self.sample_rate_hz = sanitize_sample_rate(sample_rate_hz);
        self.cutoff_hz = sanitize_cutoff_hz(self.cutoff_hz, self.sample_rate_hz);
        self.alpha = compute_one_pole_alpha(self.cutoff_hz, self.sample_rate_hz);
    }

    /// 清零滤波器历史状态（供清场或 PIE 复位调用）。
    pub fn reset(&mut self) {
        self.z1 = 0.0;
    }

    /// 处理单个采样并返回严格有限的滤波输出（非有限输入按 `0.0` 平滑衰减）。
    #[must_use]
    pub fn process_sample(&mut self, sample: f32) -> f32 {
        let clean = if sample.is_finite() { sample } else { 0.0 };
        let next = self.z1 + self.alpha * (clean - self.z1);
        if next.is_finite() {
            self.z1 = next;
            next
        } else {
            self.z1 = 0.0;
            0.0
        }
    }

    /// 原地对采样切片执行单极点低通滤波。
    pub fn process_slice(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }
}

fn sanitize_ceiling(ceiling: f32) -> f32 {
    if ceiling.is_finite() && ceiling > 0.0 {
        ceiling.clamp(0.001, 1.0)
    } else {
        DEFAULT_SOFT_LIMITER_CEILING
    }
}

fn sanitize_threshold(threshold: f32, clean_ceiling: f32) -> f32 {
    if threshold.is_finite() && threshold > 0.0 {
        threshold.clamp(0.0005, clean_ceiling)
    } else {
        (DEFAULT_SOFT_LIMITER_THRESHOLD * clean_ceiling).clamp(0.0005, clean_ceiling)
    }
}

fn sanitize_drive(drive: f32) -> f32 {
    if drive.is_finite() && drive > 0.0 {
        drive.clamp(0.1, 16.0)
    } else {
        1.0
    }
}

fn sanitize_sample_rate(sample_rate_hz: f32) -> f32 {
    if sample_rate_hz.is_finite() && sample_rate_hz > 0.0 {
        sample_rate_hz.clamp(MIN_DSP_SAMPLE_RATE_HZ, MAX_DSP_SAMPLE_RATE_HZ)
    } else {
        DEFAULT_DSP_SAMPLE_RATE_HZ
    }
}

fn sanitize_cutoff_hz(cutoff_hz: f32, clean_sample_rate_hz: f32) -> f32 {
    let nyquist_guard = (clean_sample_rate_hz * 0.45)
        .min(MAX_LPF_CUTOFF_HZ)
        .max(MIN_LPF_CUTOFF_HZ);
    if cutoff_hz.is_finite() && cutoff_hz > 0.0 {
        cutoff_hz.clamp(MIN_LPF_CUTOFF_HZ, nyquist_guard)
    } else {
        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ.min(nyquist_guard)
    }
}

fn compute_one_pole_alpha(cutoff_hz: f32, sample_rate_hz: f32) -> f32 {
    let omega = TAU * cutoff_hz / sample_rate_hz;
    if !omega.is_finite() || omega <= 0.0 {
        return 1.0;
    }
    (1.0 - (-omega).exp()).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use super::{DEFAULT_DSP_SAMPLE_RATE_HZ, OnePoleLowPass, SoftLimiter};

    #[test]
    fn soft_limiter_is_linear_below_threshold_and_bounded_on_overload() {
        let limiter = SoftLimiter::new(0.7, 1.0);
        assert!((limiter.process_sample(0.5) - 0.5).abs() < 1e-6);
        assert!((limiter.process_sample(-0.5) + 0.5).abs() < 1e-6);

        let loud = limiter.process_sample(64.0);
        assert!(loud.is_finite());
        assert!(loud > 0.7 && loud <= 1.0);

        let loud_neg = limiter.process_sample(-64.0);
        assert!(loud_neg.is_finite());
        assert!(loud_neg < -0.7 && loud_neg >= -1.0);

        assert_eq!(limiter.process_sample(f32::NAN), 0.0);
        assert_eq!(limiter.process_sample(f32::INFINITY), 0.0);
        assert_eq!(limiter.process_sample(f32::NEG_INFINITY), 0.0);
    }

    #[test]
    fn one_pole_lowpass_attenuates_high_frequencies_more_than_low_frequencies() {
        let sr = 48_000.0_f32;
        let mut lpf_low = OnePoleLowPass::new(800.0, sr);
        let mut lpf_high = OnePoleLowPass::new(800.0, sr);

        let mut peak_low = 0.0_f32;
        let mut peak_high = 0.0_f32;
        for i in 0..2_048 {
            let t = i as f32 / sr;
            let low_in = (TAU * 150.0 * t).sin();
            let high_in = (TAU * 8_000.0 * t).sin();
            let low_out = lpf_low.process_sample(low_in);
            let high_out = lpf_high.process_sample(high_in);
            if i >= 512 {
                peak_low = peak_low.max(low_out.abs());
                peak_high = peak_high.max(high_out.abs());
            }
        }
        assert!(peak_low > 0.85, "150 Hz should pass mostly unattenuated");
        assert!(peak_high < 0.2, "8 kHz should be strongly attenuated");
    }

    #[test]
    fn dsp_processors_sanitize_malformed_parameters_without_panicking() {
        let mut lpf = OnePoleLowPass::new(f32::NAN, -48_000.0);
        assert_eq!(lpf.sample_rate_hz(), DEFAULT_DSP_SAMPLE_RATE_HZ);
        assert!(lpf.cutoff_hz().is_finite() && lpf.cutoff_hz() > 0.0);
        assert!(lpf.process_sample(f32::NAN).is_finite());
        assert!(lpf.process_sample(f32::INFINITY).is_finite());

        let limiter = SoftLimiter::new(f32::NEG_INFINITY, f32::NAN).with_drive(-5.0);
        assert_eq!(limiter.ceiling(), 1.0);
        assert_eq!(limiter.drive(), 1.0);
        assert!(limiter.process_sample(10.0).abs() <= 1.0);
    }
}
