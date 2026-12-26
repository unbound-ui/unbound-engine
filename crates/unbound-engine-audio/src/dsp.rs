use std::f32::consts::TAU;

use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

pub const DEFAULT_SOFT_LIMITER_CEILING: f32 = 1.0;

pub const DEFAULT_SOFT_LIMITER_THRESHOLD: f32 = 0.7;

pub const MIN_DSP_SAMPLE_RATE_HZ: f32 = 8_000.0;

pub const MAX_DSP_SAMPLE_RATE_HZ: f32 = 192_000.0;

pub const DEFAULT_DSP_SAMPLE_RATE_HZ: f32 = 48_000.0;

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

    #[must_use]
    pub fn with_drive(mut self, drive: f32) -> Self {
        self.drive = sanitize_drive(drive);
        self
    }

    #[must_use]
    pub const fn threshold(&self) -> f32 {
        self.threshold
    }

    #[must_use]
    pub const fn ceiling(&self) -> f32 {
        self.ceiling
    }

    #[must_use]
    pub const fn drive(&self) -> f32 {
        self.drive
    }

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

    pub fn process_slice(&self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }
}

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

    #[must_use]
    pub fn has_malformed_params(cutoff_hz: f32, sample_rate_hz: f32) -> bool {
        !cutoff_hz.is_finite()
            || cutoff_hz <= 0.0
            || !sample_rate_hz.is_finite()
            || sample_rate_hz <= 0.0
    }

    #[must_use]
    pub const fn cutoff_hz(&self) -> f32 {
        self.cutoff_hz
    }

    #[must_use]
    pub const fn sample_rate_hz(&self) -> f32 {
        self.sample_rate_hz
    }

    #[must_use]
    pub const fn alpha(&self) -> f32 {
        self.alpha
    }

    #[must_use]
    pub const fn state(&self) -> f32 {
        self.z1
    }

    pub fn set_cutoff_hz(&mut self, cutoff_hz: f32) {
        self.cutoff_hz = sanitize_cutoff_hz(cutoff_hz, self.sample_rate_hz);
        self.alpha = compute_one_pole_alpha(self.cutoff_hz, self.sample_rate_hz);
    }

    pub fn set_sample_rate_hz(&mut self, sample_rate_hz: f32) {
        self.sample_rate_hz = sanitize_sample_rate(sample_rate_hz);
        self.cutoff_hz = sanitize_cutoff_hz(self.cutoff_hz, self.sample_rate_hz);
        self.alpha = compute_one_pole_alpha(self.cutoff_hz, self.sample_rate_hz);
    }

    pub fn reset(&mut self) {
        self.z1 = 0.0;
    }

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
    let nyquist_guard = (clean_sample_rate_hz * 0.45).clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ);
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
        assert!((-1.0..-0.7).contains(&loud_neg));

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
