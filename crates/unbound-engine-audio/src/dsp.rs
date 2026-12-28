use std::f32::consts::FRAC_1_SQRT_2;
use std::f32::consts::TAU;
use std::f64::consts::TAU as TAU_F64;

use unbound_engine_core::hash::canonical_f32_bits;

use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

pub const DEFAULT_SOFT_LIMITER_CEILING: f32 = 1.0;

pub const DEFAULT_SOFT_LIMITER_THRESHOLD: f32 = 0.7;

pub const MIN_DSP_SAMPLE_RATE_HZ: f32 = 8_000.0;

pub const MAX_DSP_SAMPLE_RATE_HZ: f32 = 192_000.0;

pub const DEFAULT_DSP_SAMPLE_RATE_HZ: f32 = 48_000.0;

pub const DEFAULT_BIQUAD_Q: f32 = FRAC_1_SQRT_2;

pub const MIN_BIQUAD_Q: f32 = 0.05;

pub const MAX_BIQUAD_Q: f32 = 24.0;

pub const MIN_BIQUAD_GAIN_DB: f32 = -36.0;

pub const MAX_BIQUAD_GAIN_DB: f32 = 36.0;

pub const MIN_BIQUAD_CUTOFF_HZ: f32 = 10.0;

pub const DEFAULT_BIQUAD_CUTOFF_HZ: f32 = 1_000.0;

pub const DEFAULT_DSP_CHAIN_CAPACITY: usize = 8;

pub const MAX_DSP_CHAIN_GAIN: f32 = 16.0;

const DENORMAL_FLUSH_THRESHOLD: f32 = 1e-20;
const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BiquadKind {
    LowPass,
    HighPass,
    BandPass,
    LowShelf,
    HighShelf,
    PeakingEq,
}

impl BiquadKind {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::LowPass => 1,
            Self::HighPass => 2,
            Self::BandPass => 3,
            Self::LowShelf => 4,
            Self::HighShelf => 5,
            Self::PeakingEq => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BiquadCoefficients {
    pub b0: f32,
    pub b1: f32,
    pub b2: f32,
    pub a1: f32,
    pub a2: f32,
}

impl BiquadCoefficients {
    pub const UNITY: Self = Self {
        b0: 1.0,
        b1: 0.0,
        b2: 0.0,
        a1: 0.0,
        a2: 0.0,
    };

    #[must_use]
    pub fn is_finite(self) -> bool {
        self.b0.is_finite()
            && self.b1.is_finite()
            && self.b2.is_finite()
            && self.a1.is_finite()
            && self.a2.is_finite()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BiquadFilter {
    kind: BiquadKind,
    cutoff_hz: f32,
    sample_rate_hz: f32,
    q: f32,
    gain_db: f32,
    coeffs: BiquadCoefficients,
    z1: f32,
    z2: f32,
}

impl Default for BiquadFilter {
    fn default() -> Self {
        Self::low_pass(
            DEFAULT_BIQUAD_CUTOFF_HZ,
            DEFAULT_DSP_SAMPLE_RATE_HZ,
            DEFAULT_BIQUAD_Q,
        )
    }
}

impl BiquadFilter {
    #[must_use]
    pub fn new(kind: BiquadKind, cutoff_hz: f32, sample_rate_hz: f32, q: f32) -> Self {
        Self::with_gain_db(kind, cutoff_hz, sample_rate_hz, q, 0.0)
    }

    #[must_use]
    pub fn with_gain_db(
        kind: BiquadKind,
        cutoff_hz: f32,
        sample_rate_hz: f32,
        q: f32,
        gain_db: f32,
    ) -> Self {
        let clean_sr = sanitize_sample_rate(sample_rate_hz);
        let clean_cutoff = sanitize_biquad_cutoff_hz(cutoff_hz, clean_sr);
        let clean_q = sanitize_biquad_q(q);
        let clean_gain_db = sanitize_biquad_gain_db(gain_db);
        let coeffs =
            compute_rbj_biquad_coefficients(kind, clean_cutoff, clean_sr, clean_q, clean_gain_db);
        Self {
            kind,
            cutoff_hz: clean_cutoff,
            sample_rate_hz: clean_sr,
            q: clean_q,
            gain_db: clean_gain_db,
            coeffs,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[must_use]
    pub fn low_pass(cutoff_hz: f32, sample_rate_hz: f32, q: f32) -> Self {
        Self::new(BiquadKind::LowPass, cutoff_hz, sample_rate_hz, q)
    }

    #[must_use]
    pub fn high_pass(cutoff_hz: f32, sample_rate_hz: f32, q: f32) -> Self {
        Self::new(BiquadKind::HighPass, cutoff_hz, sample_rate_hz, q)
    }

    #[must_use]
    pub fn band_pass(center_hz: f32, sample_rate_hz: f32, q: f32) -> Self {
        Self::new(BiquadKind::BandPass, center_hz, sample_rate_hz, q)
    }

    #[must_use]
    pub fn low_shelf(cutoff_hz: f32, sample_rate_hz: f32, q: f32, gain_db: f32) -> Self {
        Self::with_gain_db(BiquadKind::LowShelf, cutoff_hz, sample_rate_hz, q, gain_db)
    }

    #[must_use]
    pub fn high_shelf(cutoff_hz: f32, sample_rate_hz: f32, q: f32, gain_db: f32) -> Self {
        Self::with_gain_db(BiquadKind::HighShelf, cutoff_hz, sample_rate_hz, q, gain_db)
    }

    #[must_use]
    pub fn peaking_eq(center_hz: f32, sample_rate_hz: f32, q: f32, gain_db: f32) -> Self {
        Self::with_gain_db(BiquadKind::PeakingEq, center_hz, sample_rate_hz, q, gain_db)
    }

    #[must_use]
    pub const fn kind(&self) -> BiquadKind {
        self.kind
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
    pub const fn q(&self) -> f32 {
        self.q
    }

    #[must_use]
    pub const fn gain_db(&self) -> f32 {
        self.gain_db
    }

    #[must_use]
    pub const fn coefficients(&self) -> BiquadCoefficients {
        self.coeffs
    }

    #[must_use]
    pub const fn state(&self) -> (f32, f32) {
        (self.z1, self.z2)
    }

    pub fn set_kind(&mut self, kind: BiquadKind) {
        self.kind = kind;
        self.recompute_coefficients();
    }

    pub fn set_cutoff_hz(&mut self, cutoff_hz: f32) {
        self.cutoff_hz = sanitize_biquad_cutoff_hz(cutoff_hz, self.sample_rate_hz);
        self.recompute_coefficients();
    }

    pub fn set_sample_rate_hz(&mut self, sample_rate_hz: f32) {
        self.sample_rate_hz = sanitize_sample_rate(sample_rate_hz);
        self.cutoff_hz = sanitize_biquad_cutoff_hz(self.cutoff_hz, self.sample_rate_hz);
        self.recompute_coefficients();
    }

    pub fn set_q(&mut self, q: f32) {
        self.q = sanitize_biquad_q(q);
        self.recompute_coefficients();
    }

    pub fn set_gain_db(&mut self, gain_db: f32) {
        self.gain_db = sanitize_biquad_gain_db(gain_db);
        self.recompute_coefficients();
    }

    pub fn reconfigure(
        &mut self,
        kind: BiquadKind,
        cutoff_hz: f32,
        sample_rate_hz: f32,
        q: f32,
        gain_db: f32,
    ) {
        self.kind = kind;
        self.sample_rate_hz = sanitize_sample_rate(sample_rate_hz);
        self.cutoff_hz = sanitize_biquad_cutoff_hz(cutoff_hz, self.sample_rate_hz);
        self.q = sanitize_biquad_q(q);
        self.gain_db = sanitize_biquad_gain_db(gain_db);
        self.recompute_coefficients();
    }

    pub fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }

    #[must_use]
    pub fn process_sample(&mut self, sample: f32) -> f32 {
        let x = if sample.is_finite() { sample } else { 0.0 };
        let y = self.coeffs.b0 * x + self.z1;
        let next_z1 = self.coeffs.b1 * x - self.coeffs.a1 * y + self.z2;
        let next_z2 = self.coeffs.b2 * x - self.coeffs.a2 * y;
        if y.is_finite() && next_z1.is_finite() && next_z2.is_finite() {
            self.z1 = flush_denormal(next_z1);
            self.z2 = flush_denormal(next_z2);
            flush_denormal(y)
        } else {
            self.z1 = 0.0;
            self.z2 = 0.0;
            0.0
        }
    }

    pub fn process_block(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS_64;
        self.hash_into(&mut h);
        h
    }

    fn hash_into(&self, h: &mut u64) {
        fnv1a_update_u8(h, self.kind.tag());
        fnv1a_update_f32(h, self.cutoff_hz);
        fnv1a_update_f32(h, self.sample_rate_hz);
        fnv1a_update_f32(h, self.q);
        fnv1a_update_f32(h, self.gain_db);
        fnv1a_update_f32(h, self.coeffs.b0);
        fnv1a_update_f32(h, self.coeffs.b1);
        fnv1a_update_f32(h, self.coeffs.b2);
        fnv1a_update_f32(h, self.coeffs.a1);
        fnv1a_update_f32(h, self.coeffs.a2);
        fnv1a_update_f32(h, self.z1);
        fnv1a_update_f32(h, self.z2);
    }

    fn recompute_coefficients(&mut self) {
        self.coeffs = compute_rbj_biquad_coefficients(
            self.kind,
            self.cutoff_hz,
            self.sample_rate_hz,
            self.q,
            self.gain_db,
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DspStage {
    Biquad(BiquadFilter),
    Gain { linear: f32 },
    SoftLimiter(SoftLimiter),
}

impl DspStage {
    #[must_use]
    pub fn gain(linear: f32) -> Self {
        Self::Gain {
            linear: sanitize_chain_gain(linear),
        }
    }

    #[must_use]
    pub fn gain_db(gain_db: f32) -> Self {
        let clean_db = sanitize_biquad_gain_db(gain_db);
        let linear = 10.0_f32.powf(clean_db / 20.0);
        Self::gain(linear)
    }

    fn sanitize(self) -> Self {
        match self {
            Self::Biquad(filter) => Self::Biquad(filter),
            Self::Gain { linear } => Self::Gain {
                linear: sanitize_chain_gain(linear),
            },
            Self::SoftLimiter(limiter) => Self::SoftLimiter(limiter),
        }
    }

    fn reset(&mut self) {
        if let Self::Biquad(filter) = self {
            filter.reset();
        }
    }

    fn process_sample(&mut self, sample: f32) -> f32 {
        let clean = if sample.is_finite() { sample } else { 0.0 };
        match self {
            Self::Biquad(filter) => filter.process_sample(clean),
            Self::Gain { linear } => {
                let out = clean * *linear;
                if out.is_finite() {
                    flush_denormal(out)
                } else {
                    0.0
                }
            }
            Self::SoftLimiter(limiter) => limiter.process_sample(clean),
        }
    }

    fn hash_into(&self, h: &mut u64) {
        match self {
            Self::Biquad(filter) => {
                fnv1a_update_u8(h, 1);
                filter.hash_into(h);
            }
            Self::Gain { linear } => {
                fnv1a_update_u8(h, 2);
                fnv1a_update_f32(h, *linear);
            }
            Self::SoftLimiter(limiter) => {
                fnv1a_update_u8(h, 3);
                fnv1a_update_f32(h, limiter.threshold());
                fnv1a_update_f32(h, limiter.ceiling());
                fnv1a_update_f32(h, limiter.drive());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct DspStageSlot {
    stage: DspStage,
    bypassed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DspChain<const N: usize = DEFAULT_DSP_CHAIN_CAPACITY> {
    slots: [Option<DspStageSlot>; N],
    len: usize,
    bypassed: bool,
}

impl<const N: usize> Default for DspChain<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DspChain<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
            bypassed: false,
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len >= N
    }

    #[must_use]
    pub const fn is_bypassed(&self) -> bool {
        self.bypassed
    }

    pub fn set_bypassed(&mut self, bypassed: bool) {
        self.bypassed = bypassed;
    }

    pub fn push_stage(&mut self, stage: DspStage) -> Option<usize> {
        if self.len >= N {
            return None;
        }
        let idx = self.len;
        self.slots[idx] = Some(DspStageSlot {
            stage: stage.sanitize(),
            bypassed: false,
        });
        self.len += 1;
        Some(idx)
    }

    pub fn push_biquad(&mut self, filter: BiquadFilter) -> Option<usize> {
        self.push_stage(DspStage::Biquad(filter))
    }

    pub fn push_gain(&mut self, linear_gain: f32) -> Option<usize> {
        self.push_stage(DspStage::gain(linear_gain))
    }

    pub fn push_gain_db(&mut self, gain_db: f32) -> Option<usize> {
        self.push_stage(DspStage::gain_db(gain_db))
    }

    pub fn push_soft_limiter(&mut self, limiter: SoftLimiter) -> Option<usize> {
        self.push_stage(DspStage::SoftLimiter(limiter))
    }

    #[must_use]
    pub fn stage(&self, index: usize) -> Option<&DspStage> {
        if index < self.len {
            self.slots[index].as_ref().map(|slot| &slot.stage)
        } else {
            None
        }
    }

    pub fn stage_mut(&mut self, index: usize) -> Option<&mut DspStage> {
        if index < self.len {
            self.slots[index].as_mut().map(|slot| &mut slot.stage)
        } else {
            None
        }
    }

    #[must_use]
    pub fn is_stage_bypassed(&self, index: usize) -> Option<bool> {
        if index < self.len {
            self.slots[index].as_ref().map(|slot| slot.bypassed)
        } else {
            None
        }
    }

    pub fn set_stage_bypassed(&mut self, index: usize, bypassed: bool) -> bool {
        if index < self.len
            && let Some(slot) = self.slots[index].as_mut()
        {
            slot.bypassed = bypassed;
            return true;
        }
        false
    }

    pub fn clear(&mut self) {
        self.slots = [None; N];
        self.len = 0;
    }

    pub fn reset(&mut self) {
        for slot in self.slots.iter_mut().take(self.len).flatten() {
            slot.stage.reset();
        }
    }

    #[must_use]
    pub fn process_sample(&mut self, sample: f32) -> f32 {
        let mut current = if sample.is_finite() { sample } else { 0.0 };
        if self.bypassed {
            return current;
        }
        for slot in self.slots.iter_mut().take(self.len).flatten() {
            if !slot.bypassed {
                current = slot.stage.process_sample(current);
            }
        }
        if current.is_finite() { current } else { 0.0 }
    }

    pub fn process_block(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS_64;
        fnv1a_update_u64(&mut h, N as u64);
        fnv1a_update_u64(&mut h, self.len as u64);
        fnv1a_update_u8(&mut h, u8::from(self.bypassed));
        for slot in self.slots.iter().take(self.len).flatten() {
            fnv1a_update_u8(&mut h, u8::from(slot.bypassed));
            slot.stage.hash_into(&mut h);
        }
        h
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

fn sanitize_biquad_cutoff_hz(cutoff_hz: f32, clean_sample_rate_hz: f32) -> f32 {
    let nyquist_guard = (clean_sample_rate_hz * 0.45).max(MIN_BIQUAD_CUTOFF_HZ);
    if cutoff_hz.is_finite() && cutoff_hz > 0.0 {
        cutoff_hz.clamp(MIN_BIQUAD_CUTOFF_HZ, nyquist_guard)
    } else {
        DEFAULT_BIQUAD_CUTOFF_HZ.min(nyquist_guard)
    }
}

fn sanitize_biquad_q(q: f32) -> f32 {
    if q.is_finite() && q > 0.0 {
        q.clamp(MIN_BIQUAD_Q, MAX_BIQUAD_Q)
    } else {
        DEFAULT_BIQUAD_Q
    }
}

fn sanitize_biquad_gain_db(gain_db: f32) -> f32 {
    if gain_db.is_finite() {
        gain_db.clamp(MIN_BIQUAD_GAIN_DB, MAX_BIQUAD_GAIN_DB)
    } else {
        0.0
    }
}

fn sanitize_chain_gain(linear: f32) -> f32 {
    if linear.is_finite() && linear >= 0.0 {
        linear.clamp(0.0, MAX_DSP_CHAIN_GAIN)
    } else {
        1.0
    }
}

fn flush_denormal(value: f32) -> f32 {
    if value.abs() < DENORMAL_FLUSH_THRESHOLD {
        0.0
    } else {
        value
    }
}

fn compute_one_pole_alpha(cutoff_hz: f32, sample_rate_hz: f32) -> f32 {
    let omega = TAU * cutoff_hz / sample_rate_hz;
    if !omega.is_finite() || omega <= 0.0 {
        return 1.0;
    }
    (1.0 - (-omega).exp()).clamp(0.0, 1.0)
}

fn compute_rbj_biquad_coefficients(
    kind: BiquadKind,
    cutoff_hz: f32,
    sample_rate_hz: f32,
    q: f32,
    gain_db: f32,
) -> BiquadCoefficients {
    let w0 = TAU_F64 * f64::from(cutoff_hz) / f64::from(sample_rate_hz);
    if !w0.is_finite() || w0 <= 0.0 {
        return BiquadCoefficients::UNITY;
    }
    let cos_w0 = w0.cos();
    let sin_w0 = w0.sin();
    let alpha = sin_w0 / (2.0 * f64::from(q));
    let a_amp = 10.0_f64.powf(f64::from(gain_db) / 40.0);
    let two_sqrt_a_alpha = 2.0 * a_amp.sqrt() * alpha;

    let (b0, b1, b2, a0, a1, a2) = match kind {
        BiquadKind::LowPass => (
            (1.0 - cos_w0) * 0.5,
            1.0 - cos_w0,
            (1.0 - cos_w0) * 0.5,
            1.0 + alpha,
            -2.0 * cos_w0,
            1.0 - alpha,
        ),
        BiquadKind::HighPass => (
            (1.0 + cos_w0) * 0.5,
            -(1.0 + cos_w0),
            (1.0 + cos_w0) * 0.5,
            1.0 + alpha,
            -2.0 * cos_w0,
            1.0 - alpha,
        ),
        BiquadKind::BandPass => (alpha, 0.0, -alpha, 1.0 + alpha, -2.0 * cos_w0, 1.0 - alpha),
        BiquadKind::PeakingEq => (
            1.0 + alpha * a_amp,
            -2.0 * cos_w0,
            1.0 - alpha * a_amp,
            1.0 + alpha / a_amp,
            -2.0 * cos_w0,
            1.0 - alpha / a_amp,
        ),
        BiquadKind::LowShelf => (
            a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cos_w0 + two_sqrt_a_alpha),
            2.0 * a_amp * ((a_amp - 1.0) - (a_amp + 1.0) * cos_w0),
            a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cos_w0 - two_sqrt_a_alpha),
            (a_amp + 1.0) + (a_amp - 1.0) * cos_w0 + two_sqrt_a_alpha,
            -2.0 * ((a_amp - 1.0) + (a_amp + 1.0) * cos_w0),
            (a_amp + 1.0) + (a_amp - 1.0) * cos_w0 - two_sqrt_a_alpha,
        ),
        BiquadKind::HighShelf => (
            a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cos_w0 + two_sqrt_a_alpha),
            -2.0 * a_amp * ((a_amp - 1.0) + (a_amp + 1.0) * cos_w0),
            a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cos_w0 - two_sqrt_a_alpha),
            (a_amp + 1.0) - (a_amp - 1.0) * cos_w0 + two_sqrt_a_alpha,
            2.0 * ((a_amp - 1.0) - (a_amp + 1.0) * cos_w0),
            (a_amp + 1.0) - (a_amp - 1.0) * cos_w0 - two_sqrt_a_alpha,
        ),
    };

    if !a0.is_finite() || a0.abs() <= 1e-12 {
        return BiquadCoefficients::UNITY;
    }

    let inv_a0 = 1.0 / a0;
    let coeffs = BiquadCoefficients {
        b0: (b0 * inv_a0) as f32,
        b1: (b1 * inv_a0) as f32,
        b2: (b2 * inv_a0) as f32,
        a1: (a1 * inv_a0) as f32,
        a2: (a2 * inv_a0) as f32,
    };
    if coeffs.is_finite() {
        coeffs
    } else {
        BiquadCoefficients::UNITY
    }
}

fn fnv1a_update_u8(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(FNV_PRIME_64);
}

fn fnv1a_update_u64(hash: &mut u64, value: u64) {
    for byte in value.to_le_bytes() {
        fnv1a_update_u8(hash, byte);
    }
}

fn fnv1a_update_f32(hash: &mut u64, value: f32) {
    for byte in canonical_f32_bits(value).to_le_bytes() {
        fnv1a_update_u8(hash, byte);
    }
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use super::{
        BiquadFilter, BiquadKind, DEFAULT_BIQUAD_Q, DEFAULT_DSP_SAMPLE_RATE_HZ, DspChain,
        OnePoleLowPass, SoftLimiter,
    };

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

    #[test]
    fn biquad_reset_and_shelf_peaking_zero_db_unity_passthrough() {
        let sr = DEFAULT_DSP_SAMPLE_RATE_HZ;
        for kind in [
            BiquadKind::LowShelf,
            BiquadKind::HighShelf,
            BiquadKind::PeakingEq,
        ] {
            let mut filter = BiquadFilter::with_gain_db(kind, 1_000.0, sr, DEFAULT_BIQUAD_Q, 0.0);
            for i in 0..256 {
                let x = (TAU * 1_000.0 * (i as f32 / sr)).sin();
                let y = filter.process_sample(x);
                assert!((y - x).abs() < 1e-5, "{kind:?} at 0 dB must be unity");
            }
            filter.reset();
            assert_eq!(filter.state(), (0.0, 0.0));
        }
    }

    #[test]
    fn dsp_chain_respects_fixed_capacity_and_reset_hash() {
        let mut chain = DspChain::<2>::new();
        assert!(chain.is_empty());
        assert_eq!(chain.capacity(), 2);

        let initial_hash = chain.state_hash();
        assert_eq!(
            chain.push_biquad(BiquadFilter::low_pass(1_200.0, 48_000.0, DEFAULT_BIQUAD_Q)),
            Some(0)
        );
        assert_eq!(chain.push_soft_limiter(SoftLimiter::default()), Some(1));
        assert!(chain.is_full());
        assert_eq!(chain.push_gain(0.5), None);

        let configured_hash = chain.state_hash();
        assert_ne!(configured_hash, initial_hash);

        let mut buf = [0.5_f32; 64];
        chain.process_block(&mut buf);
        assert_ne!(chain.state_hash(), configured_hash);

        chain.reset();
        assert_eq!(chain.state_hash(), configured_hash);
    }
}
