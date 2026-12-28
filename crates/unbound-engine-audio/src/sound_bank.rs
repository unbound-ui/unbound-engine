//! Deterministic headless sound container bank and beat-quantized trigger scheduler.
//!
//! Pure-Rust, `BTreeMap`-backed, `--no-default-features` compatible module providing:
//! - Four deterministic sound container types: [`RandomContainer`], [`SequenceContainer`],
//!   [`SwitchContainer`], and [`BlendContainer`], managed via [`SoundBank`].
//! - Fixed-clock beat/subdivision/bar quantized trigger scheduling via
//!   [`BeatQuantizedScheduler`], dequeuing strictly in `(trigger_tick, sequence_id)` total order.

use std::collections::{BTreeMap, VecDeque};

use unbound_engine_core::hash::canonical_f32_bits;

use crate::music::TimeSignature;

pub const DEFAULT_SOUND_BANK_SEED: u64 = 0x517c_c1b7_2722_0a95;
pub const DEFAULT_QUANTIZER_TICK_RATE_HZ: u32 = 48_000;
pub const MAX_QUANTIZER_TICK_RATE_HZ: u32 = 384_000;
pub const DEFAULT_QUANTIZER_BPM: f32 = 120.0;
pub const MIN_QUANTIZER_BPM: f32 = 20.0;
pub const MAX_QUANTIZER_BPM: f32 = 400.0;
pub const DEFAULT_QUANTIZER_SUBDIVISIONS: u8 = 4;
pub const MAX_QUANTIZER_SUBDIVISIONS: u8 = 32;
pub const DEFAULT_MAX_QUANTIZED_QUEUE: usize = 256;
pub const MIN_SOUND_PITCH_RATIO: f32 = 0.25;
pub const MAX_SOUND_PITCH_RATIO: f32 = 4.0;
pub const MAX_SOUND_GAIN: f32 = 4.0;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a_update_bytes(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV1A_PRIME);
    }
}

fn fnv1a_update_u8(hash: &mut u64, value: u8) {
    fnv1a_update_bytes(hash, &[value]);
}

fn fnv1a_update_u32(hash: &mut u64, value: u32) {
    fnv1a_update_bytes(hash, &value.to_le_bytes());
}

fn fnv1a_update_u64(hash: &mut u64, value: u64) {
    fnv1a_update_bytes(hash, &value.to_le_bytes());
}

fn fnv1a_update_f32(hash: &mut u64, value: f32) {
    fnv1a_update_u32(hash, canonical_f32_bits(value));
}

fn fnv1a_update_str(hash: &mut u64, text: &str) {
    fnv1a_update_u64(hash, text.len() as u64);
    fnv1a_update_bytes(hash, text.as_bytes());
}

#[must_use]
fn sanitize_gain(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, MAX_SOUND_GAIN)
    } else {
        1.0
    }
}

#[must_use]
fn sanitize_pitch_ratio(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value.clamp(MIN_SOUND_PITCH_RATIO, MAX_SOUND_PITCH_RATIO)
    } else {
        1.0
    }
}

#[must_use]
fn sanitize_weight(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

#[must_use]
fn sanitize_bpm(bpm: f32) -> f32 {
    if bpm.is_finite() && bpm > 0.0 {
        bpm.clamp(MIN_QUANTIZER_BPM, MAX_QUANTIZER_BPM)
    } else {
        DEFAULT_QUANTIZER_BPM
    }
}

#[must_use]
fn sanitize_tick_rate_hz(tick_rate_hz: u32) -> u32 {
    if tick_rate_hz == 0 {
        DEFAULT_QUANTIZER_TICK_RATE_HZ
    } else {
        tick_rate_hz.min(MAX_QUANTIZER_TICK_RATE_HZ)
    }
}

#[must_use]
fn sanitize_subdivisions(subdivisions_per_beat: u8) -> u8 {
    if subdivisions_per_beat == 0 {
        1
    } else {
        subdivisions_per_beat.min(MAX_QUANTIZER_SUBDIVISIONS)
    }
}

/// Deterministic SplitMix64 PRNG for bit-identical cross-platform sound variation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeterministicPrng {
    state: u64,
}

impl DeterministicPrng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a deterministic value uniformly distributed in `[0.0, 1.0)`.
    pub fn next_unit_f64(&mut self) -> f64 {
        // Use top 53 bits for exact IEEE-754 f64 mantissa precision.
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

/// A playable sound entry inside a sound container.
#[derive(Debug, Clone, PartialEq)]
pub struct SoundEntry {
    pub clip_id: String,
    pub weight: f32,
    pub gain: f32,
    pub pitch_ratio: f32,
}

impl SoundEntry {
    #[must_use]
    pub fn new(clip_id: impl Into<String>) -> Self {
        Self {
            clip_id: clip_id.into(),
            weight: 1.0,
            gain: 1.0,
            pitch_ratio: 1.0,
        }
    }

    #[must_use]
    pub fn with_weight(mut self, weight: f32) -> Self {
        self.weight = weight;
        self
    }

    #[must_use]
    pub fn with_gain(mut self, gain: f32) -> Self {
        self.gain = gain;
        self
    }

    #[must_use]
    pub fn with_pitch_ratio(mut self, pitch_ratio: f32) -> Self {
        self.pitch_ratio = pitch_ratio;
        self
    }

    #[must_use]
    fn to_resolved_layer(&self, layer_weight: f32) -> ResolvedSoundLayer {
        let clean_weight = if layer_weight.is_finite() {
            layer_weight.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let clean_gain = sanitize_gain(self.gain);
        let effective_gain = clean_gain * clean_weight;
        ResolvedSoundLayer {
            clip_id: self.clip_id.clone(),
            weight: clean_weight,
            gain: if effective_gain.is_finite() {
                effective_gain.clamp(0.0, MAX_SOUND_GAIN)
            } else {
                0.0
            },
            pitch_ratio: sanitize_pitch_ratio(self.pitch_ratio),
        }
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_str(hash, &self.clip_id);
        fnv1a_update_f32(hash, self.weight);
        fnv1a_update_f32(hash, self.gain);
        fnv1a_update_f32(hash, self.pitch_ratio);
    }
}

/// Evaluation parameters passed when resolving a container.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SoundEvalContext {
    pub switches: BTreeMap<String, String>,
    pub params: BTreeMap<String, f32>,
}

impl SoundEvalContext {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_switch(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.switches.insert(key.into(), value.into());
        self
    }

    #[must_use]
    pub fn with_param(mut self, key: impl Into<String>, value: f32) -> Self {
        self.params.insert(key.into(), value);
        self
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u64(hash, self.switches.len() as u64);
        for (k, v) in &self.switches {
            fnv1a_update_str(hash, k);
            fnv1a_update_str(hash, v);
        }
        fnv1a_update_u64(hash, self.params.len() as u64);
        for (k, &v) in &self.params {
            fnv1a_update_str(hash, k);
            fnv1a_update_f32(hash, v);
        }
    }
}

/// A single resolved audio layer emitted when triggering a container.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSoundLayer {
    pub clip_id: String,
    pub weight: f32,
    pub gain: f32,
    pub pitch_ratio: f32,
}

impl ResolvedSoundLayer {
    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_str(hash, &self.clip_id);
        fnv1a_update_f32(hash, self.weight);
        fnv1a_update_f32(hash, self.gain);
        fnv1a_update_f32(hash, self.pitch_ratio);
    }
}

/// Resolved output from triggering a [`SoundContainer`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSound {
    pub container_id: String,
    pub layers: Vec<ResolvedSoundLayer>,
}

impl ResolvedSound {
    #[must_use]
    pub fn primary(&self) -> Option<&ResolvedSoundLayer> {
        self.layers.first()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_str(&mut hash, &self.container_id);
        fnv1a_update_u64(&mut hash, self.layers.len() as u64);
        for layer in &self.layers {
            layer.hash_into(&mut hash);
        }
        hash
    }
}

/// Weighted random sound container with deterministic PRNG and anti-repeat shuffle history.
#[derive(Debug, Clone, PartialEq)]
pub struct RandomContainer {
    entries: Vec<SoundEntry>,
    initial_seed: u64,
    prng: DeterministicPrng,
    no_repeat_history: usize,
    recent_indices: VecDeque<usize>,
}

impl RandomContainer {
    #[must_use]
    pub fn new(entries: Vec<SoundEntry>, seed: u64, no_repeat_history: usize) -> Self {
        Self {
            entries,
            initial_seed: seed,
            prng: DeterministicPrng::new(seed),
            no_repeat_history,
            recent_indices: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn entries(&self) -> &[SoundEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn initial_seed(&self) -> u64 {
        self.initial_seed
    }

    #[must_use]
    pub const fn no_repeat_history(&self) -> usize {
        self.no_repeat_history
    }

    #[must_use]
    pub fn recent_indices(&self) -> &VecDeque<usize> {
        &self.recent_indices
    }

    pub fn reset(&mut self) {
        self.prng = DeterministicPrng::new(self.initial_seed);
        self.recent_indices.clear();
    }

    /// Deterministically selects the next weighted entry, respecting `no_repeat_history`.
    ///
    /// - Returns `None` if the container is empty.
    /// - Entries with non-finite or `<= 0.0` weights are excluded whenever at least one
    ///   entry has a positive finite weight. If all entries have invalid/zero weights,
    ///   falls back safely to uniform weighting across all entries.
    pub fn select_next(&mut self) -> Option<ResolvedSoundLayer> {
        if self.entries.is_empty() {
            return None;
        }

        let mut positive_pool: Vec<(usize, f64)> = Vec::with_capacity(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            let w = sanitize_weight(entry.weight);
            if w > 0.0 {
                positive_pool.push((idx, f64::from(w)));
            }
        }

        // Safe degradation: if every entry has 0 / negative / NaN / Inf weight, treat as uniform.
        if positive_pool.is_empty() {
            for idx in 0..self.entries.len() {
                positive_pool.push((idx, 1.0));
            }
        }

        // Effective anti-repeat window cannot exceed eligible_count - 1; otherwise no entry could play.
        let effective_window = self
            .no_repeat_history
            .min(positive_pool.len().saturating_sub(1));

        let skip_start = self.recent_indices.len().saturating_sub(effective_window);
        let candidates: Vec<(usize, f64)> = if effective_window == 0 {
            positive_pool
        } else {
            let filtered: Vec<(usize, f64)> = positive_pool
                .iter()
                .copied()
                .filter(|&(idx, _)| {
                    !self
                        .recent_indices
                        .iter()
                        .skip(skip_start)
                        .any(|&r| r == idx)
                })
                .collect();
            if filtered.is_empty() {
                positive_pool
            } else {
                filtered
            }
        };

        let chosen_idx = if candidates.len() == 1 {
            // Advance PRNG once anyway to keep sequence progression consistent if desired,
            // or pick directly; advancing once keeps stream deterministic per draw.
            let _ = self.prng.next_u64();
            candidates[0].0
        } else {
            let total_weight: f64 = candidates.iter().map(|&(_, w)| w).sum();
            let draw = self.prng.next_unit_f64() * total_weight;
            let mut acc = 0.0;
            let mut selected = candidates[candidates.len() - 1].0;
            for &(idx, weight) in &candidates {
                acc += weight;
                if draw < acc {
                    selected = idx;
                    break;
                }
            }
            selected
        };

        if self.no_repeat_history > 0 {
            self.recent_indices.push_back(chosen_idx);
            while self.recent_indices.len() > self.no_repeat_history {
                let _ = self.recent_indices.pop_front();
            }
        }

        Some(self.entries[chosen_idx].to_resolved_layer(1.0))
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u8(hash, 1);
        fnv1a_update_u64(hash, self.initial_seed);
        fnv1a_update_u64(hash, self.prng.state());
        fnv1a_update_u64(hash, self.no_repeat_history as u64);
        fnv1a_update_u64(hash, self.recent_indices.len() as u64);
        for &idx in &self.recent_indices {
            fnv1a_update_u64(hash, idx as u64);
        }
        fnv1a_update_u64(hash, self.entries.len() as u64);
        for entry in &self.entries {
            entry.hash_into(hash);
        }
    }
}

/// Traversal mode for [`SequenceContainer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SequenceMode {
    Loop,
    PingPong,
}

impl SequenceMode {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::Loop => 0,
            Self::PingPong => 1,
        }
    }
}

/// Ordered sequence container supporting looping and ping-pong playback.
#[derive(Debug, Clone, PartialEq)]
pub struct SequenceContainer {
    entries: Vec<SoundEntry>,
    mode: SequenceMode,
    cursor: usize,
    forward: bool,
}

impl SequenceContainer {
    #[must_use]
    pub fn new(entries: Vec<SoundEntry>, mode: SequenceMode) -> Self {
        Self {
            entries,
            mode,
            cursor: 0,
            forward: true,
        }
    }

    #[must_use]
    pub fn entries(&self) -> &[SoundEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn mode(&self) -> SequenceMode {
        self.mode
    }

    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn reset(&mut self) {
        self.cursor = 0;
        self.forward = true;
    }

    pub fn select_next(&mut self) -> Option<ResolvedSoundLayer> {
        let len = self.entries.len();
        if len == 0 {
            return None;
        }
        let current = self.cursor.min(len - 1);
        let layer = self.entries[current].to_resolved_layer(1.0);

        if len == 1 {
            self.cursor = 0;
            self.forward = true;
            return Some(layer);
        }

        match self.mode {
            SequenceMode::Loop => {
                self.cursor = (current + 1) % len;
            }
            SequenceMode::PingPong => {
                if self.forward {
                    if current + 1 < len {
                        self.cursor = current + 1;
                    } else {
                        self.forward = false;
                        self.cursor = current.saturating_sub(1);
                    }
                } else if current > 0 {
                    self.cursor = current - 1;
                } else {
                    self.forward = true;
                    self.cursor = 1;
                }
            }
        }

        Some(layer)
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u8(hash, 2);
        fnv1a_update_u8(hash, self.mode.as_u8());
        fnv1a_update_u64(hash, self.cursor as u64);
        fnv1a_update_u8(hash, u8::from(self.forward));
        fnv1a_update_u64(hash, self.entries.len() as u64);
        for entry in &self.entries {
            entry.hash_into(hash);
        }
    }
}

/// State-keyed deterministic branch selector with optional fallback entry.
#[derive(Debug, Clone, PartialEq)]
pub struct SwitchContainer {
    state_key: String,
    branches: BTreeMap<String, SoundEntry>,
    default_entry: Option<SoundEntry>,
    active_state: Option<String>,
}

impl SwitchContainer {
    #[must_use]
    pub fn new(
        state_key: impl Into<String>,
        branches: BTreeMap<String, SoundEntry>,
        default_entry: Option<SoundEntry>,
    ) -> Self {
        Self {
            state_key: state_key.into(),
            branches,
            default_entry,
            active_state: None,
        }
    }

    #[must_use]
    pub fn state_key(&self) -> &str {
        &self.state_key
    }

    #[must_use]
    pub const fn branches(&self) -> &BTreeMap<String, SoundEntry> {
        &self.branches
    }

    #[must_use]
    pub fn active_state(&self) -> Option<&str> {
        self.active_state.as_deref()
    }

    pub fn set_active_state(&mut self, state: Option<String>) {
        self.active_state = state;
    }

    pub fn reset(&mut self) {
        self.active_state = None;
    }

    #[must_use]
    pub fn resolve(&self, ctx: &SoundEvalContext) -> Option<ResolvedSoundLayer> {
        let state = ctx
            .switches
            .get(&self.state_key)
            .map(String::as_str)
            .or(self.active_state.as_deref());

        let entry = state
            .and_then(|key| self.branches.get(key))
            .or(self.default_entry.as_ref())?;

        Some(entry.to_resolved_layer(1.0))
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u8(hash, 3);
        fnv1a_update_str(hash, &self.state_key);
        fnv1a_update_u64(hash, self.branches.len() as u64);
        for (key, entry) in &self.branches {
            fnv1a_update_str(hash, key);
            entry.hash_into(hash);
        }
        match &self.default_entry {
            Some(entry) => {
                fnv1a_update_u8(hash, 1);
                entry.hash_into(hash);
            }
            None => fnv1a_update_u8(hash, 0),
        }
        match &self.active_state {
            Some(state) => {
                fnv1a_update_u8(hash, 1);
                fnv1a_update_str(hash, state);
            }
            None => fnv1a_update_u8(hash, 0),
        }
    }
}

/// Interpolation curve used by [`BlendContainer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlendCurve {
    Linear,
    SmoothStep,
}

impl BlendCurve {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::Linear => 0,
            Self::SmoothStep => 1,
        }
    }

    #[must_use]
    fn shape(self, t: f32) -> f32 {
        let clamped = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        match self {
            Self::Linear => clamped,
            Self::SmoothStep => clamped * clamped * (3.0 - 2.0 * clamped),
        }
    }
}

/// A single parametric layer inside a [`BlendContainer`].
#[derive(Debug, Clone, PartialEq)]
pub struct BlendLayer {
    pub clip_id: String,
    pub min_value: f32,
    pub peak_value: f32,
    pub max_value: f32,
    pub gain: f32,
    pub pitch_ratio: f32,
}

impl BlendLayer {
    #[must_use]
    pub fn new(
        clip_id: impl Into<String>,
        min_value: f32,
        peak_value: f32,
        max_value: f32,
    ) -> Self {
        Self {
            clip_id: clip_id.into(),
            min_value,
            peak_value,
            max_value,
            gain: 1.0,
            pitch_ratio: 1.0,
        }
    }

    #[must_use]
    pub fn with_gain(mut self, gain: f32) -> Self {
        self.gain = gain;
        self
    }

    #[must_use]
    pub fn with_pitch_ratio(mut self, pitch_ratio: f32) -> Self {
        self.pitch_ratio = pitch_ratio;
        self
    }

    #[must_use]
    fn evaluate_weight(&self, param: f32, curve: BlendCurve) -> f32 {
        if !param.is_finite()
            || !self.min_value.is_finite()
            || !self.peak_value.is_finite()
            || !self.max_value.is_finite()
        {
            return 0.0;
        }

        let (min_v, max_v) = if self.min_value <= self.max_value {
            (self.min_value, self.max_value)
        } else {
            (self.max_value, self.min_value)
        };
        let peak_v = self.peak_value.clamp(min_v, max_v);

        if param < min_v || param > max_v {
            return 0.0;
        }

        if (max_v - min_v).abs() <= f32::EPSILON {
            return if (param - peak_v).abs() <= f32::EPSILON {
                1.0
            } else {
                0.0
            };
        }

        let raw_t = if param <= peak_v {
            let span = peak_v - min_v;
            if span <= f32::EPSILON {
                1.0
            } else {
                (param - min_v) / span
            }
        } else {
            let span = max_v - peak_v;
            if span <= f32::EPSILON {
                1.0
            } else {
                (max_v - param) / span
            }
        };

        curve.shape(raw_t)
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_str(hash, &self.clip_id);
        fnv1a_update_f32(hash, self.min_value);
        fnv1a_update_f32(hash, self.peak_value);
        fnv1a_update_f32(hash, self.max_value);
        fnv1a_update_f32(hash, self.gain);
        fnv1a_update_f32(hash, self.pitch_ratio);
    }
}

/// Parametric multi-layer blend container with NaN/Inf safe degradation.
#[derive(Debug, Clone, PartialEq)]
pub struct BlendContainer {
    param_name: String,
    default_param: f32,
    curve: BlendCurve,
    normalize_weights: bool,
    layers: Vec<BlendLayer>,
}

impl BlendContainer {
    #[must_use]
    pub fn new(param_name: impl Into<String>, layers: Vec<BlendLayer>) -> Self {
        Self {
            param_name: param_name.into(),
            default_param: 0.0,
            curve: BlendCurve::SmoothStep,
            normalize_weights: true,
            layers,
        }
    }

    #[must_use]
    pub fn with_default_param(mut self, default_param: f32) -> Self {
        self.default_param = if default_param.is_finite() {
            default_param
        } else {
            0.0
        };
        self
    }

    #[must_use]
    pub const fn with_curve(mut self, curve: BlendCurve) -> Self {
        self.curve = curve;
        self
    }

    #[must_use]
    pub const fn with_normalize_weights(mut self, normalize: bool) -> Self {
        self.normalize_weights = normalize;
        self
    }

    #[must_use]
    pub fn param_name(&self) -> &str {
        &self.param_name
    }

    #[must_use]
    pub fn layers(&self) -> &[BlendLayer] {
        &self.layers
    }

    /// Evaluates active layer weights for the given scalar parameter.
    ///
    /// Non-finite (`NaN`/`Inf`) parameters safely degrade to `default_param` (or `0.0`).
    #[must_use]
    pub fn resolve(&self, ctx: &SoundEvalContext) -> Vec<ResolvedSoundLayer> {
        if self.layers.is_empty() {
            return Vec::new();
        }

        let fallback = if self.default_param.is_finite() {
            self.default_param
        } else {
            0.0
        };
        let param = ctx
            .params
            .get(&self.param_name)
            .copied()
            .filter(|v| v.is_finite())
            .unwrap_or(fallback);

        let mut evaluated: Vec<(&BlendLayer, f32)> = Vec::with_capacity(self.layers.len());
        let mut total_weight = 0.0f64;

        for layer in &self.layers {
            let weight = layer.evaluate_weight(param, self.curve);
            if weight.is_finite() && weight > 0.0 {
                total_weight += f64::from(weight);
                evaluated.push((layer, weight));
            }
        }

        if evaluated.is_empty() || total_weight <= 0.0 || !total_weight.is_finite() {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(evaluated.len());
        for (layer, raw_weight) in evaluated {
            let weight = if self.normalize_weights {
                ((f64::from(raw_weight) / total_weight) as f32).clamp(0.0, 1.0)
            } else {
                raw_weight.clamp(0.0, 1.0)
            };
            let clean_gain = sanitize_gain(layer.gain);
            let effective_gain = clean_gain * weight;
            out.push(ResolvedSoundLayer {
                clip_id: layer.clip_id.clone(),
                weight,
                gain: if effective_gain.is_finite() {
                    effective_gain.clamp(0.0, MAX_SOUND_GAIN)
                } else {
                    0.0
                },
                pitch_ratio: sanitize_pitch_ratio(layer.pitch_ratio),
            });
        }
        out
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u8(hash, 4);
        fnv1a_update_str(hash, &self.param_name);
        fnv1a_update_f32(hash, self.default_param);
        fnv1a_update_u8(hash, self.curve.as_u8());
        fnv1a_update_u8(hash, u8::from(self.normalize_weights));
        fnv1a_update_u64(hash, self.layers.len() as u64);
        for layer in &self.layers {
            layer.hash_into(hash);
        }
    }
}

/// Polymorphic deterministic sound container.
#[derive(Debug, Clone, PartialEq)]
pub enum SoundContainer {
    Random(RandomContainer),
    Sequence(SequenceContainer),
    Switch(SwitchContainer),
    Blend(BlendContainer),
}

impl SoundContainer {
    pub fn reset(&mut self) {
        match self {
            Self::Random(c) => c.reset(),
            Self::Sequence(c) => c.reset(),
            Self::Switch(c) => c.reset(),
            Self::Blend(_) => {}
        }
    }

    pub fn resolve(&mut self, container_id: &str, ctx: &SoundEvalContext) -> Option<ResolvedSound> {
        let layers = match self {
            Self::Random(c) => c.select_next().into_iter().collect(),
            Self::Sequence(c) => c.select_next().into_iter().collect(),
            Self::Switch(c) => c.resolve(ctx).into_iter().collect(),
            Self::Blend(c) => c.resolve(ctx),
        };
        if layers.is_empty() {
            None
        } else {
            Some(ResolvedSound {
                container_id: container_id.to_owned(),
                layers,
            })
        }
    }

    fn hash_into(&self, hash: &mut u64) {
        match self {
            Self::Random(c) => c.hash_into(hash),
            Self::Sequence(c) => c.hash_into(hash),
            Self::Switch(c) => c.hash_into(hash),
            Self::Blend(c) => c.hash_into(hash),
        }
    }
}

/// Deterministic `BTreeMap`-backed registry of named sound containers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SoundBank {
    containers: BTreeMap<String, SoundContainer>,
}

impl SoundBank {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            containers: BTreeMap::new(),
        }
    }

    pub fn insert(
        &mut self,
        container_id: impl Into<String>,
        container: SoundContainer,
    ) -> Option<SoundContainer> {
        self.containers.insert(container_id.into(), container)
    }

    pub fn remove(&mut self, container_id: &str) -> Option<SoundContainer> {
        self.containers.remove(container_id)
    }

    #[must_use]
    pub fn get(&self, container_id: &str) -> Option<&SoundContainer> {
        self.containers.get(container_id)
    }

    pub fn get_mut(&mut self, container_id: &str) -> Option<&mut SoundContainer> {
        self.containers.get_mut(container_id)
    }

    #[must_use]
    pub fn contains(&self, container_id: &str) -> bool {
        self.containers.contains_key(container_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.containers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.containers.is_empty()
    }

    pub fn resolve(&mut self, container_id: &str, ctx: &SoundEvalContext) -> Option<ResolvedSound> {
        self.containers
            .get_mut(container_id)
            .and_then(|container| container.resolve(container_id, ctx))
    }

    pub fn reset_all(&mut self) {
        for container in self.containers.values_mut() {
            container.reset();
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_u64(&mut hash, self.containers.len() as u64);
        for (id, container) in &self.containers {
            fnv1a_update_str(&mut hash, id);
            container.hash_into(&mut hash);
        }
        hash
    }
}

/// Musical quantization mode for scheduling triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuantizeMode {
    Immediate,
    NextSubdivision,
    NextBeat,
    NextBar,
}

impl QuantizeMode {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::Immediate => 0,
            Self::NextSubdivision => 1,
            Self::NextBeat => 2,
            Self::NextBar => 3,
        }
    }
}

/// Queue overflow trimming policy when `max_queue_capacity` is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueueOverflowPolicy {
    /// Reject the newly submitted trigger when the queue is full.
    DropNewest,
    /// Evict the oldest enqueued trigger (smallest `sequence_id`) to admit the new one.
    DropOldest,
    /// Evict the latest-scheduled trigger (largest `(trigger_tick, sequence_id)`), or reject
    /// the incoming trigger if it would be the latest.
    DropFurthest,
}

impl QueueOverflowPolicy {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::DropNewest => 0,
            Self::DropOldest => 1,
            Self::DropFurthest => 2,
        }
    }
}

/// Clock, tempo, meter, and queue bounds for [`BeatQuantizedScheduler`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuantizerClockConfig {
    pub tick_rate_hz: u32,
    pub bpm: f32,
    pub time_signature: TimeSignature,
    pub subdivisions_per_beat: u8,
    pub max_queue_capacity: usize,
    pub overflow_policy: QueueOverflowPolicy,
}

impl Default for QuantizerClockConfig {
    fn default() -> Self {
        Self {
            tick_rate_hz: DEFAULT_QUANTIZER_TICK_RATE_HZ,
            bpm: DEFAULT_QUANTIZER_BPM,
            time_signature: TimeSignature::FOUR_FOUR,
            subdivisions_per_beat: DEFAULT_QUANTIZER_SUBDIVISIONS,
            max_queue_capacity: DEFAULT_MAX_QUANTIZED_QUEUE,
            overflow_policy: QueueOverflowPolicy::DropNewest,
        }
    }
}

impl QuantizerClockConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            tick_rate_hz: sanitize_tick_rate_hz(self.tick_rate_hz),
            bpm: sanitize_bpm(self.bpm),
            time_signature: TimeSignature::new(
                self.time_signature.beats_per_bar,
                self.time_signature.beat_unit,
            ),
            subdivisions_per_beat: sanitize_subdivisions(self.subdivisions_per_beat),
            max_queue_capacity: self.max_queue_capacity,
            overflow_policy: self.overflow_policy,
        }
    }

    #[must_use]
    fn bpm_milli(&self) -> u128 {
        let clean_bpm = sanitize_bpm(self.bpm);
        ((f64::from(clean_bpm) * 1_000.0).round() as u128).max(1)
    }

    /// Computes exact next boundary tick for `quantize` from `current_tick` using integer math.
    #[must_use]
    pub fn compute_trigger_tick(&self, current_tick: u64, quantize: QuantizeMode) -> u64 {
        let cfg = self.sanitized();
        let (unit_num, unit_den): (u128, u128) = match quantize {
            QuantizeMode::Immediate => return current_tick,
            QuantizeMode::NextSubdivision => (
                u128::from(cfg.tick_rate_hz) * 60_000,
                cfg.bpm_milli() * u128::from(cfg.subdivisions_per_beat),
            ),
            QuantizeMode::NextBeat => (u128::from(cfg.tick_rate_hz) * 60_000, cfg.bpm_milli()),
            QuantizeMode::NextBar => (
                u128::from(cfg.tick_rate_hz)
                    * 60_000
                    * u128::from(cfg.time_signature.beats_per_bar),
                cfg.bpm_milli(),
            ),
        };

        let cur = u128::from(current_tick);
        let mut next_boundary_index = (cur * unit_den) / unit_num + 1;
        let mut target = (next_boundary_index * unit_num).div_ceil(unit_den);
        if target <= cur {
            next_boundary_index = next_boundary_index.saturating_add(1);
            target = (next_boundary_index * unit_num).div_ceil(unit_den);
            if target <= cur {
                target = cur.saturating_add(1);
            }
        }
        u64::try_from(target).unwrap_or(u64::MAX)
    }

    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u32(hash, self.tick_rate_hz);
        fnv1a_update_f32(hash, self.bpm);
        fnv1a_update_u8(hash, self.time_signature.beats_per_bar);
        fnv1a_update_u8(hash, self.time_signature.beat_unit);
        fnv1a_update_u8(hash, self.subdivisions_per_beat);
        fnv1a_update_u64(hash, self.max_queue_capacity as u64);
        fnv1a_update_u8(hash, self.overflow_policy.as_u8());
    }
}

/// Request submitted to [`BeatQuantizedScheduler::schedule`].
#[derive(Debug, Clone, PartialEq)]
pub struct QuantizedTriggerRequest {
    pub container_id: String,
    pub quantize: QuantizeMode,
    pub context: SoundEvalContext,
}

impl QuantizedTriggerRequest {
    #[must_use]
    pub fn new(container_id: impl Into<String>, quantize: QuantizeMode) -> Self {
        Self {
            container_id: container_id.into(),
            quantize,
            context: SoundEvalContext::new(),
        }
    }

    #[must_use]
    pub fn with_context(mut self, context: SoundEvalContext) -> Self {
        self.context = context;
        self
    }
}

/// A queued trigger entry waiting for its quantized tick.
#[derive(Debug, Clone, PartialEq)]
pub struct ScheduledTrigger {
    pub sequence_id: u64,
    pub trigger_tick: u64,
    pub container_id: String,
    pub quantize: QuantizeMode,
    pub context: SoundEvalContext,
}

impl ScheduledTrigger {
    fn hash_into(&self, hash: &mut u64) {
        fnv1a_update_u64(hash, self.sequence_id);
        fnv1a_update_u64(hash, self.trigger_tick);
        fnv1a_update_str(hash, &self.container_id);
        fnv1a_update_u8(hash, self.quantize.as_u8());
        self.context.hash_into(hash);
    }
}

/// Result of attempting to schedule a quantized trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleOutcome {
    Scheduled {
        sequence_id: u64,
        trigger_tick: u64,
        evicted_sequence_id: Option<u64>,
    },
    DroppedOverflow {
        rejected_sequence_id: u64,
        attempted_trigger_tick: u64,
    },
}

/// A trigger dequeued at or before `current_tick`, resolved against a [`SoundBank`].
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchedTrigger {
    pub sequence_id: u64,
    pub trigger_tick: u64,
    pub container_id: String,
    pub resolved: Option<ResolvedSound>,
}

impl DispatchedTrigger {
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_u64(&mut hash, self.sequence_id);
        fnv1a_update_u64(&mut hash, self.trigger_tick);
        fnv1a_update_str(&mut hash, &self.container_id);
        match &self.resolved {
            Some(resolved) => {
                fnv1a_update_u8(&mut hash, 1);
                fnv1a_update_u64(&mut hash, resolved.state_hash());
            }
            None => fnv1a_update_u8(&mut hash, 0),
        }
        hash
    }
}

/// Deterministic beat-quantized trigger scheduler backed strictly by `BTreeMap`.
///
/// Pending triggers are ordered by `(trigger_tick, sequence_id)` total order.
#[derive(Debug, Clone, PartialEq)]
pub struct BeatQuantizedScheduler {
    config: QuantizerClockConfig,
    current_tick: u64,
    next_sequence_id: u64,
    queue: BTreeMap<(u64, u64), ScheduledTrigger>,
    by_sequence_id: BTreeMap<u64, u64>,
    dropped_overflow_count: u64,
    cancelled_count: u64,
}

impl Default for BeatQuantizedScheduler {
    fn default() -> Self {
        Self::new(QuantizerClockConfig::default())
    }
}

impl BeatQuantizedScheduler {
    #[must_use]
    pub fn new(config: QuantizerClockConfig) -> Self {
        Self {
            config: config.sanitized(),
            current_tick: 0,
            next_sequence_id: 1,
            queue: BTreeMap::new(),
            by_sequence_id: BTreeMap::new(),
            dropped_overflow_count: 0,
            cancelled_count: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &QuantizerClockConfig {
        &self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub const fn dropped_overflow_count(&self) -> u64 {
        self.dropped_overflow_count
    }

    #[must_use]
    pub const fn cancelled_count(&self) -> u64 {
        self.cancelled_count
    }

    pub fn set_config(&mut self, config: QuantizerClockConfig) {
        self.config = config.sanitized();
        self.enforce_capacity_limit();
    }

    pub fn pending_triggers(&self) -> impl Iterator<Item = &ScheduledTrigger> {
        self.queue.values()
    }

    /// Schedules a trigger quantized to the configured musical grid.
    pub fn schedule(&mut self, request: QuantizedTriggerRequest) -> ScheduleOutcome {
        let sequence_id = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);
        let trigger_tick = self
            .config
            .compute_trigger_tick(self.current_tick, request.quantize);

        if self.config.max_queue_capacity == 0 {
            self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
            return ScheduleOutcome::DroppedOverflow {
                rejected_sequence_id: sequence_id,
                attempted_trigger_tick: trigger_tick,
            };
        }

        let mut evicted_sequence_id = None;
        if self.queue.len() >= self.config.max_queue_capacity {
            match self.config.overflow_policy {
                QueueOverflowPolicy::DropNewest => {
                    self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
                    return ScheduleOutcome::DroppedOverflow {
                        rejected_sequence_id: sequence_id,
                        attempted_trigger_tick: trigger_tick,
                    };
                }
                QueueOverflowPolicy::DropOldest => {
                    if let Some((&oldest_seq, &oldest_tick)) = self.by_sequence_id.iter().next() {
                        let _ = self.by_sequence_id.remove(&oldest_seq);
                        let _ = self.queue.remove(&(oldest_tick, oldest_seq));
                        self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
                        evicted_sequence_id = Some(oldest_seq);
                    }
                }
                QueueOverflowPolicy::DropFurthest => {
                    let incoming_key = (trigger_tick, sequence_id);
                    if let Some((&furthest_key, _)) = self.queue.iter().next_back() {
                        if incoming_key >= furthest_key {
                            self.dropped_overflow_count =
                                self.dropped_overflow_count.saturating_add(1);
                            return ScheduleOutcome::DroppedOverflow {
                                rejected_sequence_id: sequence_id,
                                attempted_trigger_tick: trigger_tick,
                            };
                        }
                        let _ = self.queue.remove(&furthest_key);
                        let _ = self.by_sequence_id.remove(&furthest_key.1);
                        self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
                        evicted_sequence_id = Some(furthest_key.1);
                    }
                }
            }
        }

        let item = ScheduledTrigger {
            sequence_id,
            trigger_tick,
            container_id: request.container_id,
            quantize: request.quantize,
            context: request.context,
        };
        self.queue.insert((trigger_tick, sequence_id), item);
        self.by_sequence_id.insert(sequence_id, trigger_tick);

        ScheduleOutcome::Scheduled {
            sequence_id,
            trigger_tick,
            evicted_sequence_id,
        }
    }

    /// Cancels a pending trigger by its assigned `sequence_id`.
    pub fn cancel(&mut self, sequence_id: u64) -> bool {
        let Some(trigger_tick) = self.by_sequence_id.remove(&sequence_id) else {
            return false;
        };
        let removed = self.queue.remove(&(trigger_tick, sequence_id)).is_some();
        if removed {
            self.cancelled_count = self.cancelled_count.saturating_add(1);
        }
        removed
    }

    /// Cancels all pending triggers targeting `container_id`.
    pub fn cancel_container(&mut self, container_id: &str) -> usize {
        let keys_to_remove: Vec<(u64, u64)> = self
            .queue
            .iter()
            .filter(|(_, item)| item.container_id == container_id)
            .map(|(&key, _)| key)
            .collect();
        let count = keys_to_remove.len();
        for key in keys_to_remove {
            let _ = self.queue.remove(&key);
            let _ = self.by_sequence_id.remove(&key.1);
        }
        self.cancelled_count = self.cancelled_count.saturating_add(count as u64);
        count
    }

    /// Clears all pending triggers without resetting the clock.
    pub fn clear_pending(&mut self) -> usize {
        let count = self.queue.len();
        self.queue.clear();
        self.by_sequence_id.clear();
        self.cancelled_count = self.cancelled_count.saturating_add(count as u64);
        count
    }

    /// Drains and resolves all triggers due at or before `current_tick` in strict
    /// `(trigger_tick, sequence_id)` order.
    pub fn drain_due(&mut self, bank: &mut SoundBank) -> Vec<DispatchedTrigger> {
        let mut due_keys = Vec::new();
        for &(trigger_tick, seq) in self.queue.keys() {
            if trigger_tick <= self.current_tick {
                due_keys.push((trigger_tick, seq));
            } else {
                break;
            }
        }

        let mut dispatched = Vec::with_capacity(due_keys.len());
        for key in due_keys {
            if let Some(item) = self.queue.remove(&key) {
                let _ = self.by_sequence_id.remove(&item.sequence_id);
                let resolved = bank.resolve(&item.container_id, &item.context);
                dispatched.push(DispatchedTrigger {
                    sequence_id: item.sequence_id,
                    trigger_tick: item.trigger_tick,
                    container_id: item.container_id,
                    resolved,
                });
            }
        }
        dispatched
    }

    /// Advances the scheduler clock to `target_tick` (clamping backwards moves safely)
    /// and dispatches all due triggers in strict `(trigger_tick, sequence_id)` order.
    pub fn advance_to(&mut self, target_tick: u64, bank: &mut SoundBank) -> Vec<DispatchedTrigger> {
        if target_tick > self.current_tick {
            self.current_tick = target_tick;
        }
        self.drain_due(bank)
    }

    /// Advances the scheduler clock by `delta_ticks` and dispatches all due triggers.
    pub fn advance_by(&mut self, delta_ticks: u64, bank: &mut SoundBank) -> Vec<DispatchedTrigger> {
        let target = self.current_tick.saturating_add(delta_ticks);
        self.advance_to(target, bank)
    }

    fn enforce_capacity_limit(&mut self) {
        while self.queue.len() > self.config.max_queue_capacity {
            match self.config.overflow_policy {
                QueueOverflowPolicy::DropOldest => {
                    if let Some((&oldest_seq, &oldest_tick)) = self.by_sequence_id.iter().next() {
                        let _ = self.by_sequence_id.remove(&oldest_seq);
                        let _ = self.queue.remove(&(oldest_tick, oldest_seq));
                        self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
                    } else {
                        break;
                    }
                }
                QueueOverflowPolicy::DropNewest | QueueOverflowPolicy::DropFurthest => {
                    if let Some((&last_key, _)) = self.queue.iter().next_back() {
                        let _ = self.queue.remove(&last_key);
                        let _ = self.by_sequence_id.remove(&last_key.1);
                        self.dropped_overflow_count = self.dropped_overflow_count.saturating_add(1);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        self.config.hash_into(&mut hash);
        fnv1a_update_u64(&mut hash, self.current_tick);
        fnv1a_update_u64(&mut hash, self.next_sequence_id);
        fnv1a_update_u64(&mut hash, self.dropped_overflow_count);
        fnv1a_update_u64(&mut hash, self.cancelled_count);
        fnv1a_update_u64(&mut hash, self.queue.len() as u64);
        for item in self.queue.values() {
            item.hash_into(&mut hash);
        }
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_container_respects_zero_weight_and_anti_repeat_window() {
        let entries = vec![
            SoundEntry::new("zero_never").with_weight(0.0),
            SoundEntry::new("neg_never").with_weight(-5.0),
            SoundEntry::new("nan_never").with_weight(f32::NAN),
            SoundEntry::new("a").with_weight(1.0),
            SoundEntry::new("b").with_weight(1.0),
            SoundEntry::new("c").with_weight(1.0),
        ];
        let mut container = RandomContainer::new(entries, 42, 2);
        let mut history = Vec::new();
        for _ in 0..30 {
            let picked = container.select_next().expect("non-empty container");
            assert_ne!(picked.clip_id, "zero_never");
            assert_ne!(picked.clip_id, "neg_never");
            assert_ne!(picked.clip_id, "nan_never");
            // With 3 eligible clips and window = 2, no clip may repeat within 2 steps.
            let recent_len = history.len().min(2);
            for prev in &history[history.len() - recent_len..] {
                assert_ne!(prev, &picked.clip_id);
            }
            history.push(picked.clip_id);
        }
    }

    #[test]
    fn random_container_degrades_safely_when_all_weights_invalid_or_empty() {
        let mut empty = RandomContainer::new(Vec::new(), 7, 1);
        assert!(empty.select_next().is_none());

        let mut all_bad = RandomContainer::new(
            vec![
                SoundEntry::new("x").with_weight(0.0),
                SoundEntry::new("y").with_weight(f32::NAN),
                SoundEntry::new("z").with_weight(f32::INFINITY),
            ],
            99,
            1,
        );
        let first = all_bad.select_next().expect("uniform fallback");
        let second = all_bad.select_next().expect("uniform fallback");
        assert_ne!(first.clip_id, second.clip_id);
    }

    #[test]
    fn sequence_container_loop_and_ping_pong_order() {
        let entries = vec![
            SoundEntry::new("s0"),
            SoundEntry::new("s1"),
            SoundEntry::new("s2"),
        ];
        let mut looped = SequenceContainer::new(entries.clone(), SequenceMode::Loop);
        let got_loop: Vec<String> = (0..6)
            .map(|_| looped.select_next().expect("loop").clip_id)
            .collect();
        assert_eq!(got_loop, vec!["s0", "s1", "s2", "s0", "s1", "s2"]);

        let mut ping_pong = SequenceContainer::new(entries, SequenceMode::PingPong);
        let got_pp: Vec<String> = (0..7)
            .map(|_| ping_pong.select_next().expect("ping pong").clip_id)
            .collect();
        assert_eq!(got_pp, vec!["s0", "s1", "s2", "s1", "s0", "s1", "s2"]);

        let mut single =
            SequenceContainer::new(vec![SoundEntry::new("only")], SequenceMode::PingPong);
        assert_eq!(single.select_next().expect("single").clip_id, "only");
        assert_eq!(single.select_next().expect("single").clip_id, "only");
    }

    #[test]
    fn switch_container_selects_branch_and_falls_back_to_default() {
        let mut branches = BTreeMap::new();
        branches.insert("grass".to_owned(), SoundEntry::new("step_grass"));
        branches.insert("metal".to_owned(), SoundEntry::new("step_metal"));
        let container =
            SwitchContainer::new("surface", branches, Some(SoundEntry::new("step_default")));

        let metal = container
            .resolve(&SoundEvalContext::new().with_switch("surface", "metal"))
            .expect("metal branch");
        assert_eq!(metal.clip_id, "step_metal");

        let fallback = container
            .resolve(&SoundEvalContext::new().with_switch("surface", "lava"))
            .expect("default fallback");
        assert_eq!(fallback.clip_id, "step_default");

        let no_default = SwitchContainer::new("surface", BTreeMap::new(), None);
        assert!(no_default.resolve(&SoundEvalContext::new()).is_none());
    }

    #[test]
    fn blend_container_smoothly_computes_weights_and_sanitizes_non_finite_inputs() {
        let blend = BlendContainer::new(
            "rpm",
            vec![
                BlendLayer::new("idle", 0.0, 0.0, 0.6),
                BlendLayer::new("mid", 0.2, 0.5, 0.8),
                BlendLayer::new("high", 0.4, 1.0, 1.0),
                BlendLayer::new("broken_nan", f32::NAN, 0.5, 1.0),
            ],
        )
        .with_default_param(0.0)
        .with_curve(BlendCurve::Linear);

        let at_mid = blend.resolve(&SoundEvalContext::new().with_param("rpm", 0.5));
        assert_eq!(at_mid.len(), 3);
        let weight_sum: f32 = at_mid.iter().map(|l| l.weight).sum();
        assert!((weight_sum - 1.0).abs() < 1e-5);
        assert!(
            at_mid
                .iter()
                .all(|l| l.weight.is_finite() && l.gain.is_finite())
        );
        assert!(at_mid.iter().all(|l| l.clip_id != "broken_nan"));

        // NaN and Inf degrade cleanly to default_param = 0.0 (idle only).
        let from_nan = blend.resolve(&SoundEvalContext::new().with_param("rpm", f32::NAN));
        let from_inf = blend.resolve(&SoundEvalContext::new().with_param("rpm", f32::INFINITY));
        assert_eq!(from_nan.len(), 1);
        assert_eq!(from_nan[0].clip_id, "idle");
        assert_eq!(from_nan, from_inf);
    }

    #[test]
    fn quantizer_aligns_boundaries_and_sanitizes_invalid_bpm_and_rate() {
        // 120 BPM @ 48_000 Hz, 4/4, 4 subdivisions/beat:
        // beat = 24_000 ticks, subdivision = 6_000 ticks, bar = 96_000 ticks.
        let cfg = QuantizerClockConfig {
            tick_rate_hz: 48_000,
            bpm: 120.0,
            time_signature: TimeSignature::FOUR_FOUR,
            subdivisions_per_beat: 4,
            max_queue_capacity: 16,
            overflow_policy: QueueOverflowPolicy::DropNewest,
        };
        assert_eq!(cfg.compute_trigger_tick(0, QuantizeMode::Immediate), 0);
        assert_eq!(
            cfg.compute_trigger_tick(0, QuantizeMode::NextSubdivision),
            6_000
        );
        assert_eq!(
            cfg.compute_trigger_tick(5_999, QuantizeMode::NextSubdivision),
            6_000
        );
        assert_eq!(
            cfg.compute_trigger_tick(6_000, QuantizeMode::NextSubdivision),
            12_000
        );
        assert_eq!(cfg.compute_trigger_tick(1, QuantizeMode::NextBeat), 24_000);
        assert_eq!(
            cfg.compute_trigger_tick(24_000, QuantizeMode::NextBeat),
            48_000
        );
        assert_eq!(cfg.compute_trigger_tick(1, QuantizeMode::NextBar), 96_000);

        // Invalid 0 BPM / NaN BPM / 0 tick rate safely degrade to defaults.
        let bad_cfg = QuantizerClockConfig {
            tick_rate_hz: 0,
            bpm: 0.0,
            time_signature: TimeSignature::new(0, 0),
            subdivisions_per_beat: 0,
            max_queue_capacity: 8,
            overflow_policy: QueueOverflowPolicy::DropNewest,
        }
        .sanitized();
        assert_eq!(bad_cfg.tick_rate_hz, DEFAULT_QUANTIZER_TICK_RATE_HZ);
        assert!((bad_cfg.bpm - DEFAULT_QUANTIZER_BPM).abs() < 1e-6);
        assert_eq!(bad_cfg.subdivisions_per_beat, 1);

        let nan_cfg = QuantizerClockConfig {
            bpm: f32::NAN,
            ..QuantizerClockConfig::default()
        }
        .sanitized();
        assert!((nan_cfg.bpm - DEFAULT_QUANTIZER_BPM).abs() < 1e-6);
    }

    #[test]
    fn scheduler_dequeues_in_strict_total_order_and_supports_cancel_and_overflow() {
        let mut bank = SoundBank::new();
        bank.insert(
            "hit",
            SoundContainer::Sequence(SequenceContainer::new(
                vec![
                    SoundEntry::new("h1"),
                    SoundEntry::new("h2"),
                    SoundEntry::new("h3"),
                ],
                SequenceMode::Loop,
            )),
        );

        let mut scheduler = BeatQuantizedScheduler::new(QuantizerClockConfig {
            tick_rate_hz: 60,
            bpm: 120.0, // 30 ticks/beat, 15 ticks/subdivision (subdiv=2), 120 ticks/bar
            time_signature: TimeSignature::FOUR_FOUR,
            subdivisions_per_beat: 2,
            max_queue_capacity: 3,
            overflow_policy: QueueOverflowPolicy::DropOldest,
        });

        let s1 = scheduler.schedule(QuantizedTriggerRequest::new("hit", QuantizeMode::NextBeat));
        let s2 = scheduler.schedule(QuantizedTriggerRequest::new(
            "hit",
            QuantizeMode::NextSubdivision,
        ));
        let s3 = scheduler.schedule(QuantizedTriggerRequest::new("hit", QuantizeMode::NextBeat));
        assert!(matches!(
            s1,
            ScheduleOutcome::Scheduled {
                sequence_id: 1,
                trigger_tick: 30,
                evicted_sequence_id: None
            }
        ));
        assert!(matches!(
            s2,
            ScheduleOutcome::Scheduled {
                sequence_id: 2,
                trigger_tick: 15,
                evicted_sequence_id: None
            }
        ));
        assert!(matches!(
            s3,
            ScheduleOutcome::Scheduled {
                sequence_id: 3,
                trigger_tick: 30,
                evicted_sequence_id: None
            }
        ));

        // 4th insert evicts oldest (sequence_id 1).
        let s4 = scheduler.schedule(QuantizedTriggerRequest::new("hit", QuantizeMode::NextBeat));
        assert!(matches!(
            s4,
            ScheduleOutcome::Scheduled {
                sequence_id: 4,
                trigger_tick: 30,
                evicted_sequence_id: Some(1)
            }
        ));
        assert_eq!(scheduler.dropped_overflow_count(), 1);

        // Cancel sequence_id 3; remaining are (15, 2) and (30, 4).
        assert!(scheduler.cancel(3));
        assert!(!scheduler.cancel(3));

        let dispatched = scheduler.advance_to(30, &mut bank);
        let order: Vec<(u64, u64)> = dispatched
            .iter()
            .map(|d| (d.trigger_tick, d.sequence_id))
            .collect();
        assert_eq!(order, vec![(15, 2), (30, 4)]);
    }
}
