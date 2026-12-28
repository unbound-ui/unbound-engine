use std::collections::BTreeMap;

use unbound_engine_core::hash::canonical_f32_bits;

use crate::bus::AudioBus;
use crate::command::{AudioCommand, AudioCommandEvent, AudioPlayRequest, AudioSource, LoopConfig};

pub const MIN_BPM_MILLI: u32 = 20_000;
pub const MAX_BPM_MILLI: u32 = 400_000;
pub const DEFAULT_BPM_MILLI: u32 = 120_000;
pub const DEFAULT_SUBDIVISIONS_PER_BEAT: u8 = 4;
pub const DEFAULT_MUSIC_TICK_RATE_HZ: u32 = 60;
pub const MAX_MUSIC_TICK_RATE_HZ: u32 = 384_000;
pub const MAX_STEM_FADE_SECS: f32 = 30.0;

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

fn fnv1a_update_u128(hash: &mut u64, value: u128) {
    fnv1a_update_bytes(hash, &value.to_le_bytes());
}

fn fnv1a_update_f32(hash: &mut u64, value: f32) {
    fnv1a_update_u32(hash, canonical_f32_bits(value));
}

fn fnv1a_update_str(hash: &mut u64, text: &str) {
    fnv1a_update_u64(hash, text.len() as u64);
    fnv1a_update_bytes(hash, text.as_bytes());
}

fn sanitize_unit_gain(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        fallback.clamp(0.0, 1.0)
    }
}

fn sanitize_fade_secs(value: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value.clamp(0.0, MAX_STEM_FADE_SECS)
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeSignature {
    pub beats_per_bar: u8,
    pub beat_unit: u8,
}

impl Default for TimeSignature {
    fn default() -> Self {
        Self::FOUR_FOUR
    }
}

impl TimeSignature {
    pub const FOUR_FOUR: Self = Self {
        beats_per_bar: 4,
        beat_unit: 4,
    };
    pub const THREE_FOUR: Self = Self {
        beats_per_bar: 3,
        beat_unit: 4,
    };
    pub const SIX_EIGHT: Self = Self {
        beats_per_bar: 6,
        beat_unit: 8,
    };

    #[must_use]
    pub const fn new(beats_per_bar: u8, beat_unit: u8) -> Self {
        let clean_beats = if beats_per_bar == 0 { 1 } else { beats_per_bar };
        let clean_unit = match beat_unit {
            1 | 2 | 4 | 8 | 16 => beat_unit,
            _ => 4,
        };
        Self {
            beats_per_bar: clean_beats,
            beat_unit: clean_unit,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MusicPosition {
    pub elapsed_ticks: u64,
    pub total_beats: u64,
    pub bar: u64,
    pub beat_in_bar: u8,
    pub subdivision_in_beat: u8,
    pub beat_remainder: u128,
    pub beat_denominator: u128,
}

impl MusicPosition {
    #[must_use]
    pub const fn is_on_beat_boundary(&self) -> bool {
        self.beat_remainder == 0
    }

    #[must_use]
    pub const fn is_on_bar_boundary(&self) -> bool {
        self.beat_remainder == 0 && self.beat_in_bar == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MusicClockStep {
    pub position: MusicPosition,
    pub crossed_beats: u64,
    pub crossed_bars: u64,
    pub crossed_subdivisions: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MusicQuantize {
    Immediate,
    NextBeat,
    NextBar,
}

impl MusicQuantize {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Immediate => 0,
            Self::NextBeat => 1,
            Self::NextBar => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MusicClockSnapshot {
    pub tick_rate_hz: u32,
    pub bpm_milli: u32,
    pub time_signature: TimeSignature,
    pub subdivisions_per_beat: u8,
    pub elapsed_ticks: u64,
    pub total_beats: u64,
    pub bar: u64,
    pub beat_in_bar: u8,
    pub beat_remainder: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusicClock {
    tick_rate_hz: u32,
    bpm_milli: u32,
    time_signature: TimeSignature,
    subdivisions_per_beat: u8,
    elapsed_ticks: u64,
    total_beats: u64,
    bar: u64,
    beat_in_bar: u8,
    beat_remainder: u128,
}

impl Default for MusicClock {
    fn default() -> Self {
        Self::from_tick_rate(
            DEFAULT_MUSIC_TICK_RATE_HZ,
            DEFAULT_BPM_MILLI,
            TimeSignature::FOUR_FOUR,
        )
    }
}

impl MusicClock {
    #[must_use]
    pub const fn from_tick_rate(
        tick_rate_hz: u32,
        bpm_milli: u32,
        time_signature: TimeSignature,
    ) -> Self {
        let clean_rate = if tick_rate_hz == 0 {
            DEFAULT_MUSIC_TICK_RATE_HZ
        } else if tick_rate_hz > MAX_MUSIC_TICK_RATE_HZ {
            MAX_MUSIC_TICK_RATE_HZ
        } else {
            tick_rate_hz
        };
        let clean_bpm = if bpm_milli < MIN_BPM_MILLI {
            MIN_BPM_MILLI
        } else if bpm_milli > MAX_BPM_MILLI {
            MAX_BPM_MILLI
        } else {
            bpm_milli
        };
        let clean_sig = TimeSignature::new(time_signature.beats_per_bar, time_signature.beat_unit);
        Self {
            tick_rate_hz: clean_rate,
            bpm_milli: clean_bpm,
            time_signature: clean_sig,
            subdivisions_per_beat: DEFAULT_SUBDIVISIONS_PER_BEAT,
            elapsed_ticks: 0,
            total_beats: 0,
            bar: 0,
            beat_in_bar: 0,
            beat_remainder: 0,
        }
    }

    #[must_use]
    pub const fn from_sample_rate(
        sample_rate_hz: u32,
        bpm_milli: u32,
        time_signature: TimeSignature,
    ) -> Self {
        Self::from_tick_rate(sample_rate_hz, bpm_milli, time_signature)
    }

    #[must_use]
    pub const fn with_subdivisions_per_beat(mut self, subdivisions_per_beat: u8) -> Self {
        self.subdivisions_per_beat = if subdivisions_per_beat == 0 {
            1
        } else {
            subdivisions_per_beat
        };
        self
    }

    #[must_use]
    pub const fn tick_rate_hz(&self) -> u32 {
        self.tick_rate_hz
    }

    #[must_use]
    pub const fn bpm_milli(&self) -> u32 {
        self.bpm_milli
    }

    #[must_use]
    pub fn bpm(&self) -> f32 {
        self.bpm_milli as f32 / 1_000.0
    }

    #[must_use]
    pub const fn time_signature(&self) -> TimeSignature {
        self.time_signature
    }

    #[must_use]
    pub const fn subdivisions_per_beat(&self) -> u8 {
        self.subdivisions_per_beat
    }

    #[must_use]
    pub const fn beat_denominator(&self) -> u128 {
        60_000_u128 * (self.tick_rate_hz as u128)
    }

    #[must_use]
    pub const fn elapsed_ticks(&self) -> u64 {
        self.elapsed_ticks
    }

    pub fn set_bpm_milli(&mut self, bpm_milli: u32) {
        self.bpm_milli = bpm_milli.clamp(MIN_BPM_MILLI, MAX_BPM_MILLI);
    }

    pub fn set_time_signature(&mut self, time_signature: TimeSignature) {
        let clean = TimeSignature::new(time_signature.beats_per_bar, time_signature.beat_unit);
        self.time_signature = clean;
        self.beat_in_bar %= clean.beats_per_bar;
    }

    pub fn reset(&mut self) {
        self.elapsed_ticks = 0;
        self.total_beats = 0;
        self.bar = 0;
        self.beat_in_bar = 0;
        self.beat_remainder = 0;
    }

    #[must_use]
    pub const fn position(&self) -> MusicPosition {
        let denom = self.beat_denominator();
        let subdivision_in_beat =
            ((self.beat_remainder * (self.subdivisions_per_beat as u128)) / denom) as u8;
        MusicPosition {
            elapsed_ticks: self.elapsed_ticks,
            total_beats: self.total_beats,
            bar: self.bar,
            beat_in_bar: self.beat_in_bar,
            subdivision_in_beat,
            beat_remainder: self.beat_remainder,
            beat_denominator: denom,
        }
    }

    #[must_use]
    pub const fn ticks_until_quantize(&self, quantize: MusicQuantize) -> u64 {
        let denom = self.beat_denominator();
        let bpm = self.bpm_milli as u128;
        match quantize {
            MusicQuantize::Immediate => 0,
            MusicQuantize::NextBeat => {
                let need_num = denom - self.beat_remainder;
                need_num.div_ceil(bpm) as u64
            }
            MusicQuantize::NextBar => {
                let beats_per_bar = self.time_signature.beats_per_bar as u128;
                let remaining_beats_after_current =
                    beats_per_bar.saturating_sub(1 + (self.beat_in_bar as u128));
                let need_num =
                    remaining_beats_after_current * denom + (denom - self.beat_remainder);
                need_num.div_ceil(bpm) as u64
            }
        }
    }

    #[must_use]
    pub const fn next_quantized_tick(&self, quantize: MusicQuantize) -> u64 {
        self.elapsed_ticks
            .saturating_add(self.ticks_until_quantize(quantize))
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> MusicClockStep {
        if delta_ticks == 0 {
            return MusicClockStep {
                position: self.position(),
                crossed_beats: 0,
                crossed_bars: 0,
                crossed_subdivisions: 0,
            };
        }

        let denom = self.beat_denominator();
        let subdiv = self.subdivisions_per_beat as u128;
        let old_subdivision = (self.beat_remainder * subdiv) / denom;

        self.elapsed_ticks = self.elapsed_ticks.saturating_add(delta_ticks);
        let accum = self
            .beat_remainder
            .saturating_add((delta_ticks as u128) * (self.bpm_milli as u128));
        let crossed_beats = (accum / denom) as u64;
        self.beat_remainder = accum % denom;

        let new_subdivision = (self.beat_remainder * subdiv) / denom;
        let crossed_subdivisions =
            ((crossed_beats as u128) * subdiv + new_subdivision - old_subdivision) as u64;

        let beats_per_bar = u64::from(self.time_signature.beats_per_bar);
        let beat_sum = u64::from(self.beat_in_bar).saturating_add(crossed_beats);
        let crossed_bars = beat_sum / beats_per_bar;
        self.beat_in_bar = (beat_sum % beats_per_bar) as u8;
        self.bar = self.bar.saturating_add(crossed_bars);
        self.total_beats = self.total_beats.saturating_add(crossed_beats);

        MusicClockStep {
            position: self.position(),
            crossed_beats,
            crossed_bars,
            crossed_subdivisions,
        }
    }

    #[must_use]
    pub const fn snapshot(&self) -> MusicClockSnapshot {
        MusicClockSnapshot {
            tick_rate_hz: self.tick_rate_hz,
            bpm_milli: self.bpm_milli,
            time_signature: self.time_signature,
            subdivisions_per_beat: self.subdivisions_per_beat,
            elapsed_ticks: self.elapsed_ticks,
            total_beats: self.total_beats,
            bar: self.bar,
            beat_in_bar: self.beat_in_bar,
            beat_remainder: self.beat_remainder,
        }
    }

    pub fn restore(&mut self, snapshot: MusicClockSnapshot) {
        let clean_rate = snapshot.tick_rate_hz.clamp(1, MAX_MUSIC_TICK_RATE_HZ);
        let clean_sig = TimeSignature::new(
            snapshot.time_signature.beats_per_bar,
            snapshot.time_signature.beat_unit,
        );
        self.tick_rate_hz = clean_rate;
        self.bpm_milli = snapshot.bpm_milli.clamp(MIN_BPM_MILLI, MAX_BPM_MILLI);
        self.time_signature = clean_sig;
        self.subdivisions_per_beat = snapshot.subdivisions_per_beat.max(1);
        self.elapsed_ticks = snapshot.elapsed_ticks;
        self.total_beats = snapshot.total_beats;
        self.bar = snapshot.bar;
        self.beat_in_bar = snapshot.beat_in_bar % clean_sig.beats_per_bar;
        let denom = self.beat_denominator();
        self.beat_remainder = snapshot.beat_remainder % denom;
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_u32(&mut hash, self.tick_rate_hz);
        fnv1a_update_u32(&mut hash, self.bpm_milli);
        fnv1a_update_u8(&mut hash, self.time_signature.beats_per_bar);
        fnv1a_update_u8(&mut hash, self.time_signature.beat_unit);
        fnv1a_update_u8(&mut hash, self.subdivisions_per_beat);
        fnv1a_update_u64(&mut hash, self.elapsed_ticks);
        fnv1a_update_u64(&mut hash, self.total_beats);
        fnv1a_update_u64(&mut hash, self.bar);
        fnv1a_update_u8(&mut hash, self.beat_in_bar);
        fnv1a_update_u128(&mut hash, self.beat_remainder);
        hash
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MusicStemSpec {
    pub stem_id: String,
    pub cue_id: String,
    pub source: AudioSource,
    pub fade_in_start_intensity: f32,
    pub fade_in_end_intensity: f32,
    pub fade_out_start_intensity: Option<f32>,
    pub fade_out_end_intensity: Option<f32>,
    pub max_gain: f32,
    pub fade_in_secs: f32,
    pub fade_out_secs: f32,
}

impl MusicStemSpec {
    #[must_use]
    pub fn new(
        stem_id: impl Into<String>,
        cue_id: impl Into<String>,
        source: AudioSource,
        fade_in_start_intensity: f32,
        fade_in_end_intensity: f32,
    ) -> Self {
        Self {
            stem_id: stem_id.into(),
            cue_id: cue_id.into(),
            source,
            fade_in_start_intensity,
            fade_in_end_intensity,
            fade_out_start_intensity: None,
            fade_out_end_intensity: None,
            max_gain: 1.0,
            fade_in_secs: 0.5,
            fade_out_secs: 0.5,
        }
    }

    #[must_use]
    pub const fn with_fade_out_range(mut self, start_intensity: f32, end_intensity: f32) -> Self {
        self.fade_out_start_intensity = Some(start_intensity);
        self.fade_out_end_intensity = Some(end_intensity);
        self
    }

    #[must_use]
    pub const fn with_max_gain(mut self, max_gain: f32) -> Self {
        self.max_gain = max_gain;
        self
    }

    #[must_use]
    pub const fn with_fade_times(mut self, fade_in_secs: f32, fade_out_secs: f32) -> Self {
        self.fade_in_secs = fade_in_secs;
        self.fade_out_secs = fade_out_secs;
        self
    }

    #[must_use]
    pub fn sanitized(mut self) -> Self {
        let in_start = sanitize_unit_gain(self.fade_in_start_intensity, 0.0);
        let in_end = sanitize_unit_gain(self.fade_in_end_intensity, in_start).max(in_start);
        self.fade_in_start_intensity = in_start;
        self.fade_in_end_intensity = in_end;
        match (self.fade_out_start_intensity, self.fade_out_end_intensity) {
            (Some(out_start), Some(out_end)) => {
                let clean_start = sanitize_unit_gain(out_start, 1.0).max(in_end);
                let clean_end = sanitize_unit_gain(out_end, clean_start).max(clean_start);
                self.fade_out_start_intensity = Some(clean_start);
                self.fade_out_end_intensity = Some(clean_end);
            }
            _ => {
                self.fade_out_start_intensity = None;
                self.fade_out_end_intensity = None;
            }
        }
        self.max_gain = sanitize_unit_gain(self.max_gain, 1.0);
        self.fade_in_secs = sanitize_fade_secs(self.fade_in_secs);
        self.fade_out_secs = sanitize_fade_secs(self.fade_out_secs);
        self
    }

    #[must_use]
    pub fn evaluate_target_gain(&self, intensity: f32) -> f32 {
        let clean_intensity = sanitize_unit_gain(intensity, 0.0);
        let in_factor = if clean_intensity < self.fade_in_start_intensity {
            0.0
        } else if clean_intensity >= self.fade_in_end_intensity
            || (self.fade_in_end_intensity - self.fade_in_start_intensity) <= f32::EPSILON
        {
            1.0
        } else {
            ((clean_intensity - self.fade_in_start_intensity)
                / (self.fade_in_end_intensity - self.fade_in_start_intensity))
                .clamp(0.0, 1.0)
        };

        let out_factor = match (self.fade_out_start_intensity, self.fade_out_end_intensity) {
            (Some(out_start), Some(out_end)) => {
                if clean_intensity <= out_start {
                    1.0
                } else if clean_intensity >= out_end || (out_end - out_start) <= f32::EPSILON {
                    0.0
                } else {
                    (1.0 - (clean_intensity - out_start) / (out_end - out_start)).clamp(0.0, 1.0)
                }
            }
            _ => 1.0,
        };

        let gain = self.max_gain * in_factor * out_factor;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StemGainSnapshot {
    pub stem_id: String,
    pub cue_id: String,
    pub current_gain: f32,
    pub target_gain: f32,
    pub muted: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct VerticalStemEntry {
    spec: MusicStemSpec,
    current_gain: f32,
    target_gain: f32,
    muted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerticalStemMixerSnapshot {
    pub intensity: f32,
    pub master_gain: f32,
    pub stems: Vec<StemGainSnapshot>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerticalStemMixer {
    intensity: f32,
    master_gain: f32,
    stems: BTreeMap<String, VerticalStemEntry>,
}

impl Default for VerticalStemMixer {
    fn default() -> Self {
        Self::new()
    }
}

impl VerticalStemMixer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            intensity: 0.0,
            master_gain: 1.0,
            stems: BTreeMap::new(),
        }
    }

    pub fn upsert_stem(&mut self, spec: MusicStemSpec) {
        let clean = spec.sanitized();
        let target = clean.evaluate_target_gain(self.intensity);
        let stem_id = clean.stem_id.clone();
        let entry = self
            .stems
            .entry(stem_id)
            .or_insert_with(|| VerticalStemEntry {
                spec: clean.clone(),
                current_gain: target,
                target_gain: target,
                muted: false,
            });
        entry.spec = clean;
        entry.target_gain = if entry.muted { 0.0 } else { target };
    }

    pub fn remove_stem(&mut self, stem_id: &str) -> bool {
        self.stems.remove(stem_id).is_some()
    }

    #[must_use]
    pub const fn intensity(&self) -> f32 {
        self.intensity
    }

    #[must_use]
    pub const fn master_gain(&self) -> f32 {
        self.master_gain
    }

    #[must_use]
    pub fn stem_count(&self) -> usize {
        self.stems.len()
    }

    pub fn set_intensity(&mut self, intensity: f32) {
        let clean = sanitize_unit_gain(intensity, self.intensity);
        self.intensity = clean;
        for entry in self.stems.values_mut() {
            entry.target_gain = if entry.muted {
                0.0
            } else {
                entry.spec.evaluate_target_gain(clean)
            };
        }
    }

    pub fn set_master_gain(&mut self, master_gain: f32) {
        self.master_gain = sanitize_unit_gain(master_gain, self.master_gain);
    }

    pub fn set_stem_muted(&mut self, stem_id: &str, muted: bool) -> bool {
        let Some(entry) = self.stems.get_mut(stem_id) else {
            return false;
        };
        entry.muted = muted;
        entry.target_gain = if muted {
            0.0
        } else {
            entry.spec.evaluate_target_gain(self.intensity)
        };
        true
    }

    pub fn advance(&mut self, dt_secs: f32) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return;
        }
        for entry in self.stems.values_mut() {
            let diff = entry.target_gain - entry.current_gain;
            if diff.abs() <= f32::EPSILON {
                entry.current_gain = entry.target_gain;
                continue;
            }
            let fade_secs = if diff > 0.0 {
                entry.spec.fade_in_secs
            } else {
                entry.spec.fade_out_secs
            };
            if fade_secs <= f32::EPSILON {
                entry.current_gain = entry.target_gain;
            } else {
                let max_step = (dt_secs / fade_secs).clamp(0.0, 1.0);
                if diff > 0.0 {
                    entry.current_gain = (entry.current_gain + max_step).min(entry.target_gain);
                } else {
                    entry.current_gain = (entry.current_gain - max_step).max(entry.target_gain);
                }
            }
            entry.current_gain = sanitize_unit_gain(entry.current_gain, 0.0);
        }
    }

    pub fn advance_ticks(&mut self, ticks: u64, tick_rate_hz: u32) {
        if ticks == 0 || tick_rate_hz == 0 {
            return;
        }
        let dt_secs = (ticks as f64 / f64::from(tick_rate_hz)) as f32;
        self.advance(dt_secs);
    }

    #[must_use]
    pub fn effective_stem_gain(&self, stem_id: &str) -> Option<f32> {
        let entry = self.stems.get(stem_id)?;
        Some((entry.current_gain * self.master_gain).clamp(0.0, 1.0))
    }

    #[must_use]
    pub fn stem_gains(&self) -> Vec<StemGainSnapshot> {
        self.stems
            .values()
            .map(|entry| StemGainSnapshot {
                stem_id: entry.spec.stem_id.clone(),
                cue_id: entry.spec.cue_id.clone(),
                current_gain: (entry.current_gain * self.master_gain).clamp(0.0, 1.0),
                target_gain: (entry.target_gain * self.master_gain).clamp(0.0, 1.0),
                muted: entry.muted,
            })
            .collect()
    }

    #[must_use]
    pub fn snapshot(&self) -> VerticalStemMixerSnapshot {
        VerticalStemMixerSnapshot {
            intensity: self.intensity,
            master_gain: self.master_gain,
            stems: self
                .stems
                .values()
                .map(|entry| StemGainSnapshot {
                    stem_id: entry.spec.stem_id.clone(),
                    cue_id: entry.spec.cue_id.clone(),
                    current_gain: entry.current_gain,
                    target_gain: entry.target_gain,
                    muted: entry.muted,
                })
                .collect(),
        }
    }

    pub fn restore(&mut self, snapshot: &VerticalStemMixerSnapshot) {
        self.intensity = sanitize_unit_gain(snapshot.intensity, 0.0);
        self.master_gain = sanitize_unit_gain(snapshot.master_gain, 1.0);
        for stem_state in &snapshot.stems {
            if let Some(entry) = self.stems.get_mut(&stem_state.stem_id) {
                entry.current_gain = sanitize_unit_gain(stem_state.current_gain, 0.0);
                entry.target_gain = sanitize_unit_gain(stem_state.target_gain, 0.0);
                entry.muted = stem_state.muted;
            }
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_f32(&mut hash, self.intensity);
        fnv1a_update_f32(&mut hash, self.master_gain);
        fnv1a_update_u64(&mut hash, self.stems.len() as u64);
        for entry in self.stems.values() {
            fnv1a_update_str(&mut hash, &entry.spec.stem_id);
            fnv1a_update_str(&mut hash, &entry.spec.cue_id);
            fnv1a_update_f32(&mut hash, entry.current_gain);
            fnv1a_update_f32(&mut hash, entry.target_gain);
            fnv1a_update_u8(&mut hash, u8::from(entry.muted));
        }
        hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MusicSectionKind {
    Intro,
    Loop,
    Bridge,
    Stinger,
}

impl MusicSectionKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Intro => 0,
            Self::Loop => 1,
            Self::Bridge => 2,
            Self::Stinger => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MusicSectionSpec {
    pub section_id: String,
    pub kind: MusicSectionKind,
    pub cue_id: String,
    pub source: AudioSource,
    pub bus: AudioBus,
    pub volume: f32,
    pub loop_config: LoopConfig,
    pub duration_beats: Option<u32>,
    pub follow_up_section: Option<String>,
}

impl MusicSectionSpec {
    #[must_use]
    pub fn new(
        section_id: impl Into<String>,
        kind: MusicSectionKind,
        cue_id: impl Into<String>,
        source: AudioSource,
    ) -> Self {
        let loop_config = match kind {
            MusicSectionKind::Loop => LoopConfig::full(),
            MusicSectionKind::Intro | MusicSectionKind::Bridge | MusicSectionKind::Stinger => {
                LoopConfig::none()
            }
        };
        Self {
            section_id: section_id.into(),
            kind,
            cue_id: cue_id.into(),
            source,
            bus: AudioBus::BgmAmbience,
            volume: 1.0,
            loop_config,
            duration_beats: None,
            follow_up_section: None,
        }
    }

    #[must_use]
    pub const fn with_bus(mut self, bus: AudioBus) -> Self {
        self.bus = bus;
        self
    }

    #[must_use]
    pub const fn with_volume(mut self, volume: f32) -> Self {
        self.volume = volume;
        self
    }

    #[must_use]
    pub const fn with_loop_config(mut self, loop_config: LoopConfig) -> Self {
        self.loop_config = loop_config;
        self
    }

    #[must_use]
    pub const fn with_duration_beats(mut self, duration_beats: u32) -> Self {
        self.duration_beats = if duration_beats == 0 {
            None
        } else {
            Some(duration_beats)
        };
        self
    }

    #[must_use]
    pub fn with_follow_up_section(mut self, section_id: impl Into<String>) -> Self {
        self.follow_up_section = Some(section_id.into());
        self
    }

    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.volume = sanitize_unit_gain(self.volume, 1.0);
        self.loop_config = self.loop_config.sanitized();
        if self.duration_beats == Some(0) {
            self.duration_beats = None;
        }
        self
    }

    #[must_use]
    pub fn build_play_request(&self, volume_scale: f32) -> AudioPlayRequest {
        let effective_volume = (sanitize_unit_gain(self.volume, 1.0)
            * sanitize_unit_gain(volume_scale, 1.0))
        .clamp(0.0, 1.0);
        AudioPlayRequest::new(self.cue_id.clone(), self.bus, self.source.clone())
            .with_volume(effective_volume)
            .with_loop(self.loop_config)
            .with_pitch_jitter(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMusicTransition {
    pub seq: u64,
    pub target_section_id: String,
    pub quantize: MusicQuantize,
    pub scheduled_tick: u64,
    pub stop_previous_bus: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMusicStinger {
    pub seq: u64,
    pub section_id: String,
    pub quantize: MusicQuantize,
    pub scheduled_tick: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MusicStepOutput {
    pub clock_step: MusicClockStep,
    pub active_section: Option<String>,
    pub commands: Vec<AudioCommand>,
    pub events: Vec<AudioCommandEvent>,
    pub stem_gains: Vec<StemGainSnapshot>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MusicSchedulerSnapshot {
    pub clock: MusicClockSnapshot,
    pub stem_mixer: VerticalStemMixerSnapshot,
    pub active_section: Option<String>,
    pub active_section_start_beat: Option<u64>,
    pub pending_transition: Option<PendingMusicTransition>,
    pub pending_stingers: Vec<PendingMusicStinger>,
    pub next_transition_seq: u64,
    pub last_executed_transition_seq: u64,
    pub next_event_seq: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MusicTransitionScheduler {
    clock: MusicClock,
    stem_mixer: VerticalStemMixer,
    sections: BTreeMap<String, MusicSectionSpec>,
    active_section: Option<String>,
    active_section_start_beat: Option<u64>,
    pending_transition: Option<PendingMusicTransition>,
    pending_stingers: Vec<PendingMusicStinger>,
    next_transition_seq: u64,
    last_executed_transition_seq: u64,
    next_event_seq: u32,
}

impl Default for MusicTransitionScheduler {
    fn default() -> Self {
        Self::new(MusicClock::default())
    }
}

impl MusicTransitionScheduler {
    #[must_use]
    pub const fn new(clock: MusicClock) -> Self {
        Self {
            clock,
            stem_mixer: VerticalStemMixer::new(),
            sections: BTreeMap::new(),
            active_section: None,
            active_section_start_beat: None,
            pending_transition: None,
            pending_stingers: Vec::new(),
            next_transition_seq: 1,
            last_executed_transition_seq: 0,
            next_event_seq: 0,
        }
    }

    #[must_use]
    pub const fn clock(&self) -> &MusicClock {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut MusicClock {
        &mut self.clock
    }

    #[must_use]
    pub const fn stem_mixer(&self) -> &VerticalStemMixer {
        &self.stem_mixer
    }

    pub fn stem_mixer_mut(&mut self) -> &mut VerticalStemMixer {
        &mut self.stem_mixer
    }

    #[must_use]
    pub fn active_section(&self) -> Option<&str> {
        self.active_section.as_deref()
    }

    #[must_use]
    pub const fn pending_transition(&self) -> Option<&PendingMusicTransition> {
        self.pending_transition.as_ref()
    }

    #[must_use]
    pub fn pending_stingers(&self) -> &[PendingMusicStinger] {
        &self.pending_stingers
    }

    pub fn register_section(&mut self, spec: MusicSectionSpec) {
        let clean = spec.sanitized();
        self.sections.insert(clean.section_id.clone(), clean);
    }

    pub fn remove_section(&mut self, section_id: &str) -> bool {
        let removed = self.sections.remove(section_id).is_some();
        if self.active_section.as_deref() == Some(section_id) {
            self.active_section = None;
            self.active_section_start_beat = None;
        }
        if self
            .pending_transition
            .as_ref()
            .is_some_and(|pending| pending.target_section_id == section_id)
        {
            self.pending_transition = None;
        }
        self.pending_stingers
            .retain(|stinger| stinger.section_id != section_id);
        removed
    }

    pub fn request_transition(
        &mut self,
        target_section_id: &str,
        quantize: MusicQuantize,
    ) -> Option<PendingMusicTransition> {
        let spec = self.sections.get(target_section_id)?;
        if spec.kind == MusicSectionKind::Stinger {
            return None;
        }
        if self.pending_transition.is_none()
            && self.active_section.as_deref() == Some(target_section_id)
        {
            return None;
        }
        if let Some(existing) = &self.pending_transition
            && existing.target_section_id == target_section_id
            && existing.quantize == quantize
        {
            return Some(existing.clone());
        }

        let seq = self.next_transition_seq;
        self.next_transition_seq = self.next_transition_seq.saturating_add(1);
        let scheduled_tick = self.clock.next_quantized_tick(quantize);
        let stop_previous_bus = self.active_section.is_some();
        let pending = PendingMusicTransition {
            seq,
            target_section_id: target_section_id.to_owned(),
            quantize,
            scheduled_tick,
            stop_previous_bus,
        };
        self.pending_transition = Some(pending.clone());
        Some(pending)
    }

    pub fn trigger_stinger(
        &mut self,
        section_id: &str,
        quantize: MusicQuantize,
    ) -> Option<PendingMusicStinger> {
        let spec = self.sections.get(section_id)?;
        if spec.kind != MusicSectionKind::Stinger {
            return None;
        }
        let scheduled_tick = self.clock.next_quantized_tick(quantize);
        if let Some(existing) = self
            .pending_stingers
            .iter()
            .find(|entry| entry.section_id == section_id && entry.scheduled_tick == scheduled_tick)
        {
            return Some(existing.clone());
        }
        let seq = self.next_transition_seq;
        self.next_transition_seq = self.next_transition_seq.saturating_add(1);
        let pending = PendingMusicStinger {
            seq,
            section_id: section_id.to_owned(),
            quantize,
            scheduled_tick,
        };
        self.pending_stingers.push(pending.clone());
        self.pending_stingers
            .sort_by_key(|entry| (entry.scheduled_tick, entry.seq));
        Some(pending)
    }

    pub fn cancel_pending_transition(&mut self) -> bool {
        self.pending_transition.take().is_some()
    }

    pub fn step(&mut self, delta_ticks: u64) -> MusicStepOutput {
        let tick_rate_hz = self.clock.tick_rate_hz();
        let clock_step = self.clock.advance_ticks(delta_ticks);
        self.stem_mixer.advance_ticks(delta_ticks, tick_rate_hz);

        let now_tick = clock_step.position.elapsed_ticks;
        let now_beat = clock_step.position.total_beats;
        let mut commands = Vec::new();
        let mut events = Vec::new();

        if self.pending_transition.is_none()
            && let Some(active_id) = self.active_section.clone()
            && let Some(start_beat) = self.active_section_start_beat
            && let Some(active_spec) = self.sections.get(&active_id)
            && let Some(duration_beats) = active_spec.duration_beats
            && now_beat.saturating_sub(start_beat) >= u64::from(duration_beats)
            && let Some(follow_up_id) = active_spec.follow_up_section.clone()
            && self.sections.contains_key(&follow_up_id)
        {
            let seq = self.next_transition_seq;
            self.next_transition_seq = self.next_transition_seq.saturating_add(1);
            self.pending_transition = Some(PendingMusicTransition {
                seq,
                target_section_id: follow_up_id,
                quantize: MusicQuantize::Immediate,
                scheduled_tick: now_tick,
                stop_previous_bus: true,
            });
        }

        if let Some(pending) = self.pending_transition.clone()
            && now_tick >= pending.scheduled_tick
        {
            self.pending_transition = None;
            if pending.seq > self.last_executed_transition_seq {
                self.last_executed_transition_seq = pending.seq;
                if let Some(target_spec) = self.sections.get(&pending.target_section_id).cloned()
                    && self.active_section.as_deref() != Some(target_spec.section_id.as_str())
                {
                    if pending.stop_previous_bus {
                        let stop_cmd = AudioCommand::StopBus(target_spec.bus);
                        self.push_command(now_tick, stop_cmd, &mut commands, &mut events);
                    }
                    let play_req = target_spec.build_play_request(self.stem_mixer.master_gain());
                    self.push_command(
                        now_tick,
                        AudioCommand::Play(play_req),
                        &mut commands,
                        &mut events,
                    );
                    self.active_section = Some(target_spec.section_id);
                    self.active_section_start_beat = Some(now_beat);
                }
            }
        }

        let mut remaining_stingers = Vec::with_capacity(self.pending_stingers.len());
        let queued_stingers = std::mem::take(&mut self.pending_stingers);
        for stinger in queued_stingers {
            if now_tick >= stinger.scheduled_tick {
                if let Some(spec) = self.sections.get(&stinger.section_id).cloned() {
                    let play_req = spec.build_play_request(self.stem_mixer.master_gain());
                    self.push_command(
                        now_tick,
                        AudioCommand::Play(play_req),
                        &mut commands,
                        &mut events,
                    );
                }
            } else {
                remaining_stingers.push(stinger);
            }
        }
        self.pending_stingers = remaining_stingers;

        MusicStepOutput {
            clock_step,
            active_section: self.active_section.clone(),
            commands,
            events,
            stem_gains: self.stem_mixer.stem_gains(),
        }
    }

    fn push_command(
        &mut self,
        sim_tick: u64,
        command: AudioCommand,
        commands: &mut Vec<AudioCommand>,
        events: &mut Vec<AudioCommandEvent>,
    ) {
        let event_seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.wrapping_add(1);
        commands.push(command.clone());
        events.push(AudioCommandEvent {
            sim_tick,
            event_seq,
            command,
        });
    }

    #[must_use]
    pub fn snapshot(&self) -> MusicSchedulerSnapshot {
        MusicSchedulerSnapshot {
            clock: self.clock.snapshot(),
            stem_mixer: self.stem_mixer.snapshot(),
            active_section: self.active_section.clone(),
            active_section_start_beat: self.active_section_start_beat,
            pending_transition: self.pending_transition.clone(),
            pending_stingers: self.pending_stingers.clone(),
            next_transition_seq: self.next_transition_seq,
            last_executed_transition_seq: self.last_executed_transition_seq,
            next_event_seq: self.next_event_seq,
        }
    }

    pub fn restore(&mut self, snapshot: &MusicSchedulerSnapshot) {
        self.clock.restore(snapshot.clock);
        self.stem_mixer.restore(&snapshot.stem_mixer);
        self.active_section = snapshot.active_section.clone();
        self.active_section_start_beat = snapshot.active_section_start_beat;
        self.pending_transition = snapshot.pending_transition.clone();
        self.pending_stingers = snapshot.pending_stingers.clone();
        self.next_transition_seq = snapshot.next_transition_seq;
        self.last_executed_transition_seq = snapshot.last_executed_transition_seq;
        self.next_event_seq = snapshot.next_event_seq;
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        fnv1a_update_u64(&mut hash, self.clock.state_hash());
        fnv1a_update_u64(&mut hash, self.stem_mixer.state_hash());
        match &self.active_section {
            Some(section_id) => {
                fnv1a_update_u8(&mut hash, 1);
                fnv1a_update_str(&mut hash, section_id);
            }
            None => fnv1a_update_u8(&mut hash, 0),
        }
        match self.active_section_start_beat {
            Some(beat) => {
                fnv1a_update_u8(&mut hash, 1);
                fnv1a_update_u64(&mut hash, beat);
            }
            None => fnv1a_update_u8(&mut hash, 0),
        }
        match &self.pending_transition {
            Some(pending) => {
                fnv1a_update_u8(&mut hash, 1);
                fnv1a_update_u64(&mut hash, pending.seq);
                fnv1a_update_str(&mut hash, &pending.target_section_id);
                fnv1a_update_u8(&mut hash, pending.quantize.as_u8());
                fnv1a_update_u64(&mut hash, pending.scheduled_tick);
                fnv1a_update_u8(&mut hash, u8::from(pending.stop_previous_bus));
            }
            None => fnv1a_update_u8(&mut hash, 0),
        }
        fnv1a_update_u64(&mut hash, self.pending_stingers.len() as u64);
        for stinger in &self.pending_stingers {
            fnv1a_update_u64(&mut hash, stinger.seq);
            fnv1a_update_str(&mut hash, &stinger.section_id);
            fnv1a_update_u8(&mut hash, stinger.quantize.as_u8());
            fnv1a_update_u64(&mut hash, stinger.scheduled_tick);
        }
        fnv1a_update_u64(&mut hash, self.next_transition_seq);
        fnv1a_update_u64(&mut hash, self.last_executed_transition_seq);
        fnv1a_update_u32(&mut hash, self.next_event_seq);
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AudioBus, AudioCommand, DEFAULT_BPM_MILLI, MusicClock, MusicQuantize, MusicSectionKind,
        MusicSectionSpec, MusicStemSpec, MusicTransitionScheduler, TimeSignature,
        VerticalStemMixer,
    };
    use crate::command::AudioSource;

    fn test_audio_source(name: &str) -> AudioSource {
        AudioSource::file(format!("music/{name}.ogg"), Some(32.0))
    }

    fn build_demo_scheduler() -> MusicTransitionScheduler {
        let clock = MusicClock::from_tick_rate(60, DEFAULT_BPM_MILLI, TimeSignature::FOUR_FOUR);
        let mut scheduler = MusicTransitionScheduler::new(clock);
        scheduler.register_section(
            MusicSectionSpec::new(
                "intro",
                MusicSectionKind::Intro,
                "bgm_intro",
                test_audio_source("intro"),
            )
            .with_duration_beats(4)
            .with_follow_up_section("explore_loop"),
        );
        scheduler.register_section(MusicSectionSpec::new(
            "explore_loop",
            MusicSectionKind::Loop,
            "bgm_explore",
            test_audio_source("explore"),
        ));
        scheduler.register_section(MusicSectionSpec::new(
            "combat_bridge",
            MusicSectionKind::Bridge,
            "bgm_bridge",
            test_audio_source("bridge"),
        ));
        scheduler.register_section(MusicSectionSpec::new(
            "combat_loop",
            MusicSectionKind::Loop,
            "bgm_combat",
            test_audio_source("combat"),
        ));
        scheduler.register_section(MusicSectionSpec::new(
            "boss_stinger",
            MusicSectionKind::Stinger,
            "bgm_stinger_boss",
            test_audio_source("stinger_boss"),
        ));

        scheduler.stem_mixer_mut().upsert_stem(
            MusicStemSpec::new(
                "ambient_pad",
                "stem_pad",
                test_audio_source("stem_pad"),
                0.0,
                0.2,
            )
            .with_fade_out_range(0.6, 0.9)
            .with_fade_times(0.25, 0.5),
        );
        scheduler.stem_mixer_mut().upsert_stem(
            MusicStemSpec::new(
                "combat_drums",
                "stem_drums",
                test_audio_source("stem_drums"),
                0.3,
                0.8,
            )
            .with_fade_times(0.4, 0.4),
        );
        scheduler
    }

    #[test]
    fn music_clock_120_bpm_4_4_60hz_3600_ticks_zero_drift() {
        let mut stepped =
            MusicClock::from_tick_rate(60, DEFAULT_BPM_MILLI, TimeSignature::FOUR_FOUR);
        let mut total_crossed_beats = 0_u64;
        let mut total_crossed_bars = 0_u64;

        for _ in 0..3_600 {
            let step = stepped.advance_ticks(1);
            total_crossed_beats += step.crossed_beats;
            total_crossed_bars += step.crossed_bars;
        }

        let pos = stepped.position();
        assert_eq!(pos.elapsed_ticks, 3_600);
        assert_eq!(pos.total_beats, 120);
        assert_eq!(pos.bar, 30);
        assert_eq!(pos.beat_in_bar, 0);
        assert_eq!(pos.subdivision_in_beat, 0);
        assert_eq!(pos.beat_remainder, 0);
        assert!(pos.is_on_bar_boundary());
        assert_eq!(total_crossed_beats, 120);
        assert_eq!(total_crossed_bars, 30);

        let mut bulk = MusicClock::from_tick_rate(60, DEFAULT_BPM_MILLI, TimeSignature::FOUR_FOUR);
        bulk.advance_ticks(3_600);
        assert_eq!(stepped.position(), bulk.position());
        assert_eq!(stepped.state_hash(), bulk.state_hash());
    }

    #[test]
    fn music_clock_non_integer_ticks_per_beat_stays_exact() {
        let mut stepped = MusicClock::from_tick_rate(60, 128_000, TimeSignature::FOUR_FOUR);
        for _ in 0..3_600 {
            stepped.advance_ticks(1);
        }

        let mut bulk = MusicClock::from_tick_rate(60, 128_000, TimeSignature::FOUR_FOUR);
        bulk.advance_ticks(3_600);

        assert_eq!(stepped.position().total_beats, 128);
        assert_eq!(stepped.position().bar, 32);
        assert_eq!(stepped.position().beat_in_bar, 0);
        assert_eq!(stepped.position().beat_remainder, 0);
        assert_eq!(stepped.state_hash(), bulk.state_hash());
    }

    #[test]
    fn vertical_stem_mixer_crossfades_smoothly_by_intensity() {
        let mut mixer = VerticalStemMixer::new();
        mixer.upsert_stem(
            MusicStemSpec::new("calm_pad", "cue_pad", test_audio_source("pad"), 0.0, 0.0)
                .with_fade_out_range(0.5, 1.0)
                .with_fade_times(0.5, 0.5),
        );
        mixer.upsert_stem(
            MusicStemSpec::new(
                "battle_perc",
                "cue_perc",
                test_audio_source("perc"),
                0.25,
                0.75,
            )
            .with_fade_times(0.5, 0.5),
        );

        assert_eq!(mixer.effective_stem_gain("calm_pad"), Some(1.0));
        assert_eq!(mixer.effective_stem_gain("battle_perc"), Some(0.0));

        mixer.set_intensity(1.0);
        mixer.advance(0.25);
        let mid_pad = mixer.effective_stem_gain("calm_pad").unwrap_or(-1.0);
        let mid_perc = mixer.effective_stem_gain("battle_perc").unwrap_or(-1.0);
        assert!((mid_pad - 0.5).abs() < 1e-5);
        assert!((mid_perc - 0.5).abs() < 1e-5);

        mixer.advance(0.25);
        let end_pad = mixer.effective_stem_gain("calm_pad").unwrap_or(-1.0);
        let end_perc = mixer.effective_stem_gain("battle_perc").unwrap_or(-1.0);
        assert!(end_pad.abs() < 1e-5);
        assert!((end_perc - 1.0).abs() < 1e-5);

        mixer.set_intensity(f32::NAN);
        assert!((mixer.intensity() - 1.0).abs() < 1e-6);
    }

    #[test]
    fn transition_scheduler_quantizes_next_bar_and_stinger_and_is_idempotent() {
        let mut scheduler = build_demo_scheduler();

        let immediate = scheduler.request_transition("explore_loop", MusicQuantize::Immediate);
        assert!(immediate.is_some());
        let out0 = scheduler.step(0);
        assert_eq!(out0.active_section.as_deref(), Some("explore_loop"));
        assert_eq!(out0.commands.len(), 1);
        assert!(matches!(
            &out0.commands[0],
            AudioCommand::Play(req) if req.cue_id == "bgm_explore"
        ));

        assert!(
            scheduler
                .request_transition("explore_loop", MusicQuantize::NextBar)
                .is_none()
        );
        assert!(scheduler.step(0).commands.is_empty());

        scheduler.step(15);
        let queued = scheduler.request_transition("combat_loop", MusicQuantize::NextBar);
        assert_eq!(queued.as_ref().map(|item| item.scheduled_tick), Some(120));

        let stinger = scheduler.trigger_stinger("boss_stinger", MusicQuantize::NextBeat);
        assert_eq!(stinger.as_ref().map(|item| item.scheduled_tick), Some(30));

        let mut stinger_fired_tick = None;
        let mut combat_fired_tick = None;
        for _ in 15..125 {
            let out = scheduler.step(1);
            let tick = out.clock_step.position.elapsed_ticks;
            for cmd in &out.commands {
                match cmd {
                    AudioCommand::Play(req) if req.cue_id == "bgm_stinger_boss" => {
                        assert!(stinger_fired_tick.is_none());
                        stinger_fired_tick = Some(tick);
                    }
                    AudioCommand::Play(req) if req.cue_id == "bgm_combat" => {
                        assert!(combat_fired_tick.is_none());
                        combat_fired_tick = Some(tick);
                    }
                    AudioCommand::StopBus(AudioBus::BgmAmbience) => {
                        assert_eq!(tick, 120);
                    }
                    _ => {}
                }
            }
        }

        assert_eq!(stinger_fired_tick, Some(30));
        assert_eq!(combat_fired_tick, Some(120));
        assert_eq!(scheduler.active_section(), Some("combat_loop"));
    }

    #[test]
    fn intro_auto_follows_up_to_loop_at_exact_duration_beats() {
        let mut scheduler = build_demo_scheduler();
        assert!(
            scheduler
                .request_transition("intro", MusicQuantize::Immediate)
                .is_some()
        );
        let start = scheduler.step(0);
        assert_eq!(start.active_section.as_deref(), Some("intro"));

        let mut switched_tick = None;
        for _ in 0..130 {
            let out = scheduler.step(1);
            if out
                .commands
                .iter()
                .any(|cmd| matches!(cmd, AudioCommand::Play(req) if req.cue_id == "bgm_explore"))
            {
                switched_tick = Some(out.clock_step.position.elapsed_ticks);
            }
        }
        assert_eq!(switched_tick, Some(120));
        assert_eq!(scheduler.active_section(), Some("explore_loop"));
    }

    #[test]
    fn music_scheduler_snapshot_restore_and_dual_run_hash_match() {
        fn run_scenario(with_snapshot_restore: bool) -> (u64, Vec<AudioCommand>) {
            let mut scheduler = build_demo_scheduler();
            let mut recorded = Vec::new();
            scheduler.request_transition("explore_loop", MusicQuantize::Immediate);
            recorded.extend(scheduler.step(0).commands);

            for tick in 0..240_u64 {
                if tick == 20 {
                    scheduler.stem_mixer_mut().set_intensity(0.75);
                    scheduler.request_transition("combat_loop", MusicQuantize::NextBar);
                }
                if tick == 45 {
                    scheduler.trigger_stinger("boss_stinger", MusicQuantize::NextBeat);
                }
                if with_snapshot_restore && tick == 90 {
                    let snap = scheduler.snapshot();
                    let mut restored = build_demo_scheduler();
                    restored.restore(&snap);
                    assert_eq!(restored.state_hash(), scheduler.state_hash());
                    scheduler = restored;
                }
                if tick == 150 {
                    scheduler.stem_mixer_mut().set_intensity(0.15);
                }
                recorded.extend(scheduler.step(1).commands);
            }
            (scheduler.state_hash(), recorded)
        }

        let (hash_a, cmds_a) = run_scenario(false);
        let (hash_b, cmds_b) = run_scenario(false);
        let (hash_restored, cmds_restored) = run_scenario(true);

        assert_eq!(hash_a, hash_b);
        assert_eq!(cmds_a, cmds_b);
        assert_eq!(hash_a, hash_restored);
        assert_eq!(cmds_a, cmds_restored);
    }
}
