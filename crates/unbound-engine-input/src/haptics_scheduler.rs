use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::gamepad::{GamepadBackend, RumbleHandle};
use crate::haptics::{RumbleEnvelope, RumbleMotorLevel};
use crate::player_router::{
    DeviceAssignment, MAX_PLAYER_SLOTS, MIN_PLAYER_SLOTS, PlayerInputRouter, PlayerSlot,
    SlotConnectionState,
};
use crate::types::{GamepadId, canonical_f32};

pub const DEFAULT_MAX_EVENTS_PER_SLOT: usize = 16;
pub const DEFAULT_DUCKING_GAIN: f32 = 0.25;
pub const DEFAULT_DUCKING_PRIORITY_THRESHOLD: u8 = 160;
pub const DEFAULT_PAUSE_TIMEOUT_TICKS: u32 = 300;

const DOMAIN_HAPTICS_SCHEDULER_STATE: &[u8] = b"unbound.input.haptics_scheduler.v1";
const DOMAIN_HAPTICS_EVENT_ID: &[u8] = b"unbound.input.haptics_scheduler.event_id.v1";

#[inline]
fn sanitize_unit_f32(value: f32) -> f32 {
    if value.is_finite() {
        canonical_f32(value.clamp(0.0, 1.0))
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HapticEventId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdsrEnvelope {
    pub attack_ticks: u32,
    pub decay_ticks: u32,
    pub sustain_ticks: u32,
    pub sustain_level: f32,
    pub release_ticks: u32,
}

impl Default for AdsrEnvelope {
    fn default() -> Self {
        Self {
            attack_ticks: 0,
            decay_ticks: 0,
            sustain_ticks: 1,
            sustain_level: 1.0,
            release_ticks: 0,
        }
    }
}

impl AdsrEnvelope {
    #[must_use]
    pub fn new(
        attack_ticks: u32,
        decay_ticks: u32,
        sustain_ticks: u32,
        sustain_level: f32,
        release_ticks: u32,
    ) -> Self {
        Self {
            attack_ticks,
            decay_ticks,
            sustain_ticks,
            sustain_level: sanitize_unit_f32(sustain_level),
            release_ticks,
        }
    }

    #[must_use]
    pub fn total_duration_ticks(&self) -> u32 {
        self.attack_ticks
            .saturating_add(self.decay_ticks)
            .saturating_add(self.sustain_ticks)
            .saturating_add(self.release_ticks)
    }

    #[must_use]
    pub fn evaluate(&self, elapsed_ticks: u32) -> f32 {
        let total = self.total_duration_ticks();
        if total == 0 || elapsed_ticks >= total {
            return 0.0;
        }
        let sustain = sanitize_unit_f32(self.sustain_level);
        if elapsed_ticks < self.attack_ticks {
            let progress = (elapsed_ticks.saturating_add(1) as f32) / (self.attack_ticks as f32);
            return sanitize_unit_f32(progress);
        }
        let after_attack = elapsed_ticks.saturating_sub(self.attack_ticks);
        if after_attack < self.decay_ticks {
            let progress = (after_attack.saturating_add(1) as f32) / (self.decay_ticks as f32);
            return sanitize_unit_f32(1.0 + (sustain - 1.0) * progress);
        }
        let after_decay = after_attack.saturating_sub(self.decay_ticks);
        if after_decay < self.sustain_ticks {
            return sustain;
        }
        let after_sustain = after_decay.saturating_sub(self.sustain_ticks);
        if self.release_ticks == 0 || after_sustain >= self.release_ticks {
            return 0.0;
        }
        let release_start = if self.decay_ticks == 0 && self.sustain_ticks == 0 {
            1.0
        } else {
            sustain
        };
        let remaining = 1.0 - (after_sustain as f32 / self.release_ticks as f32);
        sanitize_unit_f32(release_start * remaining)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.attack_ticks);
        hasher.write_u32(self.decay_ticks);
        hasher.write_u32(self.sustain_ticks);
        hasher.write_f32(sanitize_unit_f32(self.sustain_level));
        hasher.write_u32(self.release_ticks);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct WaveformKeyframe {
    pub tick_offset: u32,
    pub strong: f32,
    pub weak: f32,
}

impl WaveformKeyframe {
    #[must_use]
    pub fn new(tick_offset: u32, strong: f32, weak: f32) -> Self {
        Self {
            tick_offset,
            strong: sanitize_unit_f32(strong),
            weak: sanitize_unit_f32(weak),
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.tick_offset);
        hasher.write_f32(sanitize_unit_f32(self.strong));
        hasher.write_f32(sanitize_unit_f32(self.weak));
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct KeyframeWaveform {
    keyframes: Vec<WaveformKeyframe>,
    duration_ticks: u32,
}

impl KeyframeWaveform {
    #[must_use]
    pub fn new(keyframes: Vec<WaveformKeyframe>, duration_ticks: u32) -> Self {
        let mut by_tick: BTreeMap<u32, (f32, f32)> = BTreeMap::new();
        for kf in keyframes {
            let strong = sanitize_unit_f32(kf.strong);
            let weak = sanitize_unit_f32(kf.weak);
            by_tick
                .entry(kf.tick_offset)
                .and_modify(|entry| {
                    if strong > entry.0 {
                        entry.0 = strong;
                    }
                    if weak > entry.1 {
                        entry.1 = weak;
                    }
                })
                .or_insert((strong, weak));
        }
        let normalized: Vec<WaveformKeyframe> = by_tick
            .into_iter()
            .map(|(tick_offset, (strong, weak))| WaveformKeyframe {
                tick_offset,
                strong,
                weak,
            })
            .collect();
        let inferred_duration = normalized
            .last()
            .map_or(0, |last| last.tick_offset.saturating_add(1));
        let final_duration = if duration_ticks == 0 {
            inferred_duration
        } else {
            duration_ticks
        };
        Self {
            keyframes: normalized,
            duration_ticks: final_duration,
        }
    }

    #[must_use]
    pub fn keyframes(&self) -> &[WaveformKeyframe] {
        &self.keyframes
    }

    #[must_use]
    pub const fn duration_ticks(&self) -> u32 {
        self.duration_ticks
    }

    #[must_use]
    pub fn evaluate(&self, elapsed_ticks: u32) -> RumbleMotorLevel {
        if self.duration_ticks == 0
            || elapsed_ticks >= self.duration_ticks
            || self.keyframes.is_empty()
        {
            return RumbleMotorLevel::ZERO;
        }
        let Some(first) = self.keyframes.first() else {
            return RumbleMotorLevel::ZERO;
        };
        if elapsed_ticks <= first.tick_offset {
            return if elapsed_ticks == first.tick_offset {
                RumbleMotorLevel::new(first.strong, first.weak)
            } else {
                RumbleMotorLevel::ZERO
            };
        }
        let Some(last) = self.keyframes.last() else {
            return RumbleMotorLevel::ZERO;
        };
        if elapsed_ticks >= last.tick_offset {
            return RumbleMotorLevel::new(last.strong, last.weak);
        }
        let idx = self
            .keyframes
            .partition_point(|kf| kf.tick_offset <= elapsed_ticks);
        let prev = &self.keyframes[idx.saturating_sub(1)];
        let next = &self.keyframes[idx];
        if prev.tick_offset == elapsed_ticks || next.tick_offset <= prev.tick_offset {
            return RumbleMotorLevel::new(prev.strong, prev.weak);
        }
        let span = next.tick_offset.saturating_sub(prev.tick_offset);
        let t = (elapsed_ticks.saturating_sub(prev.tick_offset) as f32) / (span as f32);
        let strong = sanitize_unit_f32(prev.strong + (next.strong - prev.strong) * t);
        let weak = sanitize_unit_f32(prev.weak + (next.weak - prev.weak) * t);
        RumbleMotorLevel::new(strong, weak)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.duration_ticks);
        hasher.write_u64(self.keyframes.len() as u64);
        for kf in &self.keyframes {
            kf.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum HapticWaveform {
    Adsr {
        strong_peak: f32,
        weak_peak: f32,
        envelope: AdsrEnvelope,
    },
    Keyframes(KeyframeWaveform),
    Constant {
        strong: f32,
        weak: f32,
        duration_ticks: u32,
    },
    Pulse {
        strong: f32,
        weak: f32,
        on_ticks: u32,
        off_ticks: u32,
        duration_ticks: u32,
    },
    Legacy {
        strong: f32,
        weak: f32,
        duration_ticks: u32,
        envelope: RumbleEnvelope,
    },
}

impl HapticWaveform {
    #[must_use]
    pub fn adsr(strong_peak: f32, weak_peak: f32, envelope: AdsrEnvelope) -> Self {
        Self::Adsr {
            strong_peak: sanitize_unit_f32(strong_peak),
            weak_peak: sanitize_unit_f32(weak_peak),
            envelope: AdsrEnvelope::new(
                envelope.attack_ticks,
                envelope.decay_ticks,
                envelope.sustain_ticks,
                envelope.sustain_level,
                envelope.release_ticks,
            ),
        }
    }

    #[must_use]
    pub fn keyframes(keyframes: Vec<WaveformKeyframe>, duration_ticks: u32) -> Self {
        Self::Keyframes(KeyframeWaveform::new(keyframes, duration_ticks))
    }

    #[must_use]
    pub fn constant(strong: f32, weak: f32, duration_ticks: u32) -> Self {
        Self::Constant {
            strong: sanitize_unit_f32(strong),
            weak: sanitize_unit_f32(weak),
            duration_ticks,
        }
    }

    #[must_use]
    pub fn pulse(
        strong: f32,
        weak: f32,
        on_ticks: u32,
        off_ticks: u32,
        duration_ticks: u32,
    ) -> Self {
        Self::Pulse {
            strong: sanitize_unit_f32(strong),
            weak: sanitize_unit_f32(weak),
            on_ticks,
            off_ticks,
            duration_ticks,
        }
    }

    #[must_use]
    pub fn legacy(strong: f32, weak: f32, duration_ticks: u32, envelope: RumbleEnvelope) -> Self {
        Self::Legacy {
            strong: sanitize_unit_f32(strong),
            weak: sanitize_unit_f32(weak),
            duration_ticks,
            envelope,
        }
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        match self {
            Self::Adsr {
                strong_peak,
                weak_peak,
                envelope,
            } => Self::adsr(*strong_peak, *weak_peak, *envelope),
            Self::Keyframes(wf) => Self::Keyframes(KeyframeWaveform::new(
                wf.keyframes.clone(),
                wf.duration_ticks,
            )),
            Self::Constant {
                strong,
                weak,
                duration_ticks,
            } => Self::constant(*strong, *weak, *duration_ticks),
            Self::Pulse {
                strong,
                weak,
                on_ticks,
                off_ticks,
                duration_ticks,
            } => Self::pulse(*strong, *weak, *on_ticks, *off_ticks, *duration_ticks),
            Self::Legacy {
                strong,
                weak,
                duration_ticks,
                envelope,
            } => Self::legacy(*strong, *weak, *duration_ticks, *envelope),
        }
    }

    #[must_use]
    pub fn duration_ticks(&self) -> u32 {
        match self {
            Self::Adsr { envelope, .. } => envelope.total_duration_ticks(),
            Self::Keyframes(wf) => wf.duration_ticks(),
            Self::Constant { duration_ticks, .. }
            | Self::Pulse { duration_ticks, .. }
            | Self::Legacy { duration_ticks, .. } => *duration_ticks,
        }
    }

    #[must_use]
    pub fn is_effective(&self) -> bool {
        if self.duration_ticks() == 0 {
            return false;
        }
        match self {
            Self::Adsr {
                strong_peak,
                weak_peak,
                ..
            } => sanitize_unit_f32(*strong_peak) > 0.0 || sanitize_unit_f32(*weak_peak) > 0.0,
            Self::Keyframes(wf) => wf
                .keyframes()
                .iter()
                .any(|kf| sanitize_unit_f32(kf.strong) > 0.0 || sanitize_unit_f32(kf.weak) > 0.0),
            Self::Constant { strong, weak, .. } | Self::Legacy { strong, weak, .. } => {
                sanitize_unit_f32(*strong) > 0.0 || sanitize_unit_f32(*weak) > 0.0
            }
            Self::Pulse {
                strong,
                weak,
                on_ticks,
                ..
            } => {
                *on_ticks > 0
                    && (sanitize_unit_f32(*strong) > 0.0 || sanitize_unit_f32(*weak) > 0.0)
            }
        }
    }

    #[must_use]
    pub fn evaluate(&self, elapsed_ticks: u32) -> RumbleMotorLevel {
        let duration = self.duration_ticks();
        if duration == 0 || elapsed_ticks >= duration {
            return RumbleMotorLevel::ZERO;
        }
        match self {
            Self::Adsr {
                strong_peak,
                weak_peak,
                envelope,
            } => {
                let factor = envelope.evaluate(elapsed_ticks);
                RumbleMotorLevel::new(
                    sanitize_unit_f32(*strong_peak) * factor,
                    sanitize_unit_f32(*weak_peak) * factor,
                )
            }
            Self::Keyframes(wf) => wf.evaluate(elapsed_ticks),
            Self::Constant { strong, weak, .. } => {
                RumbleMotorLevel::new(sanitize_unit_f32(*strong), sanitize_unit_f32(*weak))
            }
            Self::Pulse {
                strong,
                weak,
                on_ticks,
                off_ticks,
                ..
            } => {
                if *on_ticks == 0 {
                    return RumbleMotorLevel::ZERO;
                }
                let period = on_ticks.saturating_add(*off_ticks).max(1);
                if (elapsed_ticks % period) < *on_ticks {
                    RumbleMotorLevel::new(sanitize_unit_f32(*strong), sanitize_unit_f32(*weak))
                } else {
                    RumbleMotorLevel::ZERO
                }
            }
            Self::Legacy {
                strong,
                weak,
                duration_ticks,
                envelope,
            } => {
                let factor = envelope.evaluate(elapsed_ticks, *duration_ticks);
                RumbleMotorLevel::new(
                    sanitize_unit_f32(*strong) * factor,
                    sanitize_unit_f32(*weak) * factor,
                )
            }
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Adsr {
                strong_peak,
                weak_peak,
                envelope,
            } => {
                hasher.write_bytes(&[0]);
                hasher.write_f32(sanitize_unit_f32(*strong_peak));
                hasher.write_f32(sanitize_unit_f32(*weak_peak));
                envelope.write_blake3(hasher);
            }
            Self::Keyframes(wf) => {
                hasher.write_bytes(&[1]);
                wf.write_blake3(hasher);
            }
            Self::Constant {
                strong,
                weak,
                duration_ticks,
            } => {
                hasher.write_bytes(&[2]);
                hasher.write_f32(sanitize_unit_f32(*strong));
                hasher.write_f32(sanitize_unit_f32(*weak));
                hasher.write_u32(*duration_ticks);
            }
            Self::Pulse {
                strong,
                weak,
                on_ticks,
                off_ticks,
                duration_ticks,
            } => {
                hasher.write_bytes(&[3]);
                hasher.write_f32(sanitize_unit_f32(*strong));
                hasher.write_f32(sanitize_unit_f32(*weak));
                hasher.write_u32(*on_ticks);
                hasher.write_u32(*off_ticks);
                hasher.write_u32(*duration_ticks);
            }
            Self::Legacy {
                strong,
                weak,
                duration_ticks,
                envelope,
            } => {
                hasher.write_bytes(&[4, envelope.tag_u8()]);
                hasher.write_f32(sanitize_unit_f32(*strong));
                hasher.write_f32(sanitize_unit_f32(*weak));
                hasher.write_u32(*duration_ticks);
                if let RumbleEnvelope::Pulse {
                    on_ticks,
                    off_ticks,
                } = *envelope
                {
                    hasher.write_u32(on_ticks);
                    hasher.write_u32(off_ticks);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HapticChannel {
    System,
    #[default]
    Combat,
    Movement,
    Ambient,
    Custom(u16),
}

impl HapticChannel {
    pub fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::System => hasher.write_bytes(&[0]),
            Self::Combat => hasher.write_bytes(&[1]),
            Self::Movement => hasher.write_bytes(&[2]),
            Self::Ambient => hasher.write_bytes(&[3]),
            Self::Custom(id) => {
                hasher.write_bytes(&[4]);
                hasher.write_u32(u32::from(id));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HapticMixMode {
    #[default]
    Max,
    AdditiveClamped,
    PriorityDominant,
}

impl HapticMixMode {
    const fn tag_u8(self) -> u8 {
        match self {
            Self::Max => 0,
            Self::AdditiveClamped => 1,
            Self::PriorityDominant => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PriorityDuckingConfig {
    pub enabled: bool,
    pub priority_threshold: u8,
    pub min_priority_gap: u8,
    pub ducking_gain: f32,
}

impl Default for PriorityDuckingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            priority_threshold: DEFAULT_DUCKING_PRIORITY_THRESHOLD,
            min_priority_gap: 1,
            ducking_gain: DEFAULT_DUCKING_GAIN,
        }
    }
}

impl PriorityDuckingConfig {
    #[must_use]
    pub fn new(
        enabled: bool,
        priority_threshold: u8,
        min_priority_gap: u8,
        ducking_gain: f32,
    ) -> Self {
        Self {
            enabled,
            priority_threshold,
            min_priority_gap,
            ducking_gain: sanitize_unit_f32(ducking_gain),
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[
            u8::from(self.enabled),
            self.priority_threshold,
            self.min_priority_gap,
        ]);
        hasher.write_f32(sanitize_unit_f32(self.ducking_gain));
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlotHapticLimiter {
    pub enabled: bool,
    pub gain: f32,
    pub max_strong: f32,
    pub max_weak: f32,
}

impl Default for SlotHapticLimiter {
    fn default() -> Self {
        Self {
            enabled: true,
            gain: 1.0,
            max_strong: 1.0,
            max_weak: 1.0,
        }
    }
}

impl SlotHapticLimiter {
    #[must_use]
    pub fn new(gain: f32, max_strong: f32, max_weak: f32) -> Self {
        Self {
            enabled: true,
            gain: sanitize_unit_f32(gain),
            max_strong: sanitize_unit_f32(max_strong),
            max_weak: sanitize_unit_f32(max_weak),
        }
    }

    #[must_use]
    pub const fn muted() -> Self {
        Self {
            enabled: false,
            gain: 0.0,
            max_strong: 0.0,
            max_weak: 0.0,
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            enabled: self.enabled,
            gain: sanitize_unit_f32(self.gain),
            max_strong: sanitize_unit_f32(self.max_strong),
            max_weak: sanitize_unit_f32(self.max_weak),
        }
    }

    #[must_use]
    pub fn apply(self, level: RumbleMotorLevel, global_intensity: f32) -> RumbleMotorLevel {
        if !self.enabled {
            return RumbleMotorLevel::ZERO;
        }
        let scale = sanitize_unit_f32(self.gain) * sanitize_unit_f32(global_intensity);
        let max_s = sanitize_unit_f32(self.max_strong);
        let max_w = sanitize_unit_f32(self.max_weak);
        let strong = sanitize_unit_f32(sanitize_unit_f32(level.strong) * scale).min(max_s);
        let weak = sanitize_unit_f32(sanitize_unit_f32(level.weak) * scale).min(max_w);
        RumbleMotorLevel::new(strong, weak)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[u8::from(self.enabled)]);
        hasher.write_f32(sanitize_unit_f32(self.gain));
        hasher.write_f32(sanitize_unit_f32(self.max_strong));
        hasher.write_f32(sanitize_unit_f32(self.max_weak));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HapticDisconnectPolicy {
    SilenceAndCancel,
    SilenceAndPause { max_pause_ticks: u32 },
    SilenceAndMigrate { fallback_slot: PlayerSlot },
}

impl Default for HapticDisconnectPolicy {
    fn default() -> Self {
        Self::SilenceAndPause {
            max_pause_ticks: DEFAULT_PAUSE_TIMEOUT_TICKS,
        }
    }
}

impl HapticDisconnectPolicy {
    pub fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::SilenceAndCancel => hasher.write_bytes(&[0]),
            Self::SilenceAndPause { max_pause_ticks } => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(max_pause_ticks);
            }
            Self::SilenceAndMigrate { fallback_slot } => {
                hasher.write_bytes(&[2, fallback_slot.index()]);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HotplugReassignPolicy {
    Manual,
    #[default]
    ReclaimDisconnectedSlot,
    ReclaimOrLowestFreeSlot,
}

impl HotplugReassignPolicy {
    const fn tag_u8(self) -> u8 {
        match self {
            Self::Manual => 0,
            Self::ReclaimDisconnectedSlot => 1,
            Self::ReclaimOrLowestFreeSlot => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HapticSchedulerConfig {
    pub max_slots: u8,
    pub max_events_per_slot: usize,
    pub mix_mode: HapticMixMode,
    pub ducking: PriorityDuckingConfig,
    pub disconnect_policy: HapticDisconnectPolicy,
    pub hotplug_policy: HotplugReassignPolicy,
}

impl Default for HapticSchedulerConfig {
    fn default() -> Self {
        Self {
            max_slots: MAX_PLAYER_SLOTS,
            max_events_per_slot: DEFAULT_MAX_EVENTS_PER_SLOT,
            mix_mode: HapticMixMode::Max,
            ducking: PriorityDuckingConfig::default(),
            disconnect_policy: HapticDisconnectPolicy::default(),
            hotplug_policy: HotplugReassignPolicy::default(),
        }
    }
}

impl HapticSchedulerConfig {
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.max_slots = self.max_slots.clamp(MIN_PLAYER_SLOTS, MAX_PLAYER_SLOTS);
        self.max_events_per_slot = self.max_events_per_slot.max(1);
        self.ducking.ducking_gain = sanitize_unit_f32(self.ducking.ducking_gain);
        self
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[
            self.max_slots,
            self.mix_mode.tag_u8(),
            self.hotplug_policy.tag_u8(),
        ]);
        hasher.write_u64(self.max_events_per_slot as u64);
        self.ducking.write_blake3(hasher);
        self.disconnect_policy.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HapticEventRequest {
    pub slot: PlayerSlot,
    pub channel: HapticChannel,
    pub priority: u8,
    pub tag: Option<u32>,
    pub explicit_id: Option<HapticEventId>,
    pub waveform: HapticWaveform,
}

impl HapticEventRequest {
    #[must_use]
    pub fn new(slot: PlayerSlot, waveform: HapticWaveform) -> Self {
        Self {
            slot,
            channel: HapticChannel::Combat,
            priority: 128,
            tag: None,
            explicit_id: None,
            waveform: waveform.sanitized(),
        }
    }

    #[must_use]
    pub const fn with_channel(mut self, channel: HapticChannel) -> Self {
        self.channel = channel;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub const fn with_tag(mut self, tag: u32) -> Self {
        self.tag = Some(tag);
        self
    }

    #[must_use]
    pub const fn with_explicit_id(mut self, id: HapticEventId) -> Self {
        self.explicit_id = Some(id);
        self
    }

    fn derive_canonical_id(&self, start_tick: u64, salt: u32) -> HapticEventId {
        if let Some(explicit) = self.explicit_id {
            return explicit;
        }
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DOMAIN_HAPTICS_EVENT_ID);
        hasher.write_bytes(&[self.slot.index(), self.priority]);
        self.channel.write_blake3(&mut hasher);
        match self.tag {
            Some(tag) => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(tag);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(start_tick);
        hasher.write_u32(salt);
        self.waveform.write_blake3(&mut hasher);
        let digest = hasher.finalize();
        let id = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        HapticEventId(id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotBindingState {
    Connected(GamepadId),
    Disconnected {
        last_gamepad: GamepadId,
        disconnected_at_tick: u64,
    },
}

impl SlotBindingState {
    pub fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Connected(gid) => {
                hasher.write_bytes(&[0]);
                hasher.write_u32(gid.0);
            }
            Self::Disconnected {
                last_gamepad,
                disconnected_at_tick,
            } => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(last_gamepad.0);
                hasher.write_u64(disconnected_at_tick);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapticSchedulerEvent {
    EventScheduled {
        tick: u64,
        slot: PlayerSlot,
        event_id: HapticEventId,
        priority: u8,
    },
    EventPreempted {
        tick: u64,
        slot: PlayerSlot,
        evicted_id: HapticEventId,
        evicted_priority: u8,
        incoming_id: HapticEventId,
        incoming_priority: u8,
    },
    EventRejected {
        tick: u64,
        slot: PlayerSlot,
        event_id: HapticEventId,
        priority: u8,
    },
    GamepadBound {
        tick: u64,
        slot: PlayerSlot,
        gamepad: GamepadId,
    },
    GamepadReassigned {
        tick: u64,
        slot: PlayerSlot,
        previous_gamepad: Option<GamepadId>,
        new_gamepad: GamepadId,
    },
    GamepadDisconnected {
        tick: u64,
        slot: PlayerSlot,
        gamepad: GamepadId,
        cancelled_events: u32,
        paused_events: u32,
        migrated_events: u32,
    },
    GamepadReconnected {
        tick: u64,
        slot: PlayerSlot,
        gamepad: GamepadId,
        resumed_events: u32,
    },
    PausedEventsExpired {
        tick: u64,
        slot: PlayerSlot,
        expired_count: u32,
    },
    StoppedAll {
        tick: u64,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct ScheduledHapticEvent {
    id: HapticEventId,
    slot: PlayerSlot,
    channel: HapticChannel,
    priority: u8,
    tag: Option<u32>,
    start_tick: u64,
    paused_at_tick: Option<u64>,
    accumulated_paused_ticks: u64,
    waveform: HapticWaveform,
}

impl ScheduledHapticEvent {
    fn elapsed_ticks_at(&self, tick: u64) -> Option<u32> {
        let effective_tick = self.paused_at_tick.unwrap_or(tick);
        let active_start = self
            .start_tick
            .saturating_add(self.accumulated_paused_ticks);
        if effective_tick < active_start {
            return None;
        }
        let elapsed = effective_tick.saturating_sub(active_start);
        Some(u32::try_from(elapsed).unwrap_or(u32::MAX))
    }

    fn is_expired_at(&self, tick: u64) -> bool {
        if self.paused_at_tick.is_some() {
            return false;
        }
        let duration = self.waveform.duration_ticks();
        if duration == 0 {
            return true;
        }
        let Some(elapsed) = self.elapsed_ticks_at(tick) else {
            return false;
        };
        elapsed >= duration
    }

    fn pause_at(&mut self, tick: u64) -> bool {
        if self.paused_at_tick.is_none() {
            self.paused_at_tick = Some(tick);
            true
        } else {
            false
        }
    }

    fn resume_at(&mut self, tick: u64) -> bool {
        if let Some(paused_at) = self.paused_at_tick.take() {
            let paused_span = tick.saturating_sub(paused_at);
            self.accumulated_paused_ticks =
                self.accumulated_paused_ticks.saturating_add(paused_span);
            true
        } else {
            false
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.0);
        hasher.write_bytes(&[self.slot.index(), self.priority]);
        self.channel.write_blake3(hasher);
        match self.tag {
            Some(tag) => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(tag);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(self.start_tick);
        match self.paused_at_tick {
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(self.accumulated_paused_ticks);
        self.waveform.write_blake3(hasher);
    }
}

#[derive(Debug, Clone)]
struct SchedulerPieSnapshot {
    config: HapticSchedulerConfig,
    enabled: bool,
    global_intensity: f32,
    last_tick: Option<u64>,
    slot_limiters: BTreeMap<PlayerSlot, SlotHapticLimiter>,
    slot_bindings: BTreeMap<PlayerSlot, SlotBindingState>,
    slot_events: BTreeMap<PlayerSlot, BTreeMap<HapticEventId, ScheduledHapticEvent>>,
    current_slot_levels: BTreeMap<PlayerSlot, RumbleMotorLevel>,
    current_gamepad_levels: BTreeMap<GamepadId, RumbleMotorLevel>,
    pending_stop_gamepads: BTreeSet<GamepadId>,
}

#[derive(Debug, Clone)]
pub struct HapticWaveformScheduler {
    config: HapticSchedulerConfig,
    enabled: bool,
    global_intensity: f32,
    last_tick: Option<u64>,
    slot_limiters: BTreeMap<PlayerSlot, SlotHapticLimiter>,
    slot_bindings: BTreeMap<PlayerSlot, SlotBindingState>,
    slot_events: BTreeMap<PlayerSlot, BTreeMap<HapticEventId, ScheduledHapticEvent>>,
    current_slot_levels: BTreeMap<PlayerSlot, RumbleMotorLevel>,
    current_gamepad_levels: BTreeMap<GamepadId, RumbleMotorLevel>,
    pending_stop_gamepads: BTreeSet<GamepadId>,
    backend_handles: BTreeMap<GamepadId, (RumbleHandle, RumbleMotorLevel)>,
    events: Vec<HapticSchedulerEvent>,
    pie_snapshot: Option<SchedulerPieSnapshot>,
}

impl Default for HapticWaveformScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl HapticWaveformScheduler {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(HapticSchedulerConfig::default())
    }

    #[must_use]
    pub fn with_config(config: HapticSchedulerConfig) -> Self {
        Self {
            config: config.sanitized(),
            enabled: true,
            global_intensity: 1.0,
            last_tick: None,
            slot_limiters: BTreeMap::new(),
            slot_bindings: BTreeMap::new(),
            slot_events: BTreeMap::new(),
            current_slot_levels: BTreeMap::new(),
            current_gamepad_levels: BTreeMap::new(),
            pending_stop_gamepads: BTreeSet::new(),
            backend_handles: BTreeMap::new(),
            events: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> HapticSchedulerConfig {
        self.config
    }

    pub fn set_config(&mut self, config: HapticSchedulerConfig) {
        self.config = config.sanitized();
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.mark_all_active_gamepads_for_stop();
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_global_intensity(&mut self, intensity: f32) {
        self.global_intensity = sanitize_unit_f32(intensity);
        if self.global_intensity == 0.0 {
            self.mark_all_active_gamepads_for_stop();
        }
    }

    #[must_use]
    pub const fn global_intensity(&self) -> f32 {
        self.global_intensity
    }

    pub fn set_slot_limiter(&mut self, slot: PlayerSlot, limiter: SlotHapticLimiter) {
        if !self.is_slot_allowed(slot) {
            return;
        }
        let sanitized = limiter.sanitized();
        if sanitized == SlotHapticLimiter::default() {
            self.slot_limiters.remove(&slot);
        } else {
            self.slot_limiters.insert(slot, sanitized);
        }
    }

    #[must_use]
    pub fn slot_limiter(&self, slot: PlayerSlot) -> SlotHapticLimiter {
        self.slot_limiters.get(&slot).copied().unwrap_or_default()
    }

    pub fn clear_slot_limiter(&mut self, slot: PlayerSlot) {
        self.slot_limiters.remove(&slot);
    }

    #[must_use]
    pub fn slot_binding(&self, slot: PlayerSlot) -> Option<SlotBindingState> {
        self.slot_bindings.get(&slot).copied()
    }

    #[must_use]
    pub fn connected_gamepad_for_slot(&self, slot: PlayerSlot) -> Option<GamepadId> {
        match self.slot_bindings.get(&slot) {
            Some(SlotBindingState::Connected(gid)) => Some(*gid),
            _ => None,
        }
    }

    #[must_use]
    pub fn slot_for_gamepad(&self, gamepad: GamepadId) -> Option<PlayerSlot> {
        for (&slot, &state) in &self.slot_bindings {
            if state == SlotBindingState::Connected(gamepad) {
                return Some(slot);
            }
        }
        None
    }

    pub fn bind_gamepad(
        &mut self,
        tick: u64,
        slot: PlayerSlot,
        gamepad: GamepadId,
    ) -> Option<GamepadId> {
        if !self.is_slot_allowed(slot) {
            return None;
        }
        self.detach_gamepad_from_other_slots(slot, gamepad);
        let previous = match self
            .slot_bindings
            .insert(slot, SlotBindingState::Connected(gamepad))
        {
            Some(SlotBindingState::Connected(prev)) if prev != gamepad => {
                self.silence_gamepad(prev);
                Some(prev)
            }
            Some(SlotBindingState::Disconnected { last_gamepad, .. }) => {
                if last_gamepad != gamepad {
                    self.silence_gamepad(last_gamepad);
                }
                Some(last_gamepad)
            }
            _ => None,
        };
        let resumed = self.resume_slot_events(slot, tick);
        if resumed > 0 {
            self.events.push(HapticSchedulerEvent::GamepadReconnected {
                tick,
                slot,
                gamepad,
                resumed_events: resumed,
            });
        } else {
            self.events.push(HapticSchedulerEvent::GamepadBound {
                tick,
                slot,
                gamepad,
            });
        }
        previous
    }

    pub fn unbind_slot(&mut self, slot: PlayerSlot) -> Option<GamepadId> {
        let removed = self.slot_bindings.remove(&slot);
        self.current_slot_levels.remove(&slot);
        match removed {
            Some(SlotBindingState::Connected(gid)) => {
                self.silence_gamepad(gid);
                Some(gid)
            }
            Some(SlotBindingState::Disconnected { last_gamepad, .. }) => {
                self.silence_gamepad(last_gamepad);
                Some(last_gamepad)
            }
            None => None,
        }
    }

    pub fn reassign_gamepad(
        &mut self,
        tick: u64,
        slot: PlayerSlot,
        new_gamepad: GamepadId,
    ) -> Option<GamepadId> {
        if !self.is_slot_allowed(slot) {
            return None;
        }
        self.detach_gamepad_from_other_slots(slot, new_gamepad);
        let previous = match self.slot_bindings.get(&slot).copied() {
            Some(SlotBindingState::Connected(old)) => {
                if old != new_gamepad {
                    self.silence_gamepad(old);
                }
                Some(old)
            }
            Some(SlotBindingState::Disconnected { last_gamepad, .. }) => {
                if last_gamepad != new_gamepad {
                    self.silence_gamepad(last_gamepad);
                }
                Some(last_gamepad)
            }
            None => None,
        };
        self.slot_bindings
            .insert(slot, SlotBindingState::Connected(new_gamepad));
        let resumed = self.resume_slot_events(slot, tick);
        self.events.push(HapticSchedulerEvent::GamepadReassigned {
            tick,
            slot,
            previous_gamepad: previous,
            new_gamepad,
        });
        if resumed > 0 {
            self.events.push(HapticSchedulerEvent::GamepadReconnected {
                tick,
                slot,
                gamepad: new_gamepad,
                resumed_events: resumed,
            });
        }
        previous
    }

    pub fn on_gamepad_connected(&mut self, tick: u64, gamepad: GamepadId) -> Option<PlayerSlot> {
        if let Some(existing_slot) = self.slot_for_gamepad(gamepad) {
            return Some(existing_slot);
        }

        // Priority 1: Reclaim the exact slot that previously owned this GamepadId.
        let exact_match = self.slot_bindings.iter().find_map(|(&slot, &state)| {
            if matches!(
                state,
                SlotBindingState::Disconnected { last_gamepad, .. } if last_gamepad == gamepad
            ) {
                Some(slot)
            } else {
                None
            }
        });
        if let Some(slot) = exact_match {
            self.slot_bindings
                .insert(slot, SlotBindingState::Connected(gamepad));
            let resumed = self.resume_slot_events(slot, tick);
            self.events.push(HapticSchedulerEvent::GamepadReconnected {
                tick,
                slot,
                gamepad,
                resumed_events: resumed,
            });
            return Some(slot);
        }

        // Priority 2: Hot-plug takeover of a disconnected slot per policy.
        if matches!(
            self.config.hotplug_policy,
            HotplugReassignPolicy::ReclaimDisconnectedSlot
                | HotplugReassignPolicy::ReclaimOrLowestFreeSlot
        ) && let Some(disconnected_slot) =
            self.slot_bindings.iter().find_map(|(&slot, &state)| {
                matches!(state, SlotBindingState::Disconnected { .. }).then_some(slot)
            })
        {
            let _ = self.reassign_gamepad(tick, disconnected_slot, gamepad);
            return Some(disconnected_slot);
        }

        // Priority 3: Bind to lowest free slot if policy permits.
        if self.config.hotplug_policy == HotplugReassignPolicy::ReclaimOrLowestFreeSlot {
            for slot in PlayerSlot::all() {
                if !self.is_slot_allowed(slot) {
                    continue;
                }
                if !self.slot_bindings.contains_key(&slot) {
                    let _ = self.bind_gamepad(tick, slot, gamepad);
                    return Some(slot);
                }
            }
        }

        None
    }

    pub fn on_gamepad_disconnected(&mut self, tick: u64, gamepad: GamepadId) -> Option<PlayerSlot> {
        self.silence_gamepad(gamepad);
        let slot = self.slot_for_gamepad(gamepad)?;
        self.current_slot_levels.remove(&slot);

        let mut cancelled_events = 0u32;
        let mut paused_events = 0u32;
        let mut migrated_events = 0u32;

        match self.config.disconnect_policy {
            HapticDisconnectPolicy::SilenceAndCancel => {
                if let Some(events) = self.slot_events.remove(&slot) {
                    cancelled_events = u32::try_from(events.len()).unwrap_or(u32::MAX);
                }
                self.slot_bindings.insert(
                    slot,
                    SlotBindingState::Disconnected {
                        last_gamepad: gamepad,
                        disconnected_at_tick: tick,
                    },
                );
            }
            HapticDisconnectPolicy::SilenceAndPause { .. } => {
                if let Some(events) = self.slot_events.get_mut(&slot) {
                    for ev in events.values_mut() {
                        if ev.pause_at(tick) {
                            paused_events = paused_events.saturating_add(1);
                        }
                    }
                }
                self.slot_bindings.insert(
                    slot,
                    SlotBindingState::Disconnected {
                        last_gamepad: gamepad,
                        disconnected_at_tick: tick,
                    },
                );
            }
            HapticDisconnectPolicy::SilenceAndMigrate { fallback_slot } => {
                self.slot_bindings.insert(
                    slot,
                    SlotBindingState::Disconnected {
                        last_gamepad: gamepad,
                        disconnected_at_tick: tick,
                    },
                );
                if fallback_slot != slot && self.is_slot_allowed(fallback_slot) {
                    if let Some(events) = self.slot_events.remove(&slot) {
                        for (_, mut ev) in events {
                            ev.slot = fallback_slot;
                            if self.connected_gamepad_for_slot(fallback_slot).is_some() {
                                let _ = ev.resume_at(tick);
                            }
                            if self.insert_scheduled_event(tick, ev).is_some() {
                                migrated_events = migrated_events.saturating_add(1);
                            }
                        }
                    }
                } else if let Some(events) = self.slot_events.remove(&slot) {
                    cancelled_events = u32::try_from(events.len()).unwrap_or(u32::MAX);
                }
            }
        }

        self.events.push(HapticSchedulerEvent::GamepadDisconnected {
            tick,
            slot,
            gamepad,
            cancelled_events,
            paused_events,
            migrated_events,
        });

        Some(slot)
    }

    pub fn sync_from_router(&mut self, tick: u64, router: &PlayerInputRouter) {
        let mut desired: BTreeMap<PlayerSlot, (GamepadId, SlotConnectionState)> = BTreeMap::new();
        for (_, info) in router.slot_infos() {
            if !self.is_slot_allowed(info.slot) {
                continue;
            }
            if let DeviceAssignment::Gamepad(gid) = info.assignment {
                desired.insert(info.slot, (gid, info.connection_state));
            }
        }

        let existing_slots: Vec<PlayerSlot> = self.slot_bindings.keys().copied().collect();
        for slot in existing_slots {
            if !desired.contains_key(&slot) {
                let _ = self.unbind_slot(slot);
            }
        }

        for (slot, (gid, conn_state)) in desired {
            match (self.slot_bindings.get(&slot).copied(), conn_state) {
                (Some(SlotBindingState::Connected(cur)), SlotConnectionState::Connected)
                    if cur == gid => {}
                (_, SlotConnectionState::Connected) => {
                    let _ = self.reassign_gamepad(tick, slot, gid);
                }
                (Some(SlotBindingState::Connected(cur)), SlotConnectionState::Disconnected)
                    if cur == gid =>
                {
                    let _ = self.on_gamepad_disconnected(tick, gid);
                }
                (
                    Some(SlotBindingState::Disconnected { last_gamepad, .. }),
                    SlotConnectionState::Disconnected,
                ) if last_gamepad == gid => {}
                (_, SlotConnectionState::Disconnected) => {
                    self.silence_gamepad(gid);
                    self.slot_bindings.insert(
                        slot,
                        SlotBindingState::Disconnected {
                            last_gamepad: gid,
                            disconnected_at_tick: tick,
                        },
                    );
                }
            }
        }
    }

    pub fn schedule(&mut self, tick: u64, request: HapticEventRequest) -> Option<HapticEventId> {
        if !self.is_slot_allowed(request.slot) {
            return None;
        }
        let waveform = request.waveform.sanitized();
        if !waveform.is_effective() {
            return None;
        }
        let sanitized_req = HapticEventRequest {
            slot: request.slot,
            channel: request.channel,
            priority: request.priority,
            tag: request.tag,
            explicit_id: request.explicit_id,
            waveform,
        };

        let id = self.allocate_event_id(tick, &sanitized_req);
        let is_slot_disconnected = matches!(
            self.slot_bindings.get(&sanitized_req.slot),
            Some(SlotBindingState::Disconnected { .. })
        );
        let paused_at_tick = match (is_slot_disconnected, self.config.disconnect_policy) {
            (true, HapticDisconnectPolicy::SilenceAndCancel) => return None,
            (true, HapticDisconnectPolicy::SilenceAndPause { .. }) => Some(tick),
            _ => None,
        };

        let event = ScheduledHapticEvent {
            id,
            slot: sanitized_req.slot,
            channel: sanitized_req.channel,
            priority: sanitized_req.priority,
            tag: sanitized_req.tag,
            start_tick: tick,
            paused_at_tick,
            accumulated_paused_ticks: 0,
            waveform: sanitized_req.waveform,
        };
        self.insert_scheduled_event(tick, event)
    }

    pub fn schedule_batch(
        &mut self,
        tick: u64,
        requests: impl IntoIterator<Item = HapticEventRequest>,
    ) -> Vec<HapticEventId> {
        let mut scheduled = Vec::new();
        for req in requests {
            if let Some(id) = self.schedule(tick, req) {
                scheduled.push(id);
            }
        }
        scheduled
    }

    pub fn cancel_event(&mut self, slot: PlayerSlot, event_id: HapticEventId) -> bool {
        let removed = self
            .slot_events
            .get_mut(&slot)
            .is_some_and(|map| map.remove(&event_id).is_some());
        if self.slot_events.get(&slot).is_some_and(BTreeMap::is_empty) {
            self.slot_events.remove(&slot);
        }
        removed
    }

    pub fn cancel_slot_tag(&mut self, slot: PlayerSlot, tag: u32) -> usize {
        let Some(map) = self.slot_events.get_mut(&slot) else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, ev| ev.tag != Some(tag));
        let removed = before.saturating_sub(map.len());
        if map.is_empty() {
            self.slot_events.remove(&slot);
        }
        removed
    }

    pub fn cancel_slot_channel(&mut self, slot: PlayerSlot, channel: HapticChannel) -> usize {
        let Some(map) = self.slot_events.get_mut(&slot) else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, ev| ev.channel != channel);
        let removed = before.saturating_sub(map.len());
        if map.is_empty() {
            self.slot_events.remove(&slot);
        }
        removed
    }

    pub fn clear_slot(&mut self, slot: PlayerSlot) {
        self.slot_events.remove(&slot);
        self.current_slot_levels.remove(&slot);
        if let Some(gid) = self.connected_gamepad_for_slot(slot) {
            self.silence_gamepad(gid);
        }
    }

    pub fn stop_all(&mut self, tick: u64) {
        self.slot_events.clear();
        self.current_slot_levels.clear();
        self.mark_all_active_gamepads_for_stop();
        self.current_gamepad_levels.clear();
        self.events.push(HapticSchedulerEvent::StoppedAll { tick });
    }

    #[must_use]
    pub fn active_event_count(&self) -> usize {
        self.slot_events.values().map(BTreeMap::len).sum()
    }

    #[must_use]
    pub fn slot_event_count(&self, slot: PlayerSlot) -> usize {
        self.slot_events.get(&slot).map_or(0, BTreeMap::len)
    }

    pub fn step_tick(&mut self, tick: u64) -> &BTreeMap<GamepadId, RumbleMotorLevel> {
        self.last_tick = Some(tick);
        self.expire_paused_and_finished_events(tick);

        let previous_gamepads: Vec<GamepadId> =
            self.current_gamepad_levels.keys().copied().collect();
        self.current_slot_levels.clear();
        self.current_gamepad_levels.clear();

        if self.enabled && self.global_intensity > 0.0 {
            for (&slot, events) in &self.slot_events {
                if matches!(
                    self.slot_bindings.get(&slot),
                    Some(SlotBindingState::Disconnected { .. })
                ) {
                    continue;
                }
                let mixed = self.mix_slot_events(tick, events);
                let limiter = self.slot_limiter(slot);
                let limited = limiter.apply(mixed, self.global_intensity);
                if !limited.is_zero() {
                    self.current_slot_levels.insert(slot, limited);
                    if let Some(gid) = self.connected_gamepad_for_slot(slot) {
                        self.current_gamepad_levels.insert(gid, limited);
                        self.pending_stop_gamepads.remove(&gid);
                    }
                }
            }
        }

        for prev_gid in previous_gamepads {
            if !self.current_gamepad_levels.contains_key(&prev_gid) {
                self.pending_stop_gamepads.insert(prev_gid);
            }
        }

        &self.current_gamepad_levels
    }

    #[must_use]
    pub const fn current_slot_levels(&self) -> &BTreeMap<PlayerSlot, RumbleMotorLevel> {
        &self.current_slot_levels
    }

    #[must_use]
    pub const fn current_gamepad_levels(&self) -> &BTreeMap<GamepadId, RumbleMotorLevel> {
        &self.current_gamepad_levels
    }

    #[must_use]
    pub fn slot_level(&self, slot: PlayerSlot) -> RumbleMotorLevel {
        self.current_slot_levels
            .get(&slot)
            .copied()
            .unwrap_or(RumbleMotorLevel::ZERO)
    }

    #[must_use]
    pub fn gamepad_level(&self, gamepad: GamepadId) -> RumbleMotorLevel {
        self.current_gamepad_levels
            .get(&gamepad)
            .copied()
            .unwrap_or(RumbleMotorLevel::ZERO)
    }

    pub fn flush_to_backend(&mut self, backend: &mut dyn GamepadBackend, step_duration_ms: u32) {
        let duration_ms = step_duration_ms.max(1);

        let mut to_stop: BTreeSet<GamepadId> = self.pending_stop_gamepads.clone();
        for &gid in self.backend_handles.keys() {
            if self.gamepad_level(gid).is_zero() {
                to_stop.insert(gid);
            }
        }
        for gid in to_stop {
            if let Some((handle, _)) = self.backend_handles.remove(&gid) {
                backend.stop_rumble(handle);
            }
            self.pending_stop_gamepads.remove(&gid);
        }

        let active_updates: Vec<(GamepadId, RumbleMotorLevel)> = self
            .current_gamepad_levels
            .iter()
            .filter(|(_, lvl)| !lvl.is_zero())
            .map(|(&gid, &lvl)| (gid, lvl))
            .collect();

        for (gid, level) in active_updates {
            if let Some((old_handle, old_level)) = self.backend_handles.get(&gid).copied() {
                if old_level.bit_eq(level) {
                    continue;
                }
                backend.stop_rumble(old_handle);
                self.backend_handles.remove(&gid);
            }
            if let Ok(new_handle) = backend.play_rumble(gid, level.to_rumble_spec(duration_ms)) {
                self.backend_handles.insert(gid, (new_handle, level));
            }
        }
    }

    #[must_use]
    pub fn events(&self) -> &[HapticSchedulerEvent] {
        &self.events
    }

    pub fn drain_events(&mut self) -> Vec<HapticSchedulerEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn clear_events(&mut self) {
        self.events.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(DOMAIN_HAPTICS_SCHEDULER_STATE);
        self.config.write_blake3(hasher);
        hasher.write_bytes(&[u8::from(self.enabled)]);
        hasher.write_f32(sanitize_unit_f32(self.global_intensity));
        match self.last_tick {
            Some(tick) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(tick);
            }
            None => hasher.write_bytes(&[0]),
        }

        hasher.write_u64(self.slot_limiters.len() as u64);
        for (&slot, limiter) in &self.slot_limiters {
            hasher.write_bytes(&[slot.index()]);
            limiter.write_blake3(hasher);
        }

        hasher.write_u64(self.slot_bindings.len() as u64);
        for (&slot, &state) in &self.slot_bindings {
            hasher.write_bytes(&[slot.index()]);
            state.write_blake3(hasher);
        }

        hasher.write_u64(self.slot_events.len() as u64);
        for (&slot, events) in &self.slot_events {
            hasher.write_bytes(&[slot.index()]);
            hasher.write_u64(events.len() as u64);
            for ev in events.values() {
                ev.write_blake3(hasher);
            }
        }

        hasher.write_u64(self.current_slot_levels.len() as u64);
        for (&slot, &lvl) in &self.current_slot_levels {
            hasher.write_bytes(&[slot.index()]);
            hasher.write_f32(sanitize_unit_f32(lvl.strong));
            hasher.write_f32(sanitize_unit_f32(lvl.weak));
        }

        hasher.write_u64(self.current_gamepad_levels.len() as u64);
        for (&gid, &lvl) in &self.current_gamepad_levels {
            hasher.write_u32(gid.0);
            hasher.write_f32(sanitize_unit_f32(lvl.strong));
            hasher.write_f32(sanitize_unit_f32(lvl.weak));
        }

        hasher.write_u64(self.pending_stop_gamepads.len() as u64);
        for &gid in &self.pending_stop_gamepads {
            hasher.write_u32(gid.0);
        }
    }

    fn is_slot_allowed(&self, slot: PlayerSlot) -> bool {
        slot.index() >= MIN_PLAYER_SLOTS && slot.index() <= self.config.max_slots
    }

    fn silence_gamepad(&mut self, gamepad: GamepadId) {
        self.current_gamepad_levels.remove(&gamepad);
        self.pending_stop_gamepads.insert(gamepad);
    }

    fn mark_all_active_gamepads_for_stop(&mut self) {
        for &gid in self.current_gamepad_levels.keys() {
            self.pending_stop_gamepads.insert(gid);
        }
        for &gid in self.backend_handles.keys() {
            self.pending_stop_gamepads.insert(gid);
        }
    }

    fn detach_gamepad_from_other_slots(&mut self, target_slot: PlayerSlot, gamepad: GamepadId) {
        let other_slots: Vec<PlayerSlot> = self
            .slot_bindings
            .iter()
            .filter_map(|(&slot, &state)| {
                if slot != target_slot && state == SlotBindingState::Connected(gamepad) {
                    Some(slot)
                } else {
                    None
                }
            })
            .collect();
        for slot in other_slots {
            self.slot_bindings.remove(&slot);
            self.current_slot_levels.remove(&slot);
        }
    }

    fn resume_slot_events(&mut self, slot: PlayerSlot, tick: u64) -> u32 {
        let mut resumed = 0u32;
        if let Some(events) = self.slot_events.get_mut(&slot) {
            for ev in events.values_mut() {
                if ev.resume_at(tick) {
                    resumed = resumed.saturating_add(1);
                }
            }
        }
        resumed
    }

    fn allocate_event_id(&self, tick: u64, request: &HapticEventRequest) -> HapticEventId {
        if let Some(explicit) = request.explicit_id {
            return explicit;
        }
        let existing = self.slot_events.get(&request.slot);
        for salt in 0..u32::MAX {
            let candidate = request.derive_canonical_id(tick, salt);
            let exists = existing.is_some_and(|map| map.contains_key(&candidate));
            if !exists {
                return candidate;
            }
        }
        request.derive_canonical_id(tick, u32::MAX)
    }

    fn insert_scheduled_event(
        &mut self,
        tick: u64,
        event: ScheduledHapticEvent,
    ) -> Option<HapticEventId> {
        let slot = event.slot;
        let max_events = self.config.max_events_per_slot.max(1);
        let slot_map = self.slot_events.entry(slot).or_default();

        // Coalesce by tag on the same slot deterministically.
        if let Some(tag) = event.tag
            && let Some(existing_id) = slot_map
                .values()
                .find(|ev| ev.tag == Some(tag))
                .map(|ev| ev.id)
        {
            let should_replace = slot_map.get(&existing_id).is_none_or(|existing| {
                if existing.start_tick != event.start_tick {
                    event.start_tick > existing.start_tick
                } else {
                    (event.priority, event.id) >= (existing.priority, existing.id)
                }
            });
            if should_replace {
                slot_map.remove(&existing_id);
                let id = event.id;
                let priority = event.priority;
                slot_map.insert(id, event);
                self.events.push(HapticSchedulerEvent::EventScheduled {
                    tick,
                    slot,
                    event_id: id,
                    priority,
                });
                return Some(id);
            }
            self.events.push(HapticSchedulerEvent::EventRejected {
                tick,
                slot,
                event_id: event.id,
                priority: event.priority,
            });
            return None;
        }

        if slot_map.len() >= max_events && !slot_map.contains_key(&event.id) {
            let victim = slot_map
                .values()
                .min_by_key(|ev| (ev.priority, ev.id))
                .map(|ev| (ev.id, ev.priority));
            if let Some((victim_id, victim_priority)) = victim {
                if (event.priority, event.id) <= (victim_priority, victim_id) {
                    self.events.push(HapticSchedulerEvent::EventRejected {
                        tick,
                        slot,
                        event_id: event.id,
                        priority: event.priority,
                    });
                    return None;
                }
                slot_map.remove(&victim_id);
                self.events.push(HapticSchedulerEvent::EventPreempted {
                    tick,
                    slot,
                    evicted_id: victim_id,
                    evicted_priority: victim_priority,
                    incoming_id: event.id,
                    incoming_priority: event.priority,
                });
            }
        }

        let id = event.id;
        let priority = event.priority;
        slot_map.insert(id, event);
        self.events.push(HapticSchedulerEvent::EventScheduled {
            tick,
            slot,
            event_id: id,
            priority,
        });
        Some(id)
    }

    fn expire_paused_and_finished_events(&mut self, tick: u64) {
        let pause_timeout = match self.config.disconnect_policy {
            HapticDisconnectPolicy::SilenceAndPause { max_pause_ticks } => Some(max_pause_ticks),
            _ => None,
        };

        let mut empty_slots = Vec::new();
        for (&slot, events) in &mut self.slot_events {
            let mut expired_paused = 0u32;
            events.retain(|_, ev| {
                if let Some(paused_at) = ev.paused_at_tick {
                    if let Some(timeout) = pause_timeout {
                        let paused_span = tick.saturating_sub(paused_at);
                        if paused_span >= u64::from(timeout) {
                            expired_paused = expired_paused.saturating_add(1);
                            return false;
                        }
                    }
                    return true;
                }
                !ev.is_expired_at(tick)
            });
            if expired_paused > 0 {
                self.events.push(HapticSchedulerEvent::PausedEventsExpired {
                    tick,
                    slot,
                    expired_count: expired_paused,
                });
            }
            if events.is_empty() {
                empty_slots.push(slot);
            }
        }
        for slot in empty_slots {
            self.slot_events.remove(&slot);
        }
    }

    fn mix_slot_events(
        &self,
        tick: u64,
        events: &BTreeMap<HapticEventId, ScheduledHapticEvent>,
    ) -> RumbleMotorLevel {
        // Collect evaluated active samples in canonical deterministic order:
        // descending priority, then ascending event_id.
        let mut samples: Vec<(u8, HapticEventId, RumbleMotorLevel)> = Vec::new();
        for ev in events.values() {
            if ev.paused_at_tick.is_some() {
                continue;
            }
            let Some(elapsed) = ev.elapsed_ticks_at(tick) else {
                continue;
            };
            let level = ev.waveform.evaluate(elapsed);
            if !level.is_zero() {
                samples.push((ev.priority, ev.id, level));
            }
        }
        if samples.is_empty() {
            return RumbleMotorLevel::ZERO;
        }
        samples.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let max_priority = samples[0].0;
        let ducking = self.config.ducking;
        let ducking_active = ducking.enabled && max_priority >= ducking.priority_threshold;

        let mut strong = 0.0_f32;
        let mut weak = 0.0_f32;

        for (priority, _, raw_level) in samples {
            let attenuation = if self.config.mix_mode == HapticMixMode::PriorityDominant {
                if priority < max_priority {
                    if ducking.enabled {
                        sanitize_unit_f32(ducking.ducking_gain)
                    } else {
                        0.0
                    }
                } else {
                    1.0
                }
            } else if ducking_active
                && max_priority.saturating_sub(priority) >= ducking.min_priority_gap
            {
                sanitize_unit_f32(ducking.ducking_gain)
            } else {
                1.0
            };

            let s = sanitize_unit_f32(raw_level.strong * attenuation);
            let w = sanitize_unit_f32(raw_level.weak * attenuation);

            match self.config.mix_mode {
                HapticMixMode::Max | HapticMixMode::PriorityDominant => {
                    if s > strong {
                        strong = s;
                    }
                    if w > weak {
                        weak = w;
                    }
                }
                HapticMixMode::AdditiveClamped => {
                    strong = sanitize_unit_f32(strong + s);
                    weak = sanitize_unit_f32(weak + w);
                }
            }
        }

        RumbleMotorLevel::new(strong, weak)
    }
}

impl PieParticipant for HapticWaveformScheduler {
    fn participant_name(&self) -> &'static str {
        "haptics_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SchedulerPieSnapshot {
            config: self.config,
            enabled: self.enabled,
            global_intensity: self.global_intensity,
            last_tick: self.last_tick,
            slot_limiters: self.slot_limiters.clone(),
            slot_bindings: self.slot_bindings.clone(),
            slot_events: self.slot_events.clone(),
            current_slot_levels: self.current_slot_levels.clone(),
            current_gamepad_levels: self.current_gamepad_levels.clone(),
            pending_stop_gamepads: self.pending_stop_gamepads.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.slot_events.clear();
        self.current_slot_levels.clear();
        self.current_gamepad_levels.clear();
        self.pending_stop_gamepads.clear();
        self.backend_handles.clear();
        self.events.clear();
        self.last_tick = None;
        if let Some(ref snapshot) = self.pie_snapshot {
            self.config = snapshot.config;
            self.enabled = snapshot.enabled;
            self.global_intensity = snapshot.global_intensity;
            self.slot_limiters = snapshot.slot_limiters.clone();
            self.slot_bindings = snapshot.slot_bindings.clone();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.enabled = snapshot.enabled;
            self.global_intensity = snapshot.global_intensity;
            self.last_tick = snapshot.last_tick;
            self.slot_limiters = snapshot.slot_limiters;
            self.slot_bindings = snapshot.slot_bindings;
            self.slot_events = snapshot.slot_events;
            self.current_slot_levels = snapshot.current_slot_levels;
            self.current_gamepad_levels = snapshot.current_gamepad_levels;
            self.pending_stop_gamepads = snapshot.pending_stop_gamepads;
            self.backend_handles.clear();
            self.events.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        HapticWaveformScheduler::state_hash(self)
    }
}
