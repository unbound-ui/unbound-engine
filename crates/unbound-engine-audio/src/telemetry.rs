use std::collections::BTreeMap;

use crate::bus::AudioBus;
use crate::command::AudioRouting;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioRejectionReason {
    Muted,
    InvalidGain,
    Cooldown,
    CulledByDistance,
    DuplicateSimTick,
    UnsupportedLoopFormat,
    PriorityGroupCooldown,
    PriorityGroupFull,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlayedAudioRecord {
    pub voice_id: u64,
    pub cue_id: String,
    pub bus: AudioBus,
    pub routing: AudioRouting,
    pub effective_gain: f32,
    pub effective_pitch: f32,
    pub looping: bool,
    pub sim_tick: u64,
    pub from_synth: bool,
    pub rendered_samples: usize,
    pub occlusion_factor: f32,
    pub suggested_lpf_cutoff_hz: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioTelemetry {
    pub played_by_bus: BTreeMap<AudioBus, u64>,
    pub peak_voices_by_bus: BTreeMap<AudioBus, usize>,
    pub dropped_by_cooldown: u64,
    pub dropped_by_sim_tick_dedup: u64,
    pub culled_by_distance: u64,
    pub stolen_voices: u64,
    pub stolen_by_bus: BTreeMap<AudioBus, u64>,
    pub occluded_play_count: u64,
    pub last_occlusion_milli: Option<u16>,
    pub last_lpf_cutoff_hz: Option<u32>,
    pub stop_all_count: u64,
    pub invalid_gain_count: u64,
    pub sanitized_input_count: u64,
    pub malformed_spatial_count: u64,
    pub sanitized_pcm_sample_count: u64,
    pub unsupported_loop_format_count: u64,
    pub static_routed_count: u64,
    pub streaming_routed_count: u64,
    pub synth_routed_count: u64,
    pub last_fade_out_ms: Option<u32>,
    pub active_reverb_zone_id: Option<u64>,
    pub reverb_wet_milli: u16,
    pub reverb_transition_steps: u64,
    pub dropped_by_group_cooldown: u64,
    pub dropped_by_group_priority: u64,
    pub group_stolen_voices: u64,
}

impl Default for AudioTelemetry {
    fn default() -> Self {
        let mut played_by_bus = BTreeMap::new();
        let mut peak_voices_by_bus = BTreeMap::new();
        let mut stolen_by_bus = BTreeMap::new();
        for bus in AudioBus::ALL {
            played_by_bus.insert(bus, 0);
            peak_voices_by_bus.insert(bus, 0);
            stolen_by_bus.insert(bus, 0);
        }
        Self {
            played_by_bus,
            peak_voices_by_bus,
            dropped_by_cooldown: 0,
            dropped_by_sim_tick_dedup: 0,
            culled_by_distance: 0,
            stolen_voices: 0,
            stolen_by_bus,
            occluded_play_count: 0,
            last_occlusion_milli: None,
            last_lpf_cutoff_hz: None,
            stop_all_count: 0,
            invalid_gain_count: 0,
            sanitized_input_count: 0,
            malformed_spatial_count: 0,
            sanitized_pcm_sample_count: 0,
            unsupported_loop_format_count: 0,
            static_routed_count: 0,
            streaming_routed_count: 0,
            synth_routed_count: 0,
            last_fade_out_ms: None,
            active_reverb_zone_id: None,
            reverb_wet_milli: 0,
            reverb_transition_steps: 0,
            dropped_by_group_cooldown: 0,
            dropped_by_group_priority: 0,
            group_stolen_voices: 0,
        }
    }
}

impl AudioTelemetry {
    #[must_use]
    pub fn played_on(&self, bus: AudioBus) -> u64 {
        self.played_by_bus.get(&bus).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn peak_voices_on(&self, bus: AudioBus) -> usize {
        self.peak_voices_by_bus.get(&bus).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn total_played(&self) -> u64 {
        self.played_by_bus.values().copied().sum()
    }

    #[must_use]
    pub fn stolen_on(&self, bus: AudioBus) -> u64 {
        self.stolen_by_bus.get(&bus).copied().unwrap_or(0)
    }

    pub(crate) fn record_sanitized_input(&mut self) {
        self.sanitized_input_count = self.sanitized_input_count.saturating_add(1);
    }

    pub(crate) fn record_malformed_spatial(&mut self) {
        self.malformed_spatial_count = self.malformed_spatial_count.saturating_add(1);
        self.record_sanitized_input();
    }

    pub(crate) fn record_sanitized_pcm_samples(&mut self, count: u64) {
        if count > 0 {
            self.sanitized_pcm_sample_count = self.sanitized_pcm_sample_count.saturating_add(count);
            self.record_sanitized_input();
        }
    }

    pub(crate) fn record_steal(&mut self, bus: AudioBus, fade_out_ms: u32) {
        self.stolen_voices = self.stolen_voices.saturating_add(1);
        let entry = self.stolen_by_bus.entry(bus).or_insert(0);
        *entry = entry.saturating_add(1);
        self.last_fade_out_ms = Some(fade_out_ms);
    }

    pub(crate) fn record_occlusion(&mut self, occlusion_factor: f32, suggested_lpf_cutoff_hz: f32) {
        let clamped_factor = if occlusion_factor.is_finite() {
            occlusion_factor.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let clamped_lpf = if suggested_lpf_cutoff_hz.is_finite() {
            suggested_lpf_cutoff_hz.clamp(0.0, 100_000.0)
        } else {
            0.0
        };
        if clamped_factor > 0.0 {
            self.occluded_play_count = self.occluded_play_count.saturating_add(1);
        }
        self.last_occlusion_milli = Some((clamped_factor * 1000.0).round() as u16);
        self.last_lpf_cutoff_hz = Some(clamped_lpf.round() as u32);
    }

    pub(crate) fn clear_occlusion_probe(&mut self) {
        self.last_occlusion_milli = None;
        self.last_lpf_cutoff_hz = None;
    }

    pub(crate) fn record_reverb(&mut self, dominant_zone_id: Option<u64>, wet_mix: f32) {
        let clamped_wet = if wet_mix.is_finite() {
            wet_mix.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.active_reverb_zone_id = dominant_zone_id;
        self.reverb_wet_milli = (clamped_wet * 1000.0).round() as u16;
        self.reverb_transition_steps = self.reverb_transition_steps.saturating_add(1);
    }

    pub(crate) fn clear_reverb_probe(&mut self) {
        self.active_reverb_zone_id = None;
        self.reverb_wet_milli = 0;
    }

    pub(crate) fn record_play(
        &mut self,
        bus: AudioBus,
        routing: AudioRouting,
        from_synth: bool,
        active_on_bus: usize,
    ) {
        let count = self.played_by_bus.entry(bus).or_insert(0);
        *count = count.saturating_add(1);
        let peak = self.peak_voices_by_bus.entry(bus).or_insert(0);
        if active_on_bus > *peak {
            *peak = active_on_bus;
        }
        match routing {
            AudioRouting::StaticSound => {
                self.static_routed_count = self.static_routed_count.saturating_add(1);
            }
            AudioRouting::StreamingSound => {
                self.streaming_routed_count = self.streaming_routed_count.saturating_add(1);
            }
        }
        if from_synth {
            self.synth_routed_count = self.synth_routed_count.saturating_add(1);
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}
