use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::hash::canonical_f32_bits;
use unbound_engine_core::{Blake3Hasher, Vec3};

use crate::command::{
    DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ,
    MIN_LPF_CUTOFF_HZ,
};
use crate::dsp::{
    BiquadFilter, BiquadKind, DEFAULT_BIQUAD_Q, MAX_BIQUAD_Q, MIN_BIQUAD_Q, OnePoleLowPass,
};
use crate::spatial::{
    DEFAULT_ATTENUATION_ROLLOFF, DEFAULT_DOPPLER_FACTOR, DEFAULT_MAX_DOPPLER_PITCH,
    DEFAULT_MIN_DOPPLER_PITCH, DEFAULT_SPEED_OF_SOUND_MPS, MAX_ALLOWED_DOPPLER_PITCH,
    MAX_ATTENUATION_ROLLOFF, MAX_DOPPLER_FACTOR, MAX_SPEED_OF_SOUND_MPS, MIN_ALLOWED_DOPPLER_PITCH,
    MIN_ATTENUATION_ROLLOFF, MIN_SPEED_OF_SOUND_MPS,
};

pub const DEFAULT_ARBITER_MAX_TOTAL_VOICES: usize = 64;

pub const DEFAULT_ARBITER_FADE_OUT_MS: u32 = 15;

pub const MIN_ARBITER_FADE_OUT_MS: u32 = 1;

pub const MAX_ARBITER_FADE_OUT_MS: u32 = 500;

pub const DEFAULT_OCCLUSION_MIN_GAIN: f32 = 0.15;

pub const DEFAULT_OCCLUSION_GAIN_EXPONENT: f32 = 1.5;

pub const MAX_COALESCE_GAIN_BOOST: f32 = 2.0;

const DOPPLER_SINGULARITY_EPSILON: f64 = 1e-4;
const MIN_SPATIAL_DISTANCE_M: f64 = 1e-6;
const MAX_BURST_HISTORY_CAP: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoiceId(pub u64);

impl VoiceId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for VoiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VoiceId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ConcurrencyGroupId(pub u32);

impl ConcurrencyGroupId {
    pub const DEFAULT: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ConcurrencyGroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConcurrencyGroupId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VoiceStealPolicy {
    StealOldest,
    StealQuietest,
    #[default]
    StealLowestPriority,
    RejectNew,
}

impl VoiceStealPolicy {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::StealOldest => 0,
            Self::StealQuietest => 1,
            Self::StealLowestPriority => 2,
            Self::RejectNew => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrencyGroupConfig {
    pub group_id: ConcurrencyGroupId,
    pub max_voices: usize,
    pub steal_policy: VoiceStealPolicy,
    pub default_priority: i32,
    pub fade_out_ms: u32,
}

impl ConcurrencyGroupConfig {
    #[must_use]
    pub const fn new(group_id: ConcurrencyGroupId, max_voices: usize) -> Self {
        Self {
            group_id,
            max_voices,
            steal_policy: VoiceStealPolicy::StealLowestPriority,
            default_priority: 0,
            fade_out_ms: DEFAULT_ARBITER_FADE_OUT_MS,
        }
    }

    #[must_use]
    pub const fn with_steal_policy(mut self, steal_policy: VoiceStealPolicy) -> Self {
        self.steal_policy = steal_policy;
        self
    }

    #[must_use]
    pub const fn with_default_priority(mut self, default_priority: i32) -> Self {
        self.default_priority = default_priority;
        self
    }

    #[must_use]
    pub const fn with_fade_out_ms(mut self, fade_out_ms: u32) -> Self {
        self.fade_out_ms = fade_out_ms;
        self
    }

    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self {
            group_id: self.group_id,
            max_voices: self.max_voices,
            steal_policy: self.steal_policy,
            default_priority: self.default_priority,
            fade_out_ms: clamp_u32(
                self.fade_out_ms,
                MIN_ARBITER_FADE_OUT_MS,
                MAX_ARBITER_FADE_OUT_MS,
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceArbiterConfig {
    pub max_total_voices: usize,
    pub global_steal_policy: VoiceStealPolicy,
    pub default_fade_out_ms: u32,
}

impl Default for VoiceArbiterConfig {
    fn default() -> Self {
        Self {
            max_total_voices: DEFAULT_ARBITER_MAX_TOTAL_VOICES,
            global_steal_policy: VoiceStealPolicy::StealLowestPriority,
            default_fade_out_ms: DEFAULT_ARBITER_FADE_OUT_MS,
        }
    }
}

impl VoiceArbiterConfig {
    #[must_use]
    pub const fn new(max_total_voices: usize) -> Self {
        Self {
            max_total_voices,
            global_steal_policy: VoiceStealPolicy::StealLowestPriority,
            default_fade_out_ms: DEFAULT_ARBITER_FADE_OUT_MS,
        }
    }

    #[must_use]
    pub const fn with_global_steal_policy(mut self, policy: VoiceStealPolicy) -> Self {
        self.global_steal_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_default_fade_out_ms(mut self, fade_out_ms: u32) -> Self {
        self.default_fade_out_ms = fade_out_ms;
        self
    }

    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self {
            max_total_voices: if self.max_total_voices == 0 {
                1
            } else {
                self.max_total_voices
            },
            global_steal_policy: self.global_steal_policy,
            default_fade_out_ms: clamp_u32(
                self.default_fade_out_ms,
                MIN_ARBITER_FADE_OUT_MS,
                MAX_ARBITER_FADE_OUT_MS,
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VoiceAdmissionRequest {
    pub voice_id: VoiceId,
    pub group_id: ConcurrencyGroupId,
    pub priority: Option<i32>,
    pub audibility: f32,
    pub duration_ticks: Option<u64>,
}

impl VoiceAdmissionRequest {
    #[must_use]
    pub const fn new(voice_id: VoiceId, group_id: ConcurrencyGroupId) -> Self {
        Self {
            voice_id,
            group_id,
            priority: None,
            audibility: 1.0,
            duration_ticks: None,
        }
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = Some(priority);
        self
    }

    #[must_use]
    pub const fn with_audibility(mut self, audibility: f32) -> Self {
        self.audibility = audibility;
        self
    }

    #[must_use]
    pub const fn with_duration_ticks(mut self, duration_ticks: u64) -> Self {
        self.duration_ticks = Some(duration_ticks);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActiveArbiterVoice {
    pub voice_id: VoiceId,
    pub group_id: ConcurrencyGroupId,
    pub priority: i32,
    pub audibility: f32,
    pub started_tick: u64,
    pub expires_at_tick: Option<u64>,
}

impl ActiveArbiterVoice {
    #[must_use]
    pub const fn remaining_ticks(&self, current_tick: u64) -> u64 {
        match self.expires_at_tick {
            Some(end_tick) => end_tick.saturating_sub(current_tick),
            None => u64::MAX,
        }
    }

    #[must_use]
    fn audibility_order_key(&self) -> u32 {
        canonical_f32_bits(sanitize_unit_f32(self.audibility, 0.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceRejectReason {
    GroupCapacityFull,
    GlobalCapacityFull,
    DuplicateVoiceId,
    ZeroCapacity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceAdmissionDecision {
    Admitted {
        voice_id: VoiceId,
        stolen_voice: Option<VoiceId>,
        fade_out_ms: u32,
        resolved_priority: i32,
    },
    Rejected {
        reason: VoiceRejectReason,
    },
}

impl VoiceAdmissionDecision {
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        matches!(self, Self::Admitted { .. })
    }

    #[must_use]
    pub const fn stolen_voice(&self) -> Option<VoiceId> {
        match *self {
            Self::Admitted { stolen_voice, .. } => stolen_voice,
            Self::Rejected { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoiceArbiterTelemetry {
    pub admitted_count: u64,
    pub stolen_count: u64,
    pub rejected_count: u64,
    pub reaped_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VoiceArbiter {
    config: VoiceArbiterConfig,
    groups: BTreeMap<ConcurrencyGroupId, ConcurrencyGroupConfig>,
    active_voices: BTreeMap<VoiceId, ActiveArbiterVoice>,
    telemetry: VoiceArbiterTelemetry,
}

impl Default for VoiceArbiter {
    fn default() -> Self {
        Self::new(VoiceArbiterConfig::default())
    }
}

impl VoiceArbiter {
    #[must_use]
    pub fn new(config: VoiceArbiterConfig) -> Self {
        Self {
            config: config.sanitized(),
            groups: BTreeMap::new(),
            active_voices: BTreeMap::new(),
            telemetry: VoiceArbiterTelemetry::default(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> VoiceArbiterConfig {
        self.config
    }

    pub fn register_group(&mut self, config: ConcurrencyGroupConfig) {
        let clean = config.sanitized();
        self.groups.insert(clean.group_id, clean);
    }

    pub fn remove_group(&mut self, group_id: ConcurrencyGroupId) -> bool {
        let removed = self.groups.remove(&group_id).is_some();
        if removed {
            self.active_voices
                .retain(|_, voice| voice.group_id != group_id);
        }
        removed
    }

    #[must_use]
    pub fn group_config(&self, group_id: ConcurrencyGroupId) -> Option<&ConcurrencyGroupConfig> {
        self.groups.get(&group_id)
    }

    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub fn active_voices_in_group(&self, group_id: ConcurrencyGroupId) -> usize {
        self.active_voices
            .values()
            .filter(|voice| voice.group_id == group_id)
            .count()
    }

    #[must_use]
    pub fn active_voice(&self, voice_id: VoiceId) -> Option<&ActiveArbiterVoice> {
        self.active_voices.get(&voice_id)
    }

    #[must_use]
    pub fn ordered_active_voices(&self) -> Vec<&ActiveArbiterVoice> {
        self.active_voices.values().collect()
    }

    #[must_use]
    pub const fn telemetry(&self) -> VoiceArbiterTelemetry {
        self.telemetry
    }

    pub fn update_voice_audibility(&mut self, voice_id: VoiceId, audibility: f32) -> bool {
        let Some(voice) = self.active_voices.get_mut(&voice_id) else {
            return false;
        };
        voice.audibility = sanitize_unit_f32(audibility, 0.0);
        true
    }

    pub fn release(&mut self, voice_id: VoiceId) -> bool {
        self.active_voices.remove(&voice_id).is_some()
    }

    pub fn reap_expired(&mut self, current_tick: u64) -> Vec<VoiceId> {
        let mut expired = Vec::new();
        self.active_voices.retain(|&voice_id, voice| {
            let keep = match voice.expires_at_tick {
                Some(end_tick) => current_tick < end_tick,
                None => true,
            };
            if !keep {
                expired.push(voice_id);
            }
            keep
        });
        self.telemetry.reaped_count = self
            .telemetry
            .reaped_count
            .saturating_add(expired.len() as u64);
        expired
    }

    pub fn admit(
        &mut self,
        request: VoiceAdmissionRequest,
        current_tick: u64,
    ) -> VoiceAdmissionDecision {
        let _ = self.reap_expired(current_tick);

        if self.active_voices.contains_key(&request.voice_id) {
            self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
            return VoiceAdmissionDecision::Rejected {
                reason: VoiceRejectReason::DuplicateVoiceId,
            };
        }

        let group_cfg = self.groups.get(&request.group_id).copied();
        if let Some(cfg) = group_cfg
            && cfg.max_voices == 0
        {
            self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
            return VoiceAdmissionDecision::Rejected {
                reason: VoiceRejectReason::ZeroCapacity,
            };
        }

        let resolved_priority = request
            .priority
            .unwrap_or_else(|| group_cfg.map_or(0, |cfg| cfg.default_priority));
        let clean_audibility = sanitize_unit_f32(request.audibility, 0.0);
        let incoming_aud_bits = canonical_f32_bits(clean_audibility);
        let fade_out_ms = group_cfg.map_or(self.config.default_fade_out_ms, |cfg| cfg.fade_out_ms);

        let mut stolen_voice: Option<VoiceId> = None;

        if let Some(cfg) = group_cfg
            && self.active_voices_in_group(request.group_id) >= cfg.max_voices
        {
            let victim = select_steal_victim(
                self.active_voices
                    .values()
                    .filter(|voice| voice.group_id == request.group_id),
                cfg.steal_policy,
                resolved_priority,
                incoming_aud_bits,
                current_tick,
            );
            match victim {
                Some(victim_id) => {
                    stolen_voice = Some(victim_id);
                }
                None => {
                    self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
                    return VoiceAdmissionDecision::Rejected {
                        reason: VoiceRejectReason::GroupCapacityFull,
                    };
                }
            }
        }

        if stolen_voice.is_none() && self.active_voices.len() >= self.config.max_total_voices {
            let victim = select_steal_victim(
                self.active_voices.values(),
                self.config.global_steal_policy,
                resolved_priority,
                incoming_aud_bits,
                current_tick,
            );
            match victim {
                Some(victim_id) => {
                    stolen_voice = Some(victim_id);
                }
                None => {
                    self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
                    return VoiceAdmissionDecision::Rejected {
                        reason: VoiceRejectReason::GlobalCapacityFull,
                    };
                }
            }
        }

        if let Some(victim_id) = stolen_voice {
            self.active_voices.remove(&victim_id);
            self.telemetry.stolen_count = self.telemetry.stolen_count.saturating_add(1);
        }

        let expires_at_tick = request
            .duration_ticks
            .map(|duration| current_tick.saturating_add(duration.max(1)));

        self.active_voices.insert(
            request.voice_id,
            ActiveArbiterVoice {
                voice_id: request.voice_id,
                group_id: request.group_id,
                priority: resolved_priority,
                audibility: clean_audibility,
                started_tick: current_tick,
                expires_at_tick,
            },
        );
        self.telemetry.admitted_count = self.telemetry.admitted_count.saturating_add(1);

        VoiceAdmissionDecision::Admitted {
            voice_id: request.voice_id,
            stolen_voice,
            fade_out_ms,
            resolved_priority,
        }
    }

    pub fn reset(&mut self) {
        self.active_voices.clear();
        self.telemetry = VoiceArbiterTelemetry::default();
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.config.max_total_voices as u64);
        hasher.write_u32(u32::from(self.config.global_steal_policy.tag()));
        hasher.write_u32(self.config.default_fade_out_ms);

        hasher.write_u64(self.groups.len() as u64);
        for (&gid, cfg) in &self.groups {
            hasher.write_u32(gid.raw());
            hasher.write_u64(cfg.max_voices as u64);
            hasher.write_u32(u32::from(cfg.steal_policy.tag()));
            hasher.write_i32(cfg.default_priority);
            hasher.write_u32(cfg.fade_out_ms);
        }

        hasher.write_u64(self.active_voices.len() as u64);
        for (&vid, voice) in &self.active_voices {
            hasher.write_u64(vid.raw());
            hasher.write_u32(voice.group_id.raw());
            hasher.write_i32(voice.priority);
            hasher.write_u32(canonical_f32_bits(voice.audibility));
            hasher.write_u64(voice.started_tick);
            match voice.expires_at_tick {
                Some(end_tick) => {
                    hasher.write_bool(true);
                    hasher.write_u64(end_tick);
                }
                None => hasher.write_bool(false),
            }
        }

        hasher.write_u64(self.telemetry.admitted_count);
        hasher.write_u64(self.telemetry.stolen_count);
        hasher.write_u64(self.telemetry.rejected_count);
        hasher.write_u64(self.telemetry.reaped_count);
        hasher.finalize()
    }
}

fn select_steal_victim<'a>(
    candidates: impl Iterator<Item = &'a ActiveArbiterVoice>,
    policy: VoiceStealPolicy,
    incoming_priority: i32,
    incoming_audibility_bits: u32,
    current_tick: u64,
) -> Option<VoiceId> {
    match policy {
        VoiceStealPolicy::RejectNew => None,
        VoiceStealPolicy::StealOldest => candidates
            .min_by_key(|voice| {
                (
                    voice.started_tick,
                    voice.remaining_ticks(current_tick),
                    voice.audibility_order_key(),
                    voice.voice_id,
                )
            })
            .map(|voice| voice.voice_id),
        VoiceStealPolicy::StealQuietest => {
            let victim = candidates.min_by_key(|voice| {
                (
                    voice.audibility_order_key(),
                    voice.priority,
                    voice.remaining_ticks(current_tick),
                    voice.started_tick,
                    voice.voice_id,
                )
            })?;
            if incoming_audibility_bits < victim.audibility_order_key() {
                None
            } else {
                Some(victim.voice_id)
            }
        }
        VoiceStealPolicy::StealLowestPriority => {
            let victim = candidates.min_by_key(|voice| {
                (
                    voice.priority,
                    voice.audibility_order_key(),
                    voice.remaining_ticks(current_tick),
                    voice.started_tick,
                    voice.voice_id,
                )
            })?;
            if incoming_priority < victim.priority {
                return None;
            }
            if incoming_priority == victim.priority
                && incoming_audibility_bits < victim.audibility_order_key()
            {
                return None;
            }
            Some(victim.voice_id)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TriggerKey {
    Asset(String),
    EventSlot(u64),
    Scoped { asset: String, slot: u64 },
}

impl TriggerKey {
    #[must_use]
    pub fn asset(key: impl Into<String>) -> Self {
        Self::Asset(key.into())
    }

    #[must_use]
    pub const fn event_slot(slot: u64) -> Self {
        Self::EventSlot(slot)
    }

    #[must_use]
    pub fn scoped(asset: impl Into<String>, slot: u64) -> Self {
        Self::Scoped {
            asset: asset.into(),
            slot,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Asset(asset) => {
                hasher.write_u32(1);
                hasher.write_str(asset);
            }
            Self::EventSlot(slot) => {
                hasher.write_u32(2);
                hasher.write_u64(*slot);
            }
            Self::Scoped { asset, slot } => {
                hasher.write_u32(3);
                hasher.write_str(asset);
                hasher.write_u64(*slot);
            }
        }
    }
}

#[must_use]
pub const fn ms_to_sample_frames(ms: u32, sample_rate_hz: u32) -> u64 {
    if ms == 0 || sample_rate_hz == 0 {
        return 0;
    }
    let numerator = (ms as u64).saturating_mul(sample_rate_hz as u64);
    numerator.div_ceil(1_000)
}

#[must_use]
pub const fn ms_to_ticks(ms: u32, tick_rate_hz: u32) -> u64 {
    if ms == 0 || tick_rate_hz == 0 {
        return 0;
    }
    let numerator = (ms as u64).saturating_mul(tick_rate_hz as u64);
    numerator.div_ceil(1_000)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TriggerThrottlePolicy {
    pub min_interval_units: u64,
    pub burst_window_units: u64,
    pub max_burst_count: u32,
    pub coalesce_same_clock: bool,
    pub max_coalesce_gain_boost: f32,
}

impl Default for TriggerThrottlePolicy {
    fn default() -> Self {
        Self {
            min_interval_units: 3,
            burst_window_units: 60,
            max_burst_count: 8,
            coalesce_same_clock: true,
            max_coalesce_gain_boost: 1.0,
        }
    }
}

impl TriggerThrottlePolicy {
    #[must_use]
    pub const fn new(
        min_interval_units: u64,
        burst_window_units: u64,
        max_burst_count: u32,
    ) -> Self {
        Self {
            min_interval_units,
            burst_window_units,
            max_burst_count,
            coalesce_same_clock: true,
            max_coalesce_gain_boost: 1.0,
        }
    }

    #[must_use]
    pub const fn with_coalesce_same_clock(mut self, enabled: bool) -> Self {
        self.coalesce_same_clock = enabled;
        self
    }

    #[must_use]
    pub const fn with_max_coalesce_gain_boost(mut self, max_boost: f32) -> Self {
        self.max_coalesce_gain_boost = max_boost;
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_coalesce_gain_boost = sanitize_range_f32(
            self.max_coalesce_gain_boost,
            1.0,
            MAX_COALESCE_GAIN_BOOST,
            1.0,
        );
        Self {
            min_interval_units: self.min_interval_units,
            burst_window_units: self.burst_window_units,
            max_burst_count: self.max_burst_count.min(MAX_BURST_HISTORY_CAP as u32),
            coalesce_same_clock: self.coalesce_same_clock,
            max_coalesce_gain_boost,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.min_interval_units);
        hasher.write_u64(self.burst_window_units);
        hasher.write_u32(self.max_burst_count);
        hasher.write_bool(self.coalesce_same_clock);
        hasher.write_u32(canonical_f32_bits(self.max_coalesce_gain_boost));
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TriggerThrottleDecision {
    Allow {
        merged_count: u32,
        gain_scale: f32,
    },
    Coalesced {
        merged_count: u32,
        recommended_gain_scale: f32,
    },
    ThrottledCooldown {
        remaining_units: u64,
    },
    ThrottledBurstLimit {
        window_count: u32,
        max_burst_count: u32,
    },
}

impl TriggerThrottleDecision {
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    #[must_use]
    pub const fn is_coalesced(&self) -> bool {
        matches!(self, Self::Coalesced { .. })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TriggerDeduplicatorTelemetry {
    pub allowed_count: u64,
    pub coalesced_count: u64,
    pub throttled_cooldown_count: u64,
    pub throttled_burst_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
struct TriggerSlotState {
    last_allowed_clock: u64,
    same_clock_merged_count: u32,
    same_clock_peak_gain: f32,
    recent_burst_clocks: VecDeque<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TriggerDeduplicator {
    default_policy: TriggerThrottlePolicy,
    key_policies: BTreeMap<TriggerKey, TriggerThrottlePolicy>,
    slots: BTreeMap<TriggerKey, TriggerSlotState>,
    telemetry: TriggerDeduplicatorTelemetry,
}

impl Default for TriggerDeduplicator {
    fn default() -> Self {
        Self::new(TriggerThrottlePolicy::default())
    }
}

impl TriggerDeduplicator {
    #[must_use]
    pub fn new(default_policy: TriggerThrottlePolicy) -> Self {
        Self {
            default_policy: default_policy.sanitized(),
            key_policies: BTreeMap::new(),
            slots: BTreeMap::new(),
            telemetry: TriggerDeduplicatorTelemetry::default(),
        }
    }

    #[must_use]
    pub const fn default_policy(&self) -> TriggerThrottlePolicy {
        self.default_policy
    }

    pub fn set_key_policy(&mut self, key: TriggerKey, policy: TriggerThrottlePolicy) {
        self.key_policies.insert(key, policy.sanitized());
    }

    pub fn remove_key_policy(&mut self, key: &TriggerKey) -> bool {
        self.key_policies.remove(key).is_some()
    }

    #[must_use]
    pub fn policy_for(&self, key: &TriggerKey) -> TriggerThrottlePolicy {
        self.key_policies
            .get(key)
            .copied()
            .unwrap_or(self.default_policy)
    }

    #[must_use]
    pub fn tracked_key_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub const fn telemetry(&self) -> TriggerDeduplicatorTelemetry {
        self.telemetry
    }

    pub fn evaluate(
        &mut self,
        key: TriggerKey,
        clock_units: u64,
        base_gain: f32,
    ) -> TriggerThrottleDecision {
        let policy = self.policy_for(&key);
        let clean_gain = sanitize_unit_f32(base_gain, 0.0);

        if let Some(slot) = self.slots.get_mut(&key) {
            if clock_units == slot.last_allowed_clock && policy.coalesce_same_clock {
                slot.same_clock_merged_count = slot.same_clock_merged_count.saturating_add(1);
                slot.same_clock_peak_gain = slot.same_clock_peak_gain.max(clean_gain);
                let boost_factor = if policy.max_coalesce_gain_boost <= 1.0 {
                    1.0
                } else {
                    let count_f = f32::from(slot.same_clock_merged_count.min(1024) as u16);
                    (1.0 + 0.15 * count_f.ln()).clamp(1.0, policy.max_coalesce_gain_boost)
                };
                let recommended_gain_scale = (slot.same_clock_peak_gain * boost_factor)
                    .clamp(0.0, policy.max_coalesce_gain_boost);
                self.telemetry.coalesced_count = self.telemetry.coalesced_count.saturating_add(1);
                return TriggerThrottleDecision::Coalesced {
                    merged_count: slot.same_clock_merged_count,
                    recommended_gain_scale,
                };
            }

            if policy.min_interval_units > 0 {
                if clock_units < slot.last_allowed_clock {
                    self.telemetry.throttled_cooldown_count =
                        self.telemetry.throttled_cooldown_count.saturating_add(1);
                    return TriggerThrottleDecision::ThrottledCooldown {
                        remaining_units: policy.min_interval_units,
                    };
                }
                let elapsed = clock_units - slot.last_allowed_clock;
                if elapsed < policy.min_interval_units {
                    self.telemetry.throttled_cooldown_count =
                        self.telemetry.throttled_cooldown_count.saturating_add(1);
                    return TriggerThrottleDecision::ThrottledCooldown {
                        remaining_units: policy.min_interval_units - elapsed,
                    };
                }
            }

            if policy.max_burst_count > 0 && policy.burst_window_units > 0 {
                while let Some(&oldest) = slot.recent_burst_clocks.front() {
                    if clock_units.saturating_sub(oldest) >= policy.burst_window_units {
                        let _ = slot.recent_burst_clocks.pop_front();
                    } else {
                        break;
                    }
                }
                let window_count = slot.recent_burst_clocks.len() as u32;
                if window_count >= policy.max_burst_count {
                    self.telemetry.throttled_burst_count =
                        self.telemetry.throttled_burst_count.saturating_add(1);
                    return TriggerThrottleDecision::ThrottledBurstLimit {
                        window_count,
                        max_burst_count: policy.max_burst_count,
                    };
                }
            }

            slot.last_allowed_clock = clock_units;
            slot.same_clock_merged_count = 1;
            slot.same_clock_peak_gain = clean_gain;
            if policy.max_burst_count > 0 && policy.burst_window_units > 0 {
                if slot.recent_burst_clocks.len() >= MAX_BURST_HISTORY_CAP {
                    let _ = slot.recent_burst_clocks.pop_front();
                }
                slot.recent_burst_clocks.push_back(clock_units);
            }
            self.telemetry.allowed_count = self.telemetry.allowed_count.saturating_add(1);
            return TriggerThrottleDecision::Allow {
                merged_count: 1,
                gain_scale: clean_gain,
            };
        }

        let mut recent_burst_clocks = VecDeque::new();
        if policy.max_burst_count > 0 && policy.burst_window_units > 0 {
            recent_burst_clocks.push_back(clock_units);
        }
        self.slots.insert(
            key,
            TriggerSlotState {
                last_allowed_clock: clock_units,
                same_clock_merged_count: 1,
                same_clock_peak_gain: clean_gain,
                recent_burst_clocks,
            },
        );
        self.telemetry.allowed_count = self.telemetry.allowed_count.saturating_add(1);
        TriggerThrottleDecision::Allow {
            merged_count: 1,
            gain_scale: clean_gain,
        }
    }

    pub fn prune_stale(&mut self, current_clock_units: u64, retention_units: u64) -> usize {
        let before = self.slots.len();
        self.slots.retain(|_, slot| {
            current_clock_units.saturating_sub(slot.last_allowed_clock) < retention_units
        });
        before.saturating_sub(self.slots.len())
    }

    pub fn reset(&mut self) {
        self.slots.clear();
        self.telemetry = TriggerDeduplicatorTelemetry::default();
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.default_policy.write_to_hasher(&mut hasher);

        hasher.write_u64(self.key_policies.len() as u64);
        for (key, policy) in &self.key_policies {
            key.write_to_hasher(&mut hasher);
            policy.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.slots.len() as u64);
        for (key, slot) in &self.slots {
            key.write_to_hasher(&mut hasher);
            hasher.write_u64(slot.last_allowed_clock);
            hasher.write_u32(slot.same_clock_merged_count);
            hasher.write_u32(canonical_f32_bits(slot.same_clock_peak_gain));
            hasher.write_u64(slot.recent_burst_clocks.len() as u64);
            for &ts in &slot.recent_burst_clocks {
                hasher.write_u64(ts);
            }
        }

        hasher.write_u64(self.telemetry.allowed_count);
        hasher.write_u64(self.telemetry.coalesced_count);
        hasher.write_u64(self.telemetry.throttled_cooldown_count);
        hasher.write_u64(self.telemetry.throttled_burst_count);
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DistanceAttenuationModel {
    Linear {
        min_distance: f32,
        max_distance: f32,
    },
    InverseClamped {
        reference_distance: f32,
        max_distance: f32,
        rolloff: f32,
    },
    ExponentialClamped {
        reference_distance: f32,
        max_distance: f32,
        rolloff: f32,
    },
}

impl Default for DistanceAttenuationModel {
    fn default() -> Self {
        Self::InverseClamped {
            reference_distance: 2.0,
            max_distance: 40.0,
            rolloff: DEFAULT_ATTENUATION_ROLLOFF,
        }
    }
}

impl DistanceAttenuationModel {
    #[must_use]
    pub const fn linear(min_distance: f32, max_distance: f32) -> Self {
        Self::Linear {
            min_distance,
            max_distance,
        }
    }

    #[must_use]
    pub const fn inverse_clamped(reference_distance: f32, max_distance: f32, rolloff: f32) -> Self {
        Self::InverseClamped {
            reference_distance,
            max_distance,
            rolloff,
        }
    }

    #[must_use]
    pub const fn exponential_clamped(
        reference_distance: f32,
        max_distance: f32,
        rolloff: f32,
    ) -> Self {
        Self::ExponentialClamped {
            reference_distance,
            max_distance,
            rolloff,
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Linear {
                min_distance,
                max_distance,
            } => {
                let clean_max = if max_distance.is_finite() && max_distance > 0.0 {
                    max_distance
                } else {
                    25.0
                };
                let clean_min = if min_distance.is_finite()
                    && min_distance >= 0.0
                    && min_distance < clean_max
                {
                    min_distance
                } else {
                    0.0
                };
                Self::Linear {
                    min_distance: clean_min,
                    max_distance: clean_max,
                }
            }
            Self::InverseClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                let clean_max = if max_distance.is_finite() && max_distance > 0.0 {
                    max_distance
                } else {
                    40.0
                };
                let clean_ref = if reference_distance.is_finite()
                    && reference_distance > 0.0
                    && reference_distance < clean_max
                {
                    reference_distance
                } else {
                    (clean_max * 0.05).clamp(0.1, clean_max * 0.5)
                };
                Self::InverseClamped {
                    reference_distance: clean_ref,
                    max_distance: clean_max,
                    rolloff: sanitize_rolloff(rolloff),
                }
            }
            Self::ExponentialClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                let clean_max = if max_distance.is_finite() && max_distance > 0.0 {
                    max_distance
                } else {
                    40.0
                };
                let clean_ref = if reference_distance.is_finite()
                    && reference_distance > 0.0
                    && reference_distance < clean_max
                {
                    reference_distance
                } else {
                    (clean_max * 0.05).clamp(0.1, clean_max * 0.5)
                };
                Self::ExponentialClamped {
                    reference_distance: clean_ref,
                    max_distance: clean_max,
                    rolloff: sanitize_rolloff(rolloff),
                }
            }
        }
    }

    #[must_use]
    pub fn max_distance(&self) -> f32 {
        match self.sanitized() {
            Self::Linear { max_distance, .. }
            | Self::InverseClamped { max_distance, .. }
            | Self::ExponentialClamped { max_distance, .. } => max_distance,
        }
    }

    #[must_use]
    pub fn evaluate(&self, distance: f32) -> f32 {
        if !distance.is_finite() {
            return 0.0;
        }
        let d = distance.max(0.0);
        match self.sanitized() {
            Self::Linear {
                min_distance,
                max_distance,
            } => {
                if d <= min_distance {
                    return 1.0;
                }
                if d >= max_distance {
                    return 0.0;
                }
                let span = f64::from(max_distance) - f64::from(min_distance);
                if span <= 1e-9 {
                    return 0.0;
                }
                let gain = 1.0 - (f64::from(d) - f64::from(min_distance)) / span;
                if gain.is_finite() {
                    (gain as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
            Self::InverseClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                if d <= reference_distance {
                    return 1.0;
                }
                if d >= max_distance {
                    return 0.0;
                }
                let ref_d = f64::from(reference_distance);
                let max_d = f64::from(max_distance);
                let excess = (f64::from(d) - ref_d).max(0.0);
                let raw = ref_d / (ref_d + f64::from(rolloff) * excess);
                let normalized =
                    ((f64::from(d) - ref_d) / (max_d - ref_d).max(1e-9)).clamp(0.0, 1.0);
                let tail = if normalized > 0.9 {
                    ((1.0 - normalized) / 0.1).clamp(0.0, 1.0)
                } else {
                    1.0
                };
                let gain = raw * tail;
                if gain.is_finite() {
                    (gain as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
            Self::ExponentialClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                if d <= reference_distance {
                    return 1.0;
                }
                if d >= max_distance {
                    return 0.0;
                }
                let ref_d = f64::from(reference_distance);
                let max_d = f64::from(max_distance);
                let ratio = (f64::from(d) / ref_d).max(1.0);
                let raw = ratio.powf(-f64::from(rolloff));
                let normalized =
                    ((f64::from(d) - ref_d) / (max_d - ref_d).max(1e-9)).clamp(0.0, 1.0);
                let tail = if normalized > 0.9 {
                    ((1.0 - normalized) / 0.1).clamp(0.0, 1.0)
                } else {
                    1.0
                };
                let gain = raw * tail;
                if gain.is_finite() {
                    (gain as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Linear {
                min_distance,
                max_distance,
            } => {
                hasher.write_u32(1);
                hasher.write_u32(canonical_f32_bits(min_distance));
                hasher.write_u32(canonical_f32_bits(max_distance));
            }
            Self::InverseClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                hasher.write_u32(2);
                hasher.write_u32(canonical_f32_bits(reference_distance));
                hasher.write_u32(canonical_f32_bits(max_distance));
                hasher.write_u32(canonical_f32_bits(rolloff));
            }
            Self::ExponentialClamped {
                reference_distance,
                max_distance,
                rolloff,
            } => {
                hasher.write_u32(3);
                hasher.write_u32(canonical_f32_bits(reference_distance));
                hasher.write_u32(canonical_f32_bits(max_distance));
                hasher.write_u32(canonical_f32_bits(rolloff));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerSolverConfig {
    pub enabled: bool,
    pub speed_of_sound_mps: f32,
    pub doppler_factor: f32,
    pub min_pitch_ratio: f32,
    pub max_pitch_ratio: f32,
}

impl Default for DopplerSolverConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: DEFAULT_DOPPLER_FACTOR,
            min_pitch_ratio: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch_ratio: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }
}

impl DopplerSolverConfig {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: 0.0,
            min_pitch_ratio: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch_ratio: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.speed_of_sound_mps.is_finite()
            || !(MIN_SPEED_OF_SOUND_MPS..=MAX_SPEED_OF_SOUND_MPS).contains(&self.speed_of_sound_mps)
            || !self.doppler_factor.is_finite()
            || !(0.0..=MAX_DOPPLER_FACTOR).contains(&self.doppler_factor)
            || !self.min_pitch_ratio.is_finite()
            || !(MIN_ALLOWED_DOPPLER_PITCH..=1.0).contains(&self.min_pitch_ratio)
            || !self.max_pitch_ratio.is_finite()
            || !(1.0..=MAX_ALLOWED_DOPPLER_PITCH).contains(&self.max_pitch_ratio)
            || self.min_pitch_ratio > self.max_pitch_ratio
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let speed_of_sound_mps =
            if self.speed_of_sound_mps.is_finite() && self.speed_of_sound_mps > 0.0 {
                self.speed_of_sound_mps
                    .clamp(MIN_SPEED_OF_SOUND_MPS, MAX_SPEED_OF_SOUND_MPS)
            } else {
                DEFAULT_SPEED_OF_SOUND_MPS
            };
        let doppler_factor = sanitize_range_f32(
            self.doppler_factor,
            0.0,
            MAX_DOPPLER_FACTOR,
            DEFAULT_DOPPLER_FACTOR,
        );
        let min_pitch_ratio = if self.min_pitch_ratio.is_finite() && self.min_pitch_ratio > 0.0 {
            self.min_pitch_ratio.clamp(MIN_ALLOWED_DOPPLER_PITCH, 1.0)
        } else {
            DEFAULT_MIN_DOPPLER_PITCH
        };
        let max_pitch_ratio = if self.max_pitch_ratio.is_finite() && self.max_pitch_ratio > 0.0 {
            self.max_pitch_ratio
                .clamp(min_pitch_ratio.max(1.0), MAX_ALLOWED_DOPPLER_PITCH)
        } else {
            DEFAULT_MAX_DOPPLER_PITCH.max(min_pitch_ratio)
        };
        Self {
            enabled: self.enabled,
            speed_of_sound_mps,
            doppler_factor,
            min_pitch_ratio,
            max_pitch_ratio,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.enabled);
        hasher.write_u32(canonical_f32_bits(self.speed_of_sound_mps));
        hasher.write_u32(canonical_f32_bits(self.doppler_factor));
        hasher.write_u32(canonical_f32_bits(self.min_pitch_ratio));
        hasher.write_u32(canonical_f32_bits(self.max_pitch_ratio));
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerRatioResult {
    pub pitch_ratio: f32,
    pub relative_radial_speed_mps: f32,
    pub clamped: bool,
    pub sanitized: bool,
}

impl DopplerRatioResult {
    #[must_use]
    pub const fn neutral(sanitized: bool) -> Self {
        Self {
            pitch_ratio: 1.0,
            relative_radial_speed_mps: 0.0,
            clamped: false,
            sanitized,
        }
    }
}

#[must_use]
pub fn solve_doppler_ratio(
    source_pos: Vec3,
    source_vel: Vec3,
    listener_pos: Vec3,
    listener_vel: Vec3,
    config: DopplerSolverConfig,
) -> DopplerRatioResult {
    let mut sanitized = config.has_malformed_params();
    let clean_cfg = config.sanitized();

    if !clean_cfg.enabled || clean_cfg.doppler_factor <= 0.0 {
        if !source_pos.is_finite()
            || !listener_pos.is_finite()
            || !source_vel.is_finite()
            || !listener_vel.is_finite()
        {
            sanitized = true;
        }
        return DopplerRatioResult::neutral(sanitized);
    }

    if !source_pos.is_finite() || !listener_pos.is_finite() {
        return DopplerRatioResult::neutral(true);
    }

    let clean_source_vel = if source_vel.is_finite() {
        source_vel
    } else {
        sanitized = true;
        Vec3::ZERO
    };
    let clean_listener_vel = if listener_vel.is_finite() {
        listener_vel
    } else {
        sanitized = true;
        Vec3::ZERO
    };

    let dx = f64::from(source_pos.x) - f64::from(listener_pos.x);
    let dy = f64::from(source_pos.y) - f64::from(listener_pos.y);
    let dz = f64::from(source_pos.z) - f64::from(listener_pos.z);
    let dist_sq = dx * dx + dy * dy + dz * dz;
    if !dist_sq.is_finite() || dist_sq <= MIN_SPATIAL_DISTANCE_M * MIN_SPATIAL_DISTANCE_M {
        if !dist_sq.is_finite() {
            sanitized = true;
        }
        return DopplerRatioResult::neutral(sanitized);
    }

    let dist = dist_sq.sqrt();
    let ux = dx / dist;
    let uy = dy / dist;
    let uz = dz / dist;

    // Positive radial projection along listener->source means moving away for source, approaching for listener.
    let v_source_away = f64::from(clean_source_vel.x) * ux
        + f64::from(clean_source_vel.y) * uy
        + f64::from(clean_source_vel.z) * uz;
    let v_listener_toward = f64::from(clean_listener_vel.x) * ux
        + f64::from(clean_listener_vel.y) * uy
        + f64::from(clean_listener_vel.z) * uz;

    if !v_source_away.is_finite() || !v_listener_toward.is_finite() {
        return DopplerRatioResult::neutral(true);
    }

    let relative_approach = v_listener_toward - v_source_away;
    let c = f64::from(clean_cfg.speed_of_sound_mps);
    let k = f64::from(clean_cfg.doppler_factor);
    let min_term = c * DOPPLER_SINGULARITY_EPSILON;

    let num = c + k * v_listener_toward;
    let den = c + k * v_source_away;
    let min_pitch = f64::from(clean_cfg.min_pitch_ratio);
    let max_pitch = f64::from(clean_cfg.max_pitch_ratio);

    let (clamped_ratio, clamped) = if den <= min_term && num <= min_term {
        let bound = if relative_approach > 0.0 {
            max_pitch
        } else if relative_approach < 0.0 {
            min_pitch
        } else {
            1.0_f64.clamp(min_pitch, max_pitch)
        };
        (bound, true)
    } else if den <= min_term {
        (max_pitch, true)
    } else if num <= min_term {
        (min_pitch, true)
    } else {
        let ratio = num / den;
        if !ratio.is_finite() {
            let bound = if relative_approach >= 0.0 {
                max_pitch
            } else {
                min_pitch
            };
            (bound, true)
        } else if ratio < min_pitch {
            (min_pitch, true)
        } else if ratio > max_pitch {
            (max_pitch, true)
        } else {
            (ratio, false)
        }
    };

    let pitch_ratio =
        (clamped_ratio as f32).clamp(clean_cfg.min_pitch_ratio, clean_cfg.max_pitch_ratio);
    let rel_speed_f32 = if (relative_approach as f32).is_finite() {
        relative_approach as f32
    } else {
        0.0
    };

    DopplerRatioResult {
        pitch_ratio: if pitch_ratio.is_finite() {
            pitch_ratio
        } else {
            1.0
        },
        relative_radial_speed_mps: rel_speed_f32,
        clamped,
        sanitized,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionDspMapping {
    pub min_gain: f32,
    pub unoccluded_lpf_hz: f32,
    pub occluded_lpf_hz: f32,
    pub gain_curve_exponent: f32,
    pub lpf_q: f32,
}

impl Default for OcclusionDspMapping {
    fn default() -> Self {
        Self {
            min_gain: DEFAULT_OCCLUSION_MIN_GAIN,
            unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            occluded_lpf_hz: DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
            gain_curve_exponent: DEFAULT_OCCLUSION_GAIN_EXPONENT,
            lpf_q: DEFAULT_BIQUAD_Q,
        }
    }
}

impl OcclusionDspMapping {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let min_gain = sanitize_unit_f32(self.min_gain, DEFAULT_OCCLUSION_MIN_GAIN);
        let raw_unocc = sanitize_range_f32(
            self.unoccluded_lpf_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        );
        let raw_occ = sanitize_range_f32(
            self.occluded_lpf_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
        );
        let occluded_lpf_hz = raw_occ.min(raw_unocc);
        let unoccluded_lpf_hz = raw_occ.max(raw_unocc);
        let gain_curve_exponent = sanitize_range_f32(
            self.gain_curve_exponent,
            0.25,
            4.0,
            DEFAULT_OCCLUSION_GAIN_EXPONENT,
        );
        let lpf_q = sanitize_range_f32(self.lpf_q, MIN_BIQUAD_Q, MAX_BIQUAD_Q, DEFAULT_BIQUAD_Q);
        Self {
            min_gain,
            unoccluded_lpf_hz,
            occluded_lpf_hz,
            gain_curve_exponent,
            lpf_q,
        }
    }

    #[must_use]
    pub fn evaluate(&self, occlusion_factor: f32) -> OcclusionDspTarget {
        let clean = self.sanitized();
        let occ = sanitize_unit_f32(occlusion_factor, 0.0);
        let shaped = f64::from(occ).powf(f64::from(clean.gain_curve_exponent));
        let gain_f64 = 1.0 - (1.0 - f64::from(clean.min_gain)) * shaped;
        let gain_scale = if gain_f64.is_finite() {
            (gain_f64 as f32).clamp(clean.min_gain, 1.0)
        } else {
            clean.min_gain
        };

        let lpf_cutoff_hz = if occ <= 0.0 {
            clean.unoccluded_lpf_hz
        } else if occ >= 1.0 {
            clean.occluded_lpf_hz
        } else {
            let hi = f64::from(clean.unoccluded_lpf_hz);
            let lo = f64::from(clean.occluded_lpf_hz);
            let ratio = (lo / hi).clamp(1e-6, 1.0);
            let cutoff = hi * ratio.powf(f64::from(occ));
            if cutoff.is_finite() {
                (cutoff as f32).clamp(clean.occluded_lpf_hz, clean.unoccluded_lpf_hz)
            } else {
                clean.occluded_lpf_hz
            }
        };

        OcclusionDspTarget {
            occlusion_factor: occ,
            gain_scale,
            lpf_cutoff_hz,
            lpf_q: clean.lpf_q,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(canonical_f32_bits(self.min_gain));
        hasher.write_u32(canonical_f32_bits(self.unoccluded_lpf_hz));
        hasher.write_u32(canonical_f32_bits(self.occluded_lpf_hz));
        hasher.write_u32(canonical_f32_bits(self.gain_curve_exponent));
        hasher.write_u32(canonical_f32_bits(self.lpf_q));
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionDspTarget {
    pub occlusion_factor: f32,
    pub gain_scale: f32,
    pub lpf_cutoff_hz: f32,
    pub lpf_q: f32,
}

impl OcclusionDspTarget {
    #[must_use]
    pub fn to_biquad_low_pass(&self, sample_rate_hz: f32) -> BiquadFilter {
        BiquadFilter::low_pass(self.lpf_cutoff_hz, sample_rate_hz, self.lpf_q)
    }

    pub fn apply_to_biquad(&self, filter: &mut BiquadFilter) {
        filter.reconfigure(
            BiquadKind::LowPass,
            self.lpf_cutoff_hz,
            filter.sample_rate_hz(),
            self.lpf_q,
            0.0,
        );
    }

    pub fn apply_to_one_pole(&self, lpf: &mut OnePoleLowPass) {
        lpf.set_cutoff_hz(self.lpf_cutoff_hz);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialAcousticsInput {
    pub source_position: Vec3,
    pub source_velocity: Vec3,
    pub listener_position: Vec3,
    pub listener_velocity: Vec3,
    pub occlusion_factor: f32,
}

impl Default for SpatialAcousticsInput {
    fn default() -> Self {
        Self {
            source_position: Vec3::ZERO,
            source_velocity: Vec3::ZERO,
            listener_position: Vec3::ZERO,
            listener_velocity: Vec3::ZERO,
            occlusion_factor: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialAcousticsSolution {
    pub distance: f32,
    pub distance_gain: f32,
    pub occlusion_gain: f32,
    pub combined_gain: f32,
    pub doppler_pitch_ratio: f32,
    pub relative_radial_speed_mps: f32,
    pub lpf_cutoff_hz: f32,
    pub lpf_q: f32,
    pub culled: bool,
    pub doppler_clamped: bool,
    pub sanitized_input: bool,
}

impl SpatialAcousticsSolution {
    #[must_use]
    pub fn to_biquad_low_pass(&self, sample_rate_hz: f32) -> BiquadFilter {
        BiquadFilter::low_pass(self.lpf_cutoff_hz, sample_rate_hz, self.lpf_q)
    }

    pub fn apply_to_biquad(&self, filter: &mut BiquadFilter) {
        filter.reconfigure(
            BiquadKind::LowPass,
            self.lpf_cutoff_hz,
            filter.sample_rate_hz(),
            self.lpf_q,
            0.0,
        );
    }

    pub fn apply_to_one_pole(&self, lpf: &mut OnePoleLowPass) {
        lpf.set_cutoff_hz(self.lpf_cutoff_hz);
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(canonical_f32_bits(self.distance));
        hasher.write_u32(canonical_f32_bits(self.distance_gain));
        hasher.write_u32(canonical_f32_bits(self.occlusion_gain));
        hasher.write_u32(canonical_f32_bits(self.combined_gain));
        hasher.write_u32(canonical_f32_bits(self.doppler_pitch_ratio));
        hasher.write_u32(canonical_f32_bits(self.relative_radial_speed_mps));
        hasher.write_u32(canonical_f32_bits(self.lpf_cutoff_hz));
        hasher.write_u32(canonical_f32_bits(self.lpf_q));
        hasher.write_bool(self.culled);
        hasher.write_bool(self.doppler_clamped);
        hasher.write_bool(self.sanitized_input);
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SpatialAcousticsSolver {
    pub attenuation: DistanceAttenuationModel,
    pub doppler: DopplerSolverConfig,
    pub occlusion: OcclusionDspMapping,
}

impl SpatialAcousticsSolver {
    #[must_use]
    pub fn new(
        attenuation: DistanceAttenuationModel,
        doppler: DopplerSolverConfig,
        occlusion: OcclusionDspMapping,
    ) -> Self {
        Self {
            attenuation: attenuation.sanitized(),
            doppler: doppler.sanitized(),
            occlusion: occlusion.sanitized(),
        }
    }

    #[must_use]
    pub fn solve(&self, input: SpatialAcousticsInput) -> SpatialAcousticsSolution {
        let clean_attenuation = self.attenuation.sanitized();
        let clean_occlusion = self.occlusion.sanitized();
        let occ_bad =
            !input.occlusion_factor.is_finite() || !(0.0..=1.0).contains(&input.occlusion_factor);
        let occ_target = clean_occlusion.evaluate(input.occlusion_factor);

        let doppler_res = solve_doppler_ratio(
            input.source_position,
            input.source_velocity,
            input.listener_position,
            input.listener_velocity,
            self.doppler,
        );

        let mut sanitized_input = occ_bad || doppler_res.sanitized;

        if !input.source_position.is_finite() || !input.listener_position.is_finite() {
            return SpatialAcousticsSolution {
                distance: 0.0,
                distance_gain: 0.0,
                occlusion_gain: occ_target.gain_scale,
                combined_gain: 0.0,
                doppler_pitch_ratio: 1.0,
                relative_radial_speed_mps: 0.0,
                lpf_cutoff_hz: occ_target.lpf_cutoff_hz,
                lpf_q: occ_target.lpf_q,
                culled: true,
                doppler_clamped: false,
                sanitized_input: true,
            };
        }

        let dx = f64::from(input.source_position.x) - f64::from(input.listener_position.x);
        let dy = f64::from(input.source_position.y) - f64::from(input.listener_position.y);
        let dz = f64::from(input.source_position.z) - f64::from(input.listener_position.z);
        let dist_sq = dx * dx + dy * dy + dz * dz;
        let dist_f64 = if dist_sq.is_finite() {
            dist_sq.sqrt()
        } else {
            sanitized_input = true;
            f64::INFINITY
        };

        let (distance, distance_gain) = if dist_f64.is_finite() && (dist_f64 as f32).is_finite() {
            let d = (dist_f64 as f32).max(0.0);
            (d, clean_attenuation.evaluate(d))
        } else {
            sanitized_input = true;
            (clean_attenuation.max_distance(), 0.0)
        };

        let combined_gain = (distance_gain * occ_target.gain_scale).clamp(0.0, 1.0);
        let culled = !combined_gain.is_finite() || combined_gain <= 0.0;

        SpatialAcousticsSolution {
            distance,
            distance_gain,
            occlusion_gain: occ_target.gain_scale,
            combined_gain: if culled { 0.0 } else { combined_gain },
            doppler_pitch_ratio: doppler_res.pitch_ratio,
            relative_radial_speed_mps: doppler_res.relative_radial_speed_mps,
            lpf_cutoff_hz: occ_target.lpf_cutoff_hz,
            lpf_q: occ_target.lpf_q,
            culled,
            doppler_clamped: doppler_res.clamped,
            sanitized_input,
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.attenuation.sanitized().write_to_hasher(&mut hasher);
        self.doppler.sanitized().write_to_hasher(&mut hasher);
        self.occlusion.sanitized().write_to_hasher(&mut hasher);
        hasher.finalize()
    }
}

const fn clamp_u32(val: u32, min_val: u32, max_val: u32) -> u32 {
    if val < min_val {
        min_val
    } else if val > max_val {
        max_val
    } else {
        val
    }
}

fn sanitize_unit_f32(value: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(0.0, 1.0)
    } else if value == f32::INFINITY {
        1.0
    } else if value == f32::NEG_INFINITY {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

fn sanitize_range_f32(value: f32, min_val: f32, max_val: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(min_val, max_val)
    } else if value == f32::INFINITY {
        max_val
    } else if value == f32::NEG_INFINITY {
        min_val
    } else {
        value.clamp(min_val, max_val)
    }
}

fn sanitize_rolloff(rolloff: f32) -> f32 {
    if rolloff.is_finite() && rolloff > 0.0 {
        rolloff.clamp(MIN_ATTENUATION_ROLLOFF, MAX_ATTENUATION_ROLLOFF)
    } else {
        DEFAULT_ATTENUATION_ROLLOFF
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec3;

    use super::{
        ConcurrencyGroupConfig, ConcurrencyGroupId, DistanceAttenuationModel, DopplerSolverConfig,
        OcclusionDspMapping, SpatialAcousticsInput, SpatialAcousticsSolver, TriggerDeduplicator,
        TriggerKey, TriggerThrottleDecision, TriggerThrottlePolicy, VoiceAdmissionDecision,
        VoiceAdmissionRequest, VoiceArbiter, VoiceArbiterConfig, VoiceId, VoiceRejectReason,
        VoiceStealPolicy, ms_to_sample_frames, ms_to_ticks, solve_doppler_ratio,
    };

    #[test]
    fn voice_arbiter_steal_policies_and_strict_voice_id_tie_break() {
        let mut arbiter = VoiceArbiter::new(VoiceArbiterConfig::new(8));
        let grp_old = ConcurrencyGroupId::new(1);
        arbiter.register_group(
            ConcurrencyGroupConfig::new(grp_old, 2)
                .with_steal_policy(VoiceStealPolicy::StealOldest),
        );

        assert!(
            arbiter
                .admit(
                    VoiceAdmissionRequest::new(VoiceId::new(20), grp_old)
                        .with_priority(10)
                        .with_audibility(0.8)
                        .with_duration_ticks(30),
                    5,
                )
                .is_admitted()
        );
        assert!(
            arbiter
                .admit(
                    VoiceAdmissionRequest::new(VoiceId::new(10), grp_old)
                        .with_priority(10)
                        .with_audibility(0.8)
                        .with_duration_ticks(30),
                    5,
                )
                .is_admitted()
        );
        // Same started_tick, same remaining_ticks, same audibility -> lowest VoiceId (10) is stolen.
        let decision = arbiter.admit(
            VoiceAdmissionRequest::new(VoiceId::new(30), grp_old)
                .with_priority(1)
                .with_audibility(0.1),
            6,
        );
        assert_eq!(decision.stolen_voice(), Some(VoiceId::new(10)));

        // RejectNew group
        let grp_reject = ConcurrencyGroupId::new(2);
        arbiter.register_group(
            ConcurrencyGroupConfig::new(grp_reject, 1)
                .with_steal_policy(VoiceStealPolicy::RejectNew),
        );
        assert!(
            arbiter
                .admit(VoiceAdmissionRequest::new(VoiceId::new(40), grp_reject), 6)
                .is_admitted()
        );
        assert_eq!(
            arbiter.admit(
                VoiceAdmissionRequest::new(VoiceId::new(41), grp_reject).with_priority(999),
                6,
            ),
            VoiceAdmissionDecision::Rejected {
                reason: VoiceRejectReason::GroupCapacityFull
            }
        );

        // StealQuietest group
        let grp_quiet = ConcurrencyGroupId::new(3);
        arbiter.register_group(
            ConcurrencyGroupConfig::new(grp_quiet, 2)
                .with_steal_policy(VoiceStealPolicy::StealQuietest),
        );
        assert!(
            arbiter
                .admit(
                    VoiceAdmissionRequest::new(VoiceId::new(50), grp_quiet).with_audibility(0.4),
                    6,
                )
                .is_admitted()
        );
        assert!(
            arbiter
                .admit(
                    VoiceAdmissionRequest::new(VoiceId::new(51), grp_quiet).with_audibility(0.9),
                    6,
                )
                .is_admitted()
        );
        assert_eq!(
            arbiter.admit(
                VoiceAdmissionRequest::new(VoiceId::new(52), grp_quiet).with_audibility(0.2),
                7,
            ),
            VoiceAdmissionDecision::Rejected {
                reason: VoiceRejectReason::GroupCapacityFull
            }
        );
        let steal_quiet = arbiter.admit(
            VoiceAdmissionRequest::new(VoiceId::new(53), grp_quiet).with_audibility(0.6),
            7,
        );
        assert_eq!(steal_quiet.stolen_voice(), Some(VoiceId::new(50)));
    }

    #[test]
    fn trigger_deduplicator_coalesces_cools_down_and_caps_bursts() {
        assert_eq!(ms_to_sample_frames(10, 48_000), 480);
        assert_eq!(ms_to_ticks(50, 60), 3);

        let policy = TriggerThrottlePolicy::new(4, 20, 2)
            .with_coalesce_same_clock(true)
            .with_max_coalesce_gain_boost(1.0);
        let mut dedup = TriggerDeduplicator::new(policy);
        let key = TriggerKey::asset("sfx/bullet_hit");

        assert!(matches!(
            dedup.evaluate(key.clone(), 100, 0.8),
            TriggerThrottleDecision::Allow {
                merged_count: 1,
                ..
            }
        ));
        assert!(matches!(
            dedup.evaluate(key.clone(), 100, 0.9),
            TriggerThrottleDecision::Coalesced {
                merged_count: 2,
                ..
            }
        ));
        assert_eq!(
            dedup.evaluate(key.clone(), 102, 0.8),
            TriggerThrottleDecision::ThrottledCooldown { remaining_units: 2 }
        );
        assert!(dedup.evaluate(key.clone(), 104, 0.8).is_allowed());
        assert_eq!(
            dedup.evaluate(key.clone(), 108, 0.8),
            TriggerThrottleDecision::ThrottledBurstLimit {
                window_count: 2,
                max_burst_count: 2
            }
        );
        assert!(dedup.evaluate(key, 120, 0.8).is_allowed());
    }

    #[test]
    fn spatial_acoustics_solver_guards_supersonic_zero_distance_and_nan() {
        let cfg = DopplerSolverConfig::default();

        let zero_dist = solve_doppler_ratio(
            Vec3::new(3.0, 4.0, 5.0),
            Vec3::new(-500.0, 0.0, 0.0),
            Vec3::new(3.0, 4.0, 5.0),
            Vec3::ZERO,
            cfg,
        );
        assert_eq!(zero_dist.pitch_ratio, 1.0);
        assert!(zero_dist.pitch_ratio.is_finite());

        let supersonic_approach = solve_doppler_ratio(
            Vec3::new(100.0, 0.0, 0.0),
            Vec3::new(-600.0, 0.0, 0.0),
            Vec3::ZERO,
            Vec3::ZERO,
            cfg,
        );
        assert!(supersonic_approach.clamped);
        assert_eq!(supersonic_approach.pitch_ratio, cfg.max_pitch_ratio);
        assert!(supersonic_approach.pitch_ratio.is_finite());

        let supersonic_recede = solve_doppler_ratio(
            Vec3::new(100.0, 0.0, 0.0),
            Vec3::ZERO,
            Vec3::ZERO,
            Vec3::new(-600.0, 0.0, 0.0),
            cfg,
        );
        assert!(supersonic_recede.clamped);
        assert_eq!(supersonic_recede.pitch_ratio, cfg.min_pitch_ratio);

        let solver = SpatialAcousticsSolver::new(
            DistanceAttenuationModel::exponential_clamped(2.0, 30.0, 1.25),
            cfg,
            OcclusionDspMapping::default(),
        );
        let nan_sol = solver.solve(SpatialAcousticsInput {
            source_position: Vec3::new(f32::NAN, 0.0, 0.0),
            source_velocity: Vec3::new(f32::INFINITY, 0.0, 0.0),
            listener_position: Vec3::ZERO,
            listener_velocity: Vec3::ZERO,
            occlusion_factor: f32::NAN,
        });
        assert!(nan_sol.culled);
        assert!(nan_sol.sanitized_input);
        assert_eq!(nan_sol.combined_gain, 0.0);
        assert_eq!(nan_sol.doppler_pitch_ratio, 1.0);
        assert!(nan_sol.lpf_cutoff_hz.is_finite());
    }
}
