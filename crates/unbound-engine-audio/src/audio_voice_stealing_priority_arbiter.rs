use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator used by [`AudioVoiceStealingPriorityArbiter::state_digest`].
pub const AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN: &[u8] =
    b"unbound.audio.audio_voice_stealing_priority_arbiter.v1";

/// Basis-point scale (10,000 = 100.00%) used for integer fade-out gain reporting.
pub const VOICE_STEAL_FADE_GAIN_BPS_SCALE: u32 = 10_000;

/// Default maximum number of active physical audio channels.
pub const DEFAULT_MAX_PHYSICAL_VOICES: u32 = 32;
/// Default integer multiplier applied to each voice's priority level.
pub const DEFAULT_PRIORITY_WEIGHT: u32 = 1_000;
/// Default integer score penalty applied per meter (1,000 mm) of distance.
pub const DEFAULT_DISTANCE_PENALTY_PER_METER: u32 = 50;
/// Default cap on distance attenuation score penalty.
pub const DEFAULT_MAX_DISTANCE_PENALTY: u32 = 50_000;
/// Default maximum audible distance in millimeters (100 m); 0 disables distance culling.
pub const DEFAULT_MAX_AUDIBLE_DISTANCE_MM: u32 = 100_000;
/// Default integer score penalty applied per elapsed playback tick.
pub const DEFAULT_AGE_PENALTY_PER_TICK: u32 = 4;
/// Default cap on elapsed ticks that contribute to playback-age score decay.
pub const DEFAULT_MAX_AGE_PENALTY_TICKS: u32 = 600;
/// Default fade-out grace window in ticks for stolen or gracefully stopped voices.
pub const DEFAULT_FADE_OUT_GRACE_TICKS: u32 = 8;
/// Default maximum number of concurrently fading-out voices.
pub const DEFAULT_MAX_FADING_VOICES: u32 = 32;
/// Default bounded capacity of recorded voice-stealing events.
pub const DEFAULT_STEAL_EVENT_LOG_CAPACITY: usize = 256;

const MILLIMETERS_PER_METER: u128 = 1_000;

/// Deterministic unique identifier for a voice managed by [`AudioVoiceStealingPriorityArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VoiceStealId(pub u64);

/// Logical cue or sound asset identifier associated with a voice request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VoiceStealCueId(pub u32);

/// Pure-integer configuration for [`AudioVoiceStealingPriorityArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceStealArbiterConfig {
    /// Fixed budget of concurrently active physical voice channels (must be `>= 1`).
    pub max_physical_voices: u32,
    /// Integer multiplier applied to `VoiceStealRequest::priority` (must be `>= 1`).
    pub priority_weight: u32,
    /// Score penalty subtracted per meter (1,000 mm) of source-to-listener distance.
    pub distance_penalty_per_meter: u32,
    /// Upper bound on distance score penalty (0 disables the cap).
    pub max_distance_penalty: u32,
    /// Maximum audible distance in millimeters (0 disables early distance culling).
    pub max_audible_distance_mm: u32,
    /// Score penalty subtracted per elapsed playback tick.
    pub age_penalty_per_tick: u32,
    /// Maximum elapsed ticks counted toward age penalty.
    pub max_age_penalty_ticks: u32,
    /// Default fade-out grace window in ticks when a voice is stolen.
    pub fade_out_grace_ticks: u32,
    /// Maximum number of concurrently fading voices retained in the fade-out table.
    pub max_fading_voices: u32,
    /// Whether an incoming voice with a score equal to the lowest unprotected victim may steal.
    pub allow_equal_score_steal: bool,
    /// Bounded ring capacity for recorded [`VoiceStealEvent`] entries.
    pub event_log_capacity: usize,
}

impl Default for VoiceStealArbiterConfig {
    fn default() -> Self {
        Self {
            max_physical_voices: DEFAULT_MAX_PHYSICAL_VOICES,
            priority_weight: DEFAULT_PRIORITY_WEIGHT,
            distance_penalty_per_meter: DEFAULT_DISTANCE_PENALTY_PER_METER,
            max_distance_penalty: DEFAULT_MAX_DISTANCE_PENALTY,
            max_audible_distance_mm: DEFAULT_MAX_AUDIBLE_DISTANCE_MM,
            age_penalty_per_tick: DEFAULT_AGE_PENALTY_PER_TICK,
            max_age_penalty_ticks: DEFAULT_MAX_AGE_PENALTY_TICKS,
            fade_out_grace_ticks: DEFAULT_FADE_OUT_GRACE_TICKS,
            max_fading_voices: DEFAULT_MAX_FADING_VOICES,
            allow_equal_score_steal: false,
            event_log_capacity: DEFAULT_STEAL_EVENT_LOG_CAPACITY,
        }
    }
}

/// Validation or lookup errors returned by [`AudioVoiceStealingPriorityArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceStealArbiterError {
    InvalidConfig(&'static str),
    UnknownVoice(VoiceStealId),
}

impl fmt::Display for VoiceStealArbiterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid voice stealing config: {reason}"),
            Self::UnknownVoice(id) => write!(f, "unknown voice id: {}", id.0),
        }
    }
}

impl std::error::Error for VoiceStealArbiterError {}

/// Input parameters for requesting a physical voice slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceStealRequest {
    pub cue_id: VoiceStealCueId,
    /// Base integer priority (higher value = more important).
    pub priority: u16,
    /// Source-to-listener distance in millimeters.
    pub distance_mm: u32,
    /// Playback duration in ticks (`0` means looping / indefinite until stopped or stolen).
    pub duration_ticks: u32,
    /// Protected voices cannot be stolen by incoming requests.
    pub protected: bool,
    /// Optional per-voice fade-out grace override in ticks (`None` uses config default).
    pub fade_out_grace_ticks_override: Option<u32>,
}

impl VoiceStealRequest {
    #[must_use]
    pub const fn new(
        cue_id: VoiceStealCueId,
        priority: u16,
        distance_mm: u32,
        duration_ticks: u32,
    ) -> Self {
        Self {
            cue_id,
            priority,
            distance_mm,
            duration_ticks,
            protected: false,
            fade_out_grace_ticks_override: None,
        }
    }

    #[must_use]
    pub const fn with_protected(mut self, protected: bool) -> Self {
        self.protected = protected;
        self
    }

    #[must_use]
    pub const fn with_fade_out_grace_ticks(mut self, ticks: u32) -> Self {
        self.fade_out_grace_ticks_override = Some(ticks);
        self
    }
}

/// Active voice currently occupying one physical channel slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveStealableVoice {
    pub voice_id: VoiceStealId,
    pub cue_id: VoiceStealCueId,
    pub priority: u16,
    pub distance_mm: u32,
    pub started_tick: u64,
    pub duration_ticks: u32,
    pub protected: bool,
    pub fade_out_grace_ticks: u32,
}

impl ActiveStealableVoice {
    /// Returns elapsed playback ticks relative to `current_tick`.
    #[must_use]
    pub const fn elapsed_ticks(&self, current_tick: u64) -> u64 {
        current_tick.saturating_sub(self.started_tick)
    }

    /// Returns whether this finite-duration voice has expired at `current_tick`.
    #[must_use]
    pub const fn is_expired_at(&self, current_tick: u64) -> bool {
        self.duration_ticks > 0 && self.elapsed_ticks(current_tick) >= self.duration_ticks as u64
    }
}

/// Stolen or gracefully stopped voice currently ramping down in its fade-out grace window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FadingStealVoice {
    pub voice_id: VoiceStealId,
    pub cue_id: VoiceStealCueId,
    pub stolen_by: Option<VoiceStealId>,
    pub fade_started_tick: u64,
    pub total_fade_ticks: u32,
    pub remaining_fade_ticks: u32,
    pub score_at_eviction: i64,
}

impl FadingStealVoice {
    /// Returns the linear integer fade-out gain in basis points (`0..=10_000`).
    #[must_use]
    pub const fn fade_gain_bps(&self) -> u32 {
        if self.total_fade_ticks == 0 || self.remaining_fade_ticks == 0 {
            return 0;
        }
        let numerator =
            (self.remaining_fade_ticks as u64) * (VOICE_STEAL_FADE_GAIN_BPS_SCALE as u64);
        let gain = numerator / (self.total_fade_ticks as u64);
        if gain > VOICE_STEAL_FADE_GAIN_BPS_SCALE as u64 {
            VOICE_STEAL_FADE_GAIN_BPS_SCALE
        } else {
            gain as u32
        }
    }
}

/// Deterministic reason an incoming voice request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceStealRejectReason {
    /// Request distance exceeded `max_audible_distance_mm`.
    CulledByDistance,
    /// All active physical channels are occupied by protected voices.
    AllVoicesProtected,
    /// Incoming voice score was not high enough to preempt the lowest unprotected active voice.
    InsufficientScore {
        incoming_score: i64,
        lowest_victim_score: i64,
    },
}

/// Structured audit record emitted whenever an active voice is stolen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceStealEvent {
    pub seq: u64,
    pub tick: u64,
    pub incoming_voice_id: VoiceStealId,
    pub incoming_cue_id: VoiceStealCueId,
    pub incoming_score: i64,
    pub victim_voice_id: VoiceStealId,
    pub victim_cue_id: VoiceStealCueId,
    pub victim_score: i64,
    pub victim_fade_ticks: u32,
}

/// Outcome of submitting a [`VoiceStealRequest`] to [`AudioVoiceStealingPriorityArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceStealDecision {
    /// Admitted directly into a free physical channel without stealing.
    Admitted { voice_id: VoiceStealId, score: i64 },
    /// Admitted by stealing an unprotected lower-priority active voice.
    AdmittedWithSteal {
        voice_id: VoiceStealId,
        score: i64,
        steal_event: VoiceStealEvent,
    },
    /// Rejected without mutating active channels.
    Rejected { reason: VoiceStealRejectReason },
}

/// Summary of deterministic voice lifecycle transitions on a single tick advance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VoiceStealTickSummary {
    pub tick: u64,
    pub expired_active_count: u32,
    pub completed_fade_count: u32,
    pub active_voice_count: u32,
    pub fading_voice_count: u32,
}

/// Cumulative deterministic telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VoiceStealArbiterStats {
    pub total_requests: u64,
    pub admitted_direct: u64,
    pub admitted_with_steal: u64,
    pub rejected_culled_by_distance: u64,
    pub rejected_all_protected: u64,
    pub rejected_insufficient_score: u64,
    pub expired_voices: u64,
    pub completed_fades: u64,
    pub truncated_fades: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArbiterPieSnapshot {
    config: VoiceStealArbiterConfig,
    current_tick: u64,
    next_voice_id: u64,
    next_event_seq: u64,
    active_voices: BTreeMap<VoiceStealId, ActiveStealableVoice>,
    fading_voices: BTreeMap<VoiceStealId, FadingStealVoice>,
    steal_events: VecDeque<VoiceStealEvent>,
    stats: VoiceStealArbiterStats,
}

/// Pure-integer deterministic audio voice stealing priority arbiter.
///
/// Manages a fixed budget of physical voice channels using `BTreeMap` tables so that
/// scoring, victim selection, fade-out grace progression, event recording, PIE rollback,
/// and `blake3` state digests are 100% deterministic across platforms.
#[derive(Debug, Clone)]
pub struct AudioVoiceStealingPriorityArbiter {
    config: VoiceStealArbiterConfig,
    current_tick: u64,
    next_voice_id: u64,
    next_event_seq: u64,
    active_voices: BTreeMap<VoiceStealId, ActiveStealableVoice>,
    fading_voices: BTreeMap<VoiceStealId, FadingStealVoice>,
    steal_events: VecDeque<VoiceStealEvent>,
    stats: VoiceStealArbiterStats,
    pie_snapshot: Option<ArbiterPieSnapshot>,
}

impl Default for AudioVoiceStealingPriorityArbiter {
    fn default() -> Self {
        Self::new(VoiceStealArbiterConfig::default()).expect("default arbiter config is valid")
    }
}

impl AudioVoiceStealingPriorityArbiter {
    /// Creates a new deterministic voice stealing arbiter after validating `config`.
    pub fn new(config: VoiceStealArbiterConfig) -> Result<Self, VoiceStealArbiterError> {
        validate_config(config)?;
        Ok(Self {
            config,
            current_tick: 0,
            next_voice_id: 1,
            next_event_seq: 1,
            active_voices: BTreeMap::new(),
            fading_voices: BTreeMap::new(),
            steal_events: VecDeque::new(),
            stats: VoiceStealArbiterStats::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> VoiceStealArbiterConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub fn fading_voice_count(&self) -> usize {
        self.fading_voices.len()
    }

    #[must_use]
    pub fn active_voice(&self, voice_id: VoiceStealId) -> Option<&ActiveStealableVoice> {
        self.active_voices.get(&voice_id)
    }

    #[must_use]
    pub fn fading_voice(&self, voice_id: VoiceStealId) -> Option<&FadingStealVoice> {
        self.fading_voices.get(&voice_id)
    }

    #[must_use]
    pub fn active_voices(&self) -> &BTreeMap<VoiceStealId, ActiveStealableVoice> {
        &self.active_voices
    }

    #[must_use]
    pub fn fading_voices(&self) -> &BTreeMap<VoiceStealId, FadingStealVoice> {
        &self.fading_voices
    }

    #[must_use]
    pub fn steal_events(&self) -> &VecDeque<VoiceStealEvent> {
        &self.steal_events
    }

    #[must_use]
    pub const fn stats(&self) -> VoiceStealArbiterStats {
        self.stats
    }

    /// Computes the pure-integer priority score for a voice at the given playback age.
    ///
    /// Formula:
    /// `priority * priority_weight - distance_penalty(distance_mm) - age_penalty(elapsed_ticks)`
    #[must_use]
    pub fn compute_voice_score(&self, priority: u16, distance_mm: u32, elapsed_ticks: u64) -> i64 {
        let priority_term =
            i64::from(priority).saturating_mul(i64::from(self.config.priority_weight));

        let raw_distance_penalty = (u128::from(distance_mm)
            .saturating_mul(u128::from(self.config.distance_penalty_per_meter)))
            / MILLIMETERS_PER_METER;
        let capped_distance_penalty = if self.config.max_distance_penalty > 0 {
            raw_distance_penalty.min(u128::from(self.config.max_distance_penalty))
        } else {
            raw_distance_penalty
        };
        let distance_penalty = i64::try_from(capped_distance_penalty).unwrap_or(i64::MAX);

        let effective_age_ticks = elapsed_ticks.min(u64::from(self.config.max_age_penalty_ticks));
        let age_penalty = i64::try_from(effective_age_ticks)
            .unwrap_or(i64::MAX)
            .saturating_mul(i64::from(self.config.age_penalty_per_tick));

        priority_term
            .saturating_sub(distance_penalty)
            .saturating_sub(age_penalty)
    }

    /// Evaluates the current score of an active voice at `self.current_tick`.
    #[must_use]
    pub fn score_active_voice(&self, voice_id: VoiceStealId) -> Option<i64> {
        let voice = self.active_voices.get(&voice_id)?;
        Some(self.compute_voice_score(
            voice.priority,
            voice.distance_mm,
            voice.elapsed_ticks(self.current_tick),
        ))
    }

    /// Submits a voice request, allocating a free channel or deterministically stealing
    /// the lowest-scoring unprotected active voice when the physical channel budget is full.
    pub fn request_voice(&mut self, request: VoiceStealRequest) -> VoiceStealDecision {
        self.stats.total_requests = self.stats.total_requests.saturating_add(1);

        if self.config.max_audible_distance_mm > 0
            && request.distance_mm > self.config.max_audible_distance_mm
        {
            self.stats.rejected_culled_by_distance =
                self.stats.rejected_culled_by_distance.saturating_add(1);
            return VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::CulledByDistance,
            };
        }

        let incoming_score = self.compute_voice_score(request.priority, request.distance_mm, 0);
        let max_voices = self.config.max_physical_voices as usize;

        if self.active_voices.len() < max_voices {
            let voice_id = self.allocate_voice_id();
            self.insert_active_voice(voice_id, request);
            self.stats.admitted_direct = self.stats.admitted_direct.saturating_add(1);
            return VoiceStealDecision::Admitted {
                voice_id,
                score: incoming_score,
            };
        }

        let Some((victim_id, victim_score)) = self.select_steal_victim() else {
            self.stats.rejected_all_protected = self.stats.rejected_all_protected.saturating_add(1);
            return VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::AllVoicesProtected,
            };
        };

        let can_steal = if self.config.allow_equal_score_steal {
            incoming_score >= victim_score
        } else {
            incoming_score > victim_score
        };

        if !can_steal {
            self.stats.rejected_insufficient_score =
                self.stats.rejected_insufficient_score.saturating_add(1);
            return VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::InsufficientScore {
                    incoming_score,
                    lowest_victim_score: victim_score,
                },
            };
        }

        let victim = self
            .active_voices
            .remove(&victim_id)
            .expect("selected victim must exist in active_voices");
        let incoming_voice_id = self.allocate_voice_id();
        self.insert_active_voice(incoming_voice_id, request);

        let victim_fade_ticks = victim.fade_out_grace_ticks;
        if victim_fade_ticks > 0 {
            self.push_fading_voice(FadingStealVoice {
                voice_id: victim.voice_id,
                cue_id: victim.cue_id,
                stolen_by: Some(incoming_voice_id),
                fade_started_tick: self.current_tick,
                total_fade_ticks: victim_fade_ticks,
                remaining_fade_ticks: victim_fade_ticks,
                score_at_eviction: victim_score,
            });
        }

        let steal_event = VoiceStealEvent {
            seq: self.allocate_event_seq(),
            tick: self.current_tick,
            incoming_voice_id,
            incoming_cue_id: request.cue_id,
            incoming_score,
            victim_voice_id: victim.voice_id,
            victim_cue_id: victim.cue_id,
            victim_score,
            victim_fade_ticks,
        };
        self.record_steal_event(steal_event);
        self.stats.admitted_with_steal = self.stats.admitted_with_steal.saturating_add(1);

        VoiceStealDecision::AdmittedWithSteal {
            voice_id: incoming_voice_id,
            score: incoming_score,
            steal_event,
        }
    }

    /// Updates an active voice's source-to-listener distance in millimeters.
    pub fn update_voice_distance(
        &mut self,
        voice_id: VoiceStealId,
        distance_mm: u32,
    ) -> Result<(), VoiceStealArbiterError> {
        let voice = self
            .active_voices
            .get_mut(&voice_id)
            .ok_or(VoiceStealArbiterError::UnknownVoice(voice_id))?;
        voice.distance_mm = distance_mm;
        Ok(())
    }

    /// Updates an active voice's protection flag.
    pub fn set_voice_protected(
        &mut self,
        voice_id: VoiceStealId,
        protected: bool,
    ) -> Result<(), VoiceStealArbiterError> {
        let voice = self
            .active_voices
            .get_mut(&voice_id)
            .ok_or(VoiceStealArbiterError::UnknownVoice(voice_id))?;
        voice.protected = protected;
        Ok(())
    }

    /// Stops an active voice, optionally transitioning it into the fade-out grace table.
    pub fn stop_voice(
        &mut self,
        voice_id: VoiceStealId,
        use_fade_grace: bool,
    ) -> Result<bool, VoiceStealArbiterError> {
        let Some(voice) = self.active_voices.remove(&voice_id) else {
            return Err(VoiceStealArbiterError::UnknownVoice(voice_id));
        };
        let score = self.compute_voice_score(
            voice.priority,
            voice.distance_mm,
            voice.elapsed_ticks(self.current_tick),
        );
        if use_fade_grace && voice.fade_out_grace_ticks > 0 {
            self.push_fading_voice(FadingStealVoice {
                voice_id: voice.voice_id,
                cue_id: voice.cue_id,
                stolen_by: None,
                fade_started_tick: self.current_tick,
                total_fade_ticks: voice.fade_out_grace_ticks,
                remaining_fade_ticks: voice.fade_out_grace_ticks,
                score_at_eviction: score,
            });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Advances the arbiter by one simulation tick, expiring finished finite voices and
    /// progressing all fade-out grace windows deterministically.
    pub fn step_tick(&mut self) -> VoiceStealTickSummary {
        self.current_tick = self.current_tick.saturating_add(1);

        let expired_ids: Vec<VoiceStealId> = self
            .active_voices
            .iter()
            .filter_map(|(&id, voice)| voice.is_expired_at(self.current_tick).then_some(id))
            .collect();
        let expired_active_count = expired_ids.len() as u32;
        for id in expired_ids {
            self.active_voices.remove(&id);
        }
        self.stats.expired_voices = self
            .stats
            .expired_voices
            .saturating_add(u64::from(expired_active_count));

        let mut finished_fades = Vec::new();
        for (&id, fading) in &mut self.fading_voices {
            fading.remaining_fade_ticks = fading.remaining_fade_ticks.saturating_sub(1);
            if fading.remaining_fade_ticks == 0 {
                finished_fades.push(id);
            }
        }
        let completed_fade_count = finished_fades.len() as u32;
        for id in finished_fades {
            self.fading_voices.remove(&id);
        }
        self.stats.completed_fades = self
            .stats
            .completed_fades
            .saturating_add(u64::from(completed_fade_count));

        VoiceStealTickSummary {
            tick: self.current_tick,
            expired_active_count,
            completed_fade_count,
            active_voice_count: self.active_voices.len() as u32,
            fading_voice_count: self.fading_voices.len() as u32,
        }
    }

    /// Resets runtime state while preserving configuration (used by PIE teardown).
    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.next_voice_id = 1;
        self.next_event_seq = 1;
        self.active_voices.clear();
        self.fading_voices.clear();
        self.steal_events.clear();
        self.stats = VoiceStealArbiterStats::default();
    }

    /// Computes a deterministic `blake3` digest covering configuration, tick, counters,
    /// active/fading voice tables, and recorded steal events.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN);

        hasher.write_u32(self.config.max_physical_voices);
        hasher.write_u32(self.config.priority_weight);
        hasher.write_u32(self.config.distance_penalty_per_meter);
        hasher.write_u32(self.config.max_distance_penalty);
        hasher.write_u32(self.config.max_audible_distance_mm);
        hasher.write_u32(self.config.age_penalty_per_tick);
        hasher.write_u32(self.config.max_age_penalty_ticks);
        hasher.write_u32(self.config.fade_out_grace_ticks);
        hasher.write_u32(self.config.max_fading_voices);
        hasher.write_bytes(&[u8::from(self.config.allow_equal_score_steal)]);
        hasher.write_u64(self.config.event_log_capacity as u64);

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_voice_id);
        hasher.write_u64(self.next_event_seq);

        hasher.write_u64(self.stats.total_requests);
        hasher.write_u64(self.stats.admitted_direct);
        hasher.write_u64(self.stats.admitted_with_steal);
        hasher.write_u64(self.stats.rejected_culled_by_distance);
        hasher.write_u64(self.stats.rejected_all_protected);
        hasher.write_u64(self.stats.rejected_insufficient_score);
        hasher.write_u64(self.stats.expired_voices);
        hasher.write_u64(self.stats.completed_fades);
        hasher.write_u64(self.stats.truncated_fades);

        hasher.write_u64(self.active_voices.len() as u64);
        for voice in self.active_voices.values() {
            hasher.write_u64(voice.voice_id.0);
            hasher.write_u32(voice.cue_id.0);
            hasher.write_u32(u32::from(voice.priority));
            hasher.write_u32(voice.distance_mm);
            hasher.write_u64(voice.started_tick);
            hasher.write_u32(voice.duration_ticks);
            hasher.write_bytes(&[u8::from(voice.protected)]);
            hasher.write_u32(voice.fade_out_grace_ticks);
        }

        hasher.write_u64(self.fading_voices.len() as u64);
        for fading in self.fading_voices.values() {
            hasher.write_u64(fading.voice_id.0);
            hasher.write_u32(fading.cue_id.0);
            match fading.stolen_by {
                Some(id) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u64(id.0);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_u64(fading.fade_started_tick);
            hasher.write_u32(fading.total_fade_ticks);
            hasher.write_u32(fading.remaining_fade_ticks);
            hasher.write_bytes(&fading.score_at_eviction.to_le_bytes());
        }

        hasher.write_u64(self.steal_events.len() as u64);
        for event in &self.steal_events {
            hasher.write_u64(event.seq);
            hasher.write_u64(event.tick);
            hasher.write_u64(event.incoming_voice_id.0);
            hasher.write_u32(event.incoming_cue_id.0);
            hasher.write_bytes(&event.incoming_score.to_le_bytes());
            hasher.write_u64(event.victim_voice_id.0);
            hasher.write_u32(event.victim_cue_id.0);
            hasher.write_bytes(&event.victim_score.to_le_bytes());
            hasher.write_u32(event.victim_fade_ticks);
        }

        hasher.finalize()
    }

    /// Alias of [`Self::state_digest`] matching `PieParticipant::state_hash`.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn allocate_voice_id(&mut self) -> VoiceStealId {
        let id = VoiceStealId(self.next_voice_id);
        self.next_voice_id = self.next_voice_id.saturating_add(1);
        id
    }

    fn allocate_event_seq(&mut self) -> u64 {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        seq
    }

    fn insert_active_voice(&mut self, voice_id: VoiceStealId, request: VoiceStealRequest) {
        let fade_out_grace_ticks = request
            .fade_out_grace_ticks_override
            .unwrap_or(self.config.fade_out_grace_ticks);
        self.active_voices.insert(
            voice_id,
            ActiveStealableVoice {
                voice_id,
                cue_id: request.cue_id,
                priority: request.priority,
                distance_mm: request.distance_mm,
                started_tick: self.current_tick,
                duration_ticks: request.duration_ticks,
                protected: request.protected,
                fade_out_grace_ticks,
            },
        );
    }

    /// Selects the deterministic victim among non-protected active voices:
    /// 1. Lowest integer score
    /// 2. Oldest playback start tick (longest playing)
    /// 3. Farthest distance in millimeters
    /// 4. Smallest `VoiceStealId`
    fn select_steal_victim(&self) -> Option<(VoiceStealId, i64)> {
        let mut best: Option<(i64, u64, u32, VoiceStealId)> = None;
        for voice in self.active_voices.values() {
            if voice.protected {
                continue;
            }
            let score = self.compute_voice_score(
                voice.priority,
                voice.distance_mm,
                voice.elapsed_ticks(self.current_tick),
            );
            // Compare tuples where smaller tuple = preferred victim to evict.
            // Invert distance via `u32::MAX - distance_mm` so farther voices sort smaller.
            let candidate_key = (
                score,
                voice.started_tick,
                u32::MAX - voice.distance_mm,
                voice.voice_id,
            );
            match best {
                None => best = Some(candidate_key),
                Some(current_best) if candidate_key < current_best => best = Some(candidate_key),
                Some(_) => {}
            }
        }
        best.map(|(score, _, _, voice_id)| (voice_id, score))
    }

    fn push_fading_voice(&mut self, entry: FadingStealVoice) {
        let max_fading = self.config.max_fading_voices as usize;
        if max_fading == 0 {
            self.stats.truncated_fades = self.stats.truncated_fades.saturating_add(1);
            return;
        }
        while self.fading_voices.len() >= max_fading {
            let evict_id = self
                .fading_voices
                .values()
                .min_by_key(|v| (v.remaining_fade_ticks, v.fade_started_tick, v.voice_id))
                .map(|v| v.voice_id);
            if let Some(id) = evict_id {
                self.fading_voices.remove(&id);
                self.stats.truncated_fades = self.stats.truncated_fades.saturating_add(1);
            } else {
                break;
            }
        }
        self.fading_voices.insert(entry.voice_id, entry);
    }

    fn record_steal_event(&mut self, event: VoiceStealEvent) {
        if self.config.event_log_capacity == 0 {
            return;
        }
        while self.steal_events.len() >= self.config.event_log_capacity {
            self.steal_events.pop_front();
        }
        self.steal_events.push_back(event);
    }
}

impl PieParticipant for AudioVoiceStealingPriorityArbiter {
    fn participant_name(&self) -> &'static str {
        "audio_voice_stealing_priority_arbiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ArbiterPieSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            next_voice_id: self.next_voice_id,
            next_event_seq: self.next_event_seq,
            active_voices: self.active_voices.clone(),
            fading_voices: self.fading_voices.clone(),
            steal_events: self.steal_events.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.current_tick = snapshot.current_tick;
            self.next_voice_id = snapshot.next_voice_id;
            self.next_event_seq = snapshot.next_event_seq;
            self.active_voices = snapshot.active_voices;
            self.fading_voices = snapshot.fading_voices;
            self.steal_events = snapshot.steal_events;
            self.stats = snapshot.stats;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

const fn validate_config(config: VoiceStealArbiterConfig) -> Result<(), VoiceStealArbiterError> {
    if config.max_physical_voices == 0 {
        return Err(VoiceStealArbiterError::InvalidConfig(
            "max_physical_voices must be >= 1",
        ));
    }
    if config.priority_weight == 0 {
        return Err(VoiceStealArbiterError::InvalidConfig(
            "priority_weight must be >= 1",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN, AudioVoiceStealingPriorityArbiter,
        VOICE_STEAL_FADE_GAIN_BPS_SCALE, VoiceStealArbiterConfig, VoiceStealArbiterError,
        VoiceStealCueId, VoiceStealDecision, VoiceStealId, VoiceStealRejectReason,
        VoiceStealRequest,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn invalid_config_is_rejected() {
        assert!(matches!(
            AudioVoiceStealingPriorityArbiter::new(VoiceStealArbiterConfig {
                max_physical_voices: 0,
                ..VoiceStealArbiterConfig::default()
            }),
            Err(VoiceStealArbiterError::InvalidConfig(_))
        ));
        assert!(matches!(
            AudioVoiceStealingPriorityArbiter::new(VoiceStealArbiterConfig {
                priority_weight: 0,
                ..VoiceStealArbiterConfig::default()
            }),
            Err(VoiceStealArbiterError::InvalidConfig(_))
        ));
    }

    #[test]
    fn pure_integer_score_formula_combines_priority_distance_and_age() {
        let arbiter = AudioVoiceStealingPriorityArbiter::new(VoiceStealArbiterConfig {
            priority_weight: 1_000,
            distance_penalty_per_meter: 100,
            max_distance_penalty: 5_000,
            age_penalty_per_tick: 10,
            max_age_penalty_ticks: 20,
            ..VoiceStealArbiterConfig::default()
        })
        .expect("valid config");

        // priority 5 * 1000 = 5000; distance 2500mm -> 250; age 10 -> 100 => 4650
        assert_eq!(arbiter.compute_voice_score(5, 2_500, 10), 4_650);
        // Age caps at 20 ticks (200 penalty), distance caps at 5000.
        assert_eq!(arbiter.compute_voice_score(5, 90_000, 500), -200);
    }

    #[test]
    fn stealing_evicts_lowest_unprotected_voice_and_tracks_fade_grace_window() {
        let mut arbiter = AudioVoiceStealingPriorityArbiter::new(VoiceStealArbiterConfig {
            max_physical_voices: 2,
            fade_out_grace_ticks: 4,
            ..VoiceStealArbiterConfig::default()
        })
        .expect("valid config");

        let d1 = arbiter.request_voice(
            VoiceStealRequest::new(VoiceStealCueId(1), 1, 5_000, 0).with_protected(true),
        );
        let d2 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(2), 3, 10_000, 0));
        assert!(matches!(d1, VoiceStealDecision::Admitted { .. }));
        assert!(matches!(d2, VoiceStealDecision::Admitted { .. }));

        // Even though voice 1 has lower score, it is protected, so voice 2 must be stolen.
        let d3 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(3), 5, 1_000, 0));
        let steal_event = match d3 {
            VoiceStealDecision::AdmittedWithSteal {
                voice_id,
                steal_event,
                ..
            } => {
                assert_eq!(voice_id, VoiceStealId(3));
                steal_event
            }
            other => panic!("expected AdmittedWithSteal, got {other:?}"),
        };
        assert_eq!(steal_event.victim_voice_id, VoiceStealId(2));
        assert_eq!(steal_event.victim_fade_ticks, 4);
        assert_eq!(arbiter.active_voice_count(), 2);
        assert_eq!(arbiter.fading_voice_count(), 1);
        assert_eq!(
            arbiter
                .fading_voice(VoiceStealId(2))
                .expect("fading victim")
                .fade_gain_bps(),
            VOICE_STEAL_FADE_GAIN_BPS_SCALE
        );

        let s1 = arbiter.step_tick();
        assert_eq!(s1.completed_fade_count, 0);
        assert_eq!(
            arbiter
                .fading_voice(VoiceStealId(2))
                .expect("still fading")
                .fade_gain_bps(),
            7_500
        );
        for _ in 0..3 {
            let _ = arbiter.step_tick();
        }
        assert_eq!(arbiter.fading_voice_count(), 0);
        assert_eq!(arbiter.stats().completed_fades, 1);
    }

    #[test]
    fn rejects_when_all_voices_protected_or_culled_or_low_score() {
        let mut arbiter = AudioVoiceStealingPriorityArbiter::new(VoiceStealArbiterConfig {
            max_physical_voices: 1,
            max_audible_distance_mm: 20_000,
            ..VoiceStealArbiterConfig::default()
        })
        .expect("valid config");

        let culled =
            arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(9), 10, 25_000, 0));
        assert_eq!(
            culled,
            VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::CulledByDistance
            }
        );

        let _ = arbiter.request_voice(
            VoiceStealRequest::new(VoiceStealCueId(1), 5, 1_000, 0).with_protected(true),
        );
        let all_prot = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(2), 100, 0, 0));
        assert_eq!(
            all_prot,
            VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::AllVoicesProtected
            }
        );

        arbiter
            .set_voice_protected(VoiceStealId(1), false)
            .expect("unprotect voice 1");
        let low_score =
            arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(3), 2, 1_000, 0));
        assert!(matches!(
            low_score,
            VoiceStealDecision::Rejected {
                reason: VoiceStealRejectReason::InsufficientScore { .. }
            }
        ));
    }

    #[test]
    fn pie_snapshot_and_state_digest_roundtrip() {
        assert_eq!(
            AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN,
            b"unbound.audio.audio_voice_stealing_priority_arbiter.v1"
        );
        let mut arbiter = AudioVoiceStealingPriorityArbiter::default();
        assert_eq!(
            arbiter.participant_name(),
            "audio_voice_stealing_priority_arbiter"
        );
        let _ = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(1), 4, 2_000, 10));
        let before = arbiter.state_digest();
        assert_eq!(before, PieParticipant::state_hash(&arbiter));

        arbiter.capture_pie_snapshot();
        let _ = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(2), 8, 500, 0));
        let _ = arbiter.step_tick();
        assert_ne!(arbiter.state_digest(), before);

        arbiter.restore_pie_snapshot();
        assert_eq!(arbiter.state_digest(), before);
        assert_eq!(arbiter.active_voice_count(), 1);
        assert_eq!(arbiter.current_tick(), 0);
    }
}
