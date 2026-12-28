pub mod acoustic_portal;
pub mod ambient_zone_crossfader;
pub mod audio_footstep_surface_material_router;
pub mod audio_lowpass_occlusion_filter_planner;
pub mod audio_reverb_zone_blend_router;
pub mod audio_voice_stealing_priority_arbiter;
pub mod backend;
pub mod bus;
pub mod combat_mix_intensity_governor;
pub mod command;
pub mod dialogue_priority_queue;
pub mod doppler_emitter;
pub mod dsp;
pub mod ducking;
pub mod dynamic_music_director;
pub mod footstep_surface_synth;
pub mod mixer_snapshot;
pub mod music;
pub mod occlusion;
pub mod output;
pub mod priority_group;
pub mod reverb;
pub mod reverb_impulse_tail_budgeter;
pub mod reverb_zones;
pub mod service;
pub mod snapshot;
pub mod sound_attenuation_cone_eval;
pub mod sound_bank;
pub mod sound_propagation_delay_queue;
pub mod sound_trigger_throttle_gate;
pub mod spatial;
pub mod synth;
pub mod telemetry;
pub mod voice_arbiter;

use std::marker::PhantomData;

pub use acoustic_portal::{
    AcousticPortalCacheStats, AcousticPortalConfig, AcousticPortalDirection, AcousticPortalGraph,
    AcousticPortalId, AcousticPortalSpec, AcousticPropagationQuery, AcousticPropagationSolution,
    AcousticPropagationStatus, AcousticRoomEnvironment, AcousticRoomId, AcousticRoomSpec,
    DEFAULT_CLOSED_PORTAL_TRANSMISSION_LOSS_MDB, DEFAULT_DIFFRACTION_BEND_COST_MM,
    DEFAULT_DIFFRACTION_BEND_LOSS_MDB, DEFAULT_DISTANCE_ATTENUATION_MDB_PER_METER,
    DEFAULT_MAX_PORTAL_HOPS, DEFAULT_MAX_PROPAGATION_COST_UNITS,
    DEFAULT_OPEN_PORTAL_DIFFRACTION_LOSS_MDB, DEFAULT_PORTAL_LPF_MAX_HZ, DEFAULT_PORTAL_LPF_MIN_HZ,
    DEFAULT_TRANSMISSION_LOSS_COST_MM_PER_DB, MAX_ALLOWED_PORTAL_HOPS, MAX_APERTURE_BPS,
    MAX_PORTAL_ATTENUATION_MDB, MAX_SAFE_COORDINATE_METERS, PORTAL_DISTANCE_UNIT_SCALE,
    attenuation_mdb_to_linear_gain, compute_distance_attenuation_mdb, diffraction_bend_bps,
    integer_distance_mm, quantize_scalar_to_mm, quantize_vec3_to_mm, safe_unit_direction_mm,
};
pub use ambient_zone_crossfader::{
    AMBIENT_ZONE_CROSSFADER_HASH_DOMAIN, AmbientLayerId, AmbientMixOutput, AmbientZoneCrossfader,
    AmbientZoneId, AmbientZoneSpec, MAX_AMBIENT_GAIN_BPS, ZoneSample,
};
pub use audio_footstep_surface_material_router::{
    AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN, AudioFootstepSurfaceMaterialRouter,
    DEFAULT_FOOTSTEP_MAX_AUDIBLE_DISTANCE_MM, DEFAULT_FOOTSTEP_MAX_GLOBAL_CONCURRENT,
    DEFAULT_FOOTSTEP_MIN_AUDIBLE_GAIN_BPS, DEFAULT_FOOTSTEP_REF_DISTANCE_MM,
    DEFAULT_FOOTSTEP_RUN_GAIN_BPS, DEFAULT_FOOTSTEP_RUN_MIN_INTERVAL_MS,
    DEFAULT_FOOTSTEP_SNEAK_GAIN_BPS, DEFAULT_FOOTSTEP_SNEAK_MAX_SPEED_MM_S,
    DEFAULT_FOOTSTEP_SNEAK_MIN_INTERVAL_MS, DEFAULT_FOOTSTEP_TRIGGER_LOG_CAPACITY,
    DEFAULT_FOOTSTEP_VOICE_DURATION_MS, DEFAULT_FOOTSTEP_WALK_GAIN_BPS,
    DEFAULT_FOOTSTEP_WALK_MAX_SPEED_MM_S, DEFAULT_FOOTSTEP_WALK_MIN_INTERVAL_MS,
    FOOTSTEP_ROUTER_BPS_SCALE, FootstepEntityId, FootstepRouteDecision, FootstepRouteRequest,
    FootstepRouterConfig, FootstepRouterError, FootstepRouterStats, FootstepSoundBankId,
    FootstepSpeedTier, FootstepSpeedTierConfig, FootstepSpeedTierPolicy, FootstepSuppressReason,
    FootstepSurfaceMaterialId, FootstepSurfaceRule, FootstepTriggerEvent, FootstepVariantId,
};
pub use audio_lowpass_occlusion_filter_planner::{
    AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN, AudioLowpassOcclusionFilterPlanner,
    DEFAULT_DRY_OCCLUDE_STEP_MDB_PER_TICK, DEFAULT_DRY_RECOVER_STEP_MDB_PER_TICK,
    DEFAULT_MAX_DRY_ATTENUATION_MDB, DEFAULT_OCCLUDE_STEP_HZ_PER_TICK,
    DEFAULT_OCCLUDED_MIN_CUTOFF_HZ, DEFAULT_OPEN_CUTOFF_HZ, DEFAULT_RECOVER_STEP_HZ_PER_TICK,
    MAX_OCCLUSION_CUTOFF_HZ, MIN_OCCLUSION_CUTOFF_HZ, OCCLUSION_BPS_SCALE, OcclusionBarrierLayer,
    OcclusionEmitterId, OcclusionFilterConfig, OcclusionFilterError, OcclusionFilterOutput,
    OcclusionFilterTarget, OcclusionMaterialId, OcclusionMaterialProfile,
};
pub use audio_reverb_zone_blend_router::{
    AUDIO_REVERB_ZONE_BLEND_ROUTER_HASH_DOMAIN, AudioReverbZoneBlendRouter,
    DEFAULT_MAX_ACTIVE_REVERB_BUSES, DEFAULT_REVERB_DRY_SLEW_STEP_BPS,
    DEFAULT_REVERB_FALLBACK_DRY_GAIN_BPS, DEFAULT_REVERB_FALLBACK_WET_GAIN_BPS,
    DEFAULT_REVERB_MIN_ACTIVE_WEIGHT_BPS, DEFAULT_REVERB_WET_ATTACK_STEP_BPS,
    DEFAULT_REVERB_WET_RELEASE_STEP_BPS, REVERB_BLEND_BPS_SCALE, ReverbBlendZoneId, ReverbBusId,
    ReverbBusSendWeight, ReverbEnvironmentKind, ReverbListenerPositionMm, ReverbZoneBlendConfig,
    ReverbZoneBlendError, ReverbZoneBlendOutput, ReverbZoneBlendSpec, ReverbZoneVolume,
};
pub use audio_voice_stealing_priority_arbiter::{
    AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN, ActiveStealableVoice,
    AudioVoiceStealingPriorityArbiter, DEFAULT_AGE_PENALTY_PER_TICK,
    DEFAULT_DISTANCE_PENALTY_PER_METER, DEFAULT_FADE_OUT_GRACE_TICKS,
    DEFAULT_MAX_AGE_PENALTY_TICKS, DEFAULT_MAX_AUDIBLE_DISTANCE_MM, DEFAULT_MAX_DISTANCE_PENALTY,
    DEFAULT_MAX_FADING_VOICES, DEFAULT_MAX_PHYSICAL_VOICES, DEFAULT_PRIORITY_WEIGHT,
    DEFAULT_STEAL_EVENT_LOG_CAPACITY, FadingStealVoice, VOICE_STEAL_FADE_GAIN_BPS_SCALE,
    VoiceStealArbiterConfig, VoiceStealArbiterError, VoiceStealArbiterStats, VoiceStealCueId,
    VoiceStealDecision, VoiceStealEvent, VoiceStealId, VoiceStealRejectReason, VoiceStealRequest,
    VoiceStealTickSummary,
};
pub use backend::{AudioBackendKind, AudioError};
pub use bus::{
    AudioBus, AudioBusPolicy, DEFAULT_MAX_COOLDOWN_MS, DEFAULT_MAX_FADE_OUT_MS,
    DEFAULT_MIN_COOLDOWN_MS, DEFAULT_MIN_FADE_OUT_MS, HARD_LIMITER_CEILING_DBFS,
    HARD_LIMITER_CEILING_LINEAR, MasterDynamicsConfig, MasterDynamicsProcessor, linear_gain_to_db,
};
pub use combat_mix_intensity_governor::{
    COMBAT_MIX_INTENSITY_GOVERNOR_HASH_DOMAIN, CombatMixError, CombatMixGovernorConfig,
    CombatMixIntensityGovernor, CombatMixOutput, CombatMixTier, DEFAULT_ALERT_THRESHOLD_BPS,
    DEFAULT_ATTACK_BPS_PER_SEC, DEFAULT_CLIMAX_THRESHOLD_BPS, DEFAULT_HOLD_PEAK_MS,
    DEFAULT_RAW_DECAY_BPS_PER_SEC, DEFAULT_RELEASE_BPS_PER_SEC, DEFAULT_SKIRMISH_THRESHOLD_BPS,
    DEFAULT_TIER_HYSTERESIS_BPS, MAX_INTENSITY_BPS, MixBusRole,
};
pub use command::{
    AttenuationCurve, AudioCommand, AudioCommandEvent, AudioFormat, AudioListenerState,
    AudioOcclusionParams, AudioPlayRequest, AudioRouting, AudioSource,
    DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, LoopConfig,
    MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ, MultiListenerEvaluation, STATIC_SFX_MAX_SECS,
    STREAMING_BGM_MIN_SECS, SpatialAudioParams, SpatialGainEvaluation,
    evaluate_multi_listener_spatial_gain, evaluate_spatial_gain,
};
pub use dialogue_priority_queue::{
    ActiveDialogueCue, DEFAULT_MAX_CONCURRENT_GLOBAL, DEFAULT_MAX_PENDING_CUES,
    DEFAULT_MIN_GAP_BETWEEN_CUES_MS, DIALOGUE_PRIORITY_QUEUE_HASH_DOMAIN, DialogueCueRequest,
    DialogueEvent, DialogueInterruptPolicy, DialoguePriorityQueue, DialogueQueueConfig,
    MAX_CONCURRENT_GLOBAL_LIMIT, MAX_PENDING_CUES_LIMIT, PendingDialogueCue,
};
pub use doppler_emitter::{
    COINCIDENT_DISTANCE_EPSILON, DEFAULT_DOPPLER_MAX_DISTANCE, DEFAULT_DOPPLER_MAX_PITCH,
    DEFAULT_DOPPLER_MIN_PITCH, DEFAULT_DOPPLER_REFERENCE_DISTANCE, DEFAULT_DOPPLER_ROLLOFF_FACTOR,
    DEFAULT_DOPPLER_SCALE, DEFAULT_DOPPLER_SMOOTHING_SECS, DEFAULT_DOPPLER_SPEED_OF_SOUND_MPS,
    DOPPLER_EMITTER_HASH_DOMAIN, DOPPLER_SINGULARITY_EPSILON, DopplerAttenuationCurve,
    DopplerConfig as DopplerEmitterConfig, DopplerEmitterError, DopplerEmitterId,
    DopplerEmitterRegistry, DopplerModulation, EmitterMotion, ListenerMotion,
    MAX_ALLOWED_PITCH_RATIO, MAX_DOPPLER_DISTANCE, MAX_DOPPLER_ROLLOFF_FACTOR, MAX_DOPPLER_SCALE,
    MAX_DOPPLER_SMOOTHING_SECS, MAX_DOPPLER_SPEED_OF_SOUND_MPS, MIN_ALLOWED_PITCH_RATIO,
    MIN_DOPPLER_DISTANCE, MIN_DOPPLER_SPEED_OF_SOUND_MPS, evaluate_attenuation_curve,
    evaluate_doppler_modulation,
};
pub use dsp::{
    BiquadCoefficients, BiquadFilter, BiquadKind, DEFAULT_BIQUAD_CUTOFF_HZ, DEFAULT_BIQUAD_Q,
    DEFAULT_DSP_CHAIN_CAPACITY, DEFAULT_DSP_SAMPLE_RATE_HZ, DEFAULT_SOFT_LIMITER_CEILING,
    DEFAULT_SOFT_LIMITER_THRESHOLD, DspChain, DspStage, MAX_BIQUAD_GAIN_DB, MAX_BIQUAD_Q,
    MAX_DSP_CHAIN_GAIN, MAX_DSP_SAMPLE_RATE_HZ, MIN_BIQUAD_CUTOFF_HZ, MIN_BIQUAD_GAIN_DB,
    MIN_BIQUAD_Q, MIN_DSP_SAMPLE_RATE_HZ, OnePoleLowPass, SoftLimiter,
};
pub use ducking::{
    BusDuckingBusState, BusDuckingController, BusDuckingEnvelopeState, BusDuckingPreset,
    BusDuckingRule, MAX_DUCKING_TIME_SECS,
};
pub use dynamic_music_director::{
    BPM_MILLI_SCALE, DEFAULT_DIRECTOR_BPM_MILLI, DEFAULT_DIRECTOR_TICK_RATE_HZ,
    DEFAULT_STEM_FADE_TICKS, DynamicMusicDirector, INTENSITY_BPS_MAX, IntensityState,
    IntensityTier, MAX_DIRECTOR_BPM_MILLI, MAX_DIRECTOR_TICK_RATE_HZ, MICRO_BEATS_PER_BEAT,
    MIN_DIRECTOR_BPM_MILLI, MusicDirectorCommand, MusicDirectorError, MusicDirectorTickOutput,
    MusicGridPosition, MusicQuantizeGrid, MusicSegmentDef, MusicSegmentId, MusicStemId,
    PendingSegmentTransition, SegmentQuantizeBoundary, StemTrackDef, StingerId, StingerTrigger,
    WEIGHT_BPS_MAX, hash_director_commands,
};
pub use footstep_surface_synth::{
    DEFAULT_FOOTSTEP_BASE_GAIN, DEFAULT_FOOTSTEP_COOLDOWN_TICKS,
    DEFAULT_FOOTSTEP_MAX_CONCURRENT_PER_TICK, DEFAULT_FOOTSTEP_MAX_PITCH,
    DEFAULT_FOOTSTEP_MIN_PITCH, DEFAULT_FOOTSTEP_MIN_SPEED_GAIN_SCALE,
    DEFAULT_FOOTSTEP_REFERENCE_SPEED, DEFAULT_FOOTSTEP_SEED, FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN,
    FootstepConfig, FootstepDispatchCommand, FootstepEmitterId, FootstepSurfaceScheduler,
    FootstepSynthError, FootstepTriggerRequest, FootstepVariantSet, MAX_ALLOWED_FOOTSTEP_PITCH,
    MAX_FOOTSTEP_GAIN, MAX_FOOTSTEP_REFERENCE_SPEED, MIN_ALLOWED_FOOTSTEP_PITCH,
    MIN_FOOTSTEP_REFERENCE_SPEED, SurfaceMaterialId,
};
pub use mixer_snapshot::{
    ActiveSnapshotLayer, BusMixParams, DEFAULT_BUS_GAIN_DB, DEFAULT_HPF_FREQ_HZ,
    DEFAULT_LPF_FREQ_HZ, MAX_BUS_GAIN_DB, MAX_HPF_FREQ_HZ, MAX_LPF_FREQ_HZ, MIN_BUS_GAIN_DB,
    MIN_FILTER_CUTOFF_HZ, MixerSnapshotBlender, NamedMixerSnapshot, ResolvedBusMix,
    SceneDuckingRule, SceneMixerPreset, SnapshotBlendMode, SnapshotBusOverride,
    SnapshotTransitionState, TransitionCurve, db_to_linear, linear_to_db,
};
pub use music::{
    DEFAULT_BPM_MILLI, DEFAULT_MUSIC_TICK_RATE_HZ, DEFAULT_SUBDIVISIONS_PER_BEAT, MAX_BPM_MILLI,
    MAX_MUSIC_TICK_RATE_HZ, MAX_STEM_FADE_SECS, MIN_BPM_MILLI, MusicClock, MusicClockSnapshot,
    MusicClockStep, MusicPosition, MusicQuantize, MusicSchedulerSnapshot, MusicSectionKind,
    MusicSectionSpec, MusicStemSpec, MusicStepOutput, MusicTransitionScheduler,
    PendingMusicStinger, PendingMusicTransition, StemGainSnapshot, TimeSignature,
    VerticalStemMixer, VerticalStemMixerSnapshot,
};
pub use occlusion::{
    DEFAULT_GRAZING_OCCLUSION_SCALE, DEFAULT_OCCLUSION_EDGE_EPSILON,
    DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN, DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
    DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS, OcclusionEvaluation, OcclusionObstacle,
    OcclusionObstacleShape, OcclusionPreset, OcclusionRayHit, OcclusionRaySolver,
    OcclusionSolverConfig, evaluate_occlusion_ray, trace_occlusion_ray, trace_occlusion_ray_into,
};
pub use output::{AudioMixEngine, AudioOutputHandle, MAX_CONCURRENT_VOICES};
pub use priority_group::{
    ActiveGroupVoice, DEFAULT_PRIORITY_GROUP_FADE_OUT_MS, PriorityGroupAllocation,
    PriorityGroupDecision, PriorityGroupPolicy, VoiceConcurrencyPolicy, VoicePreemptionStrategy,
    VoicePriorityGroupController,
};
pub use reverb::{
    AudioObstacleSample, DEFAULT_OCCLUSION_ATTACK_SECS, DEFAULT_OCCLUSION_RELEASE_SECS,
    DEFAULT_REVERB_SMOOTHING_SECS, MultiObstacleEvaluation, OcclusionSmoother, ReverbBlendResult,
    ReverbPresetParams, ReverbZone, ReverbZoneShape, ReverbZoneSmoother, aggregate_obstacles,
    evaluate_reverb_zones, evaluate_reverb_zones_with_scratch,
};
pub use reverb_impulse_tail_budgeter::{
    ActiveReverbTail, DEFAULT_MAX_ACTIVE_TAILS, DEFAULT_SILENCE_FLOOR_MDB,
    REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN, RT60_DECAY_MDB, ReverbBudgetError,
    ReverbImpulseTailBudgeter, ReverbTailBudgetConfig, ReverbTailId, ReverbTailRequest,
};
pub use reverb_zones::{
    DEFAULT_REVERB_ZONE_SMOOTHING_SECS, MAX_REVERB_ZONE_SMOOTHING_SECS, ReverbZoneBounds,
    ReverbZoneEntry, ReverbZoneMixSample, ReverbZoneMixer,
};
pub use service::{
    ActiveVoiceSnapshot, AudioConsumeSystem, AudioDriver, AudioOcclusionState, AudioPieSnapshot,
    AudioPlayOutcome, AudioPlaybackHandle, AudioPlugin, AudioService, AudioServiceConfig,
    DEFAULT_AUDIO_COMMAND_EVENT_CAPACITY, DEFAULT_AUDIO_RNG_SEED, DEFAULT_MAX_PLAYED_RECORDS,
};
pub use snapshot::{
    AudioBusBlendedState, AudioBusSnapshot, AudioBusSnapshotState, AudioSnapshotBlender,
    MAX_SNAPSHOT_TRANSITION_SECS, MixerSnapshot, MixerSnapshotPreset,
};
pub use sound_attenuation_cone_eval::{
    AttenuationConeProfile, AttenuationProfileId, CONE_COS_BPS_SCALE, ConeEvalInput,
    ConeEvalOutput, DEFAULT_AIR_ABSORPTION_START_MM, DEFAULT_MAX_DIST_MM,
    DEFAULT_MAX_LPF_CUTOFF_HZ, DEFAULT_MIN_DIST_MM, DEFAULT_MIN_LPF_CUTOFF_HZ, EmitterId,
    MAX_ATTENUATION_GAIN_BPS, RolloffCurve, SOUND_ATTENUATION_CONE_EVAL_HASH_DOMAIN,
    SoundAttenuationConeEvaluator,
};
pub use sound_bank::{
    BeatQuantizedScheduler, BlendContainer, BlendCurve, BlendLayer, DEFAULT_MAX_QUANTIZED_QUEUE,
    DEFAULT_QUANTIZER_BPM, DEFAULT_QUANTIZER_SUBDIVISIONS, DEFAULT_QUANTIZER_TICK_RATE_HZ,
    DEFAULT_SOUND_BANK_SEED, DeterministicPrng, DispatchedTrigger, MAX_QUANTIZER_BPM,
    MAX_QUANTIZER_SUBDIVISIONS, MAX_QUANTIZER_TICK_RATE_HZ, MAX_SOUND_GAIN, MAX_SOUND_PITCH_RATIO,
    MIN_QUANTIZER_BPM, MIN_SOUND_PITCH_RATIO, QuantizeMode, QuantizedTriggerRequest,
    QuantizerClockConfig, QueueOverflowPolicy, RandomContainer, ResolvedSound, ResolvedSoundLayer,
    ScheduleOutcome, ScheduledTrigger, SequenceContainer, SequenceMode, SoundBank, SoundContainer,
    SoundEntry, SoundEvalContext, SwitchContainer,
};
pub use sound_propagation_delay_queue::{
    AIR_ABSORPTION_STEP_MM, DEFAULT_AIR_ABSORPTION_PER_100M_PERMILLE, DEFAULT_MAX_DELAY_MS,
    DEFAULT_MAX_PENDING_EVENTS, DEFAULT_SPEED_OF_SOUND_MM_S, DEFAULT_TELEPORT_FLUSH_DISTANCE_MM,
    DelayedSoundSeq, MAX_GAIN_PERMILLE, MAX_LOWPASS_CUTOFF_HZ, MIN_LOWPASS_CUTOFF_HZ, Pos3Mm,
    PropagationConfig, PropagationError, SOUND_PROPAGATION_DELAY_QUEUE_HASH_DOMAIN,
    ScheduledAcousticWave, SoundCueId, SoundPropagationDelayQueue,
};
pub use sound_trigger_throttle_gate::{
    DEFAULT_CLUSTER_RADIUS_MM, DEFAULT_GAIN_JITTER_MILLIDB, DEFAULT_MAX_TRIGGERS_IN_WINDOW,
    DEFAULT_MIN_RETRIGGER_MS, DEFAULT_PITCH_JITTER_CENTS, DEFAULT_THROTTLE_GATE_SEED,
    DEFAULT_WINDOW_MS, SOUND_TRIGGER_THROTTLE_GATE_HASH_DOMAIN, SoundThrottleRule,
    SoundThrottleStats, SoundTriggerRequest, SoundTriggerThrottleGate, SuppressReason,
    ThrottleDecision,
};
pub use spatial::{
    DEFAULT_ATTENUATION_ROLLOFF, DEFAULT_DOPPLER_FACTOR, DEFAULT_MAX_DOPPLER_PITCH,
    DEFAULT_MIN_DOPPLER_PITCH, DEFAULT_SPEED_OF_SOUND_MPS, DopplerConfig, DopplerEvaluation,
    MAX_ALLOWED_DOPPLER_PITCH, MAX_ATTENUATION_ROLLOFF, MAX_DOPPLER_FACTOR, MAX_SPEED_OF_SOUND_MPS,
    MIN_ALLOWED_DOPPLER_PITCH, MIN_ATTENUATION_ROLLOFF, MIN_SPEED_OF_SOUND_MPS,
    SpatialAttenuationPreset, SpatialAttenuationProfile, compute_doppler_pitch,
    evaluate_distance_attenuation, sanitize_attenuation_rolloff,
};
pub use synth::{
    DEFAULT_SAMPLE_RATE_HZ, Envelope, ProceduralSynth, SfxPatch, SfxVoiceSpec, Waveform,
};
pub use telemetry::{AudioRejectionReason, AudioTelemetry, PlayedAudioRecord};
pub use voice_arbiter::{
    ActiveArbiterVoice, ConcurrencyGroupConfig, ConcurrencyGroupId, DEFAULT_ARBITER_FADE_OUT_MS,
    DEFAULT_ARBITER_MAX_TOTAL_VOICES, DEFAULT_OCCLUSION_GAIN_EXPONENT, DEFAULT_OCCLUSION_MIN_GAIN,
    DistanceAttenuationModel, DopplerRatioResult, DopplerSolverConfig, MAX_ARBITER_FADE_OUT_MS,
    MAX_COALESCE_GAIN_BOOST, MIN_ARBITER_FADE_OUT_MS, OcclusionDspMapping, OcclusionDspTarget,
    SpatialAcousticsInput, SpatialAcousticsSolution, SpatialAcousticsSolver, TriggerDeduplicator,
    TriggerDeduplicatorTelemetry, TriggerKey, TriggerThrottleDecision, TriggerThrottlePolicy,
    VoiceAdmissionDecision, VoiceAdmissionRequest, VoiceArbiter, VoiceArbiterConfig,
    VoiceArbiterTelemetry, VoiceId, VoiceRejectReason, VoiceStealPolicy, ms_to_sample_frames,
    ms_to_ticks, solve_doppler_ratio,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioMixerState {
    pub master_volume: f32,
    pub sfx_volume: f32,
    pub muted: bool,
}

impl Default for AudioMixerState {
    fn default() -> Self {
        Self {
            master_volume: 0.8,
            sfx_volume: 1.0,
            muted: false,
        }
    }
}

impl AudioMixerState {
    #[must_use]
    pub fn effective_sfx_gain(&self) -> f32 {
        if self.muted {
            return 0.0;
        }
        let master = if self.master_volume.is_finite() {
            self.master_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let sfx = if self.sfx_volume.is_finite() {
            self.sfx_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gain = master * sfx;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    pub fn set_master_volume(&mut self, volume: f32) {
        if volume.is_finite() {
            self.master_volume = volume.clamp(0.0, 1.0);
        }
    }

    pub fn set_sfx_volume(&mut self, volume: f32) {
        if volume.is_finite() {
            self.sfx_volume = volume.clamp(0.0, 1.0);
        }
    }

    pub fn toggle_mute(&mut self) -> bool {
        self.muted = !self.muted;
        self.muted
    }
}

pub trait AudioBackend<E> {
    fn play_events(&mut self, events: &[E], mixer: &AudioMixerState);
}

pub const DEFAULT_MAX_NULL_RECORDED_EVENTS: usize = 4_096;

#[derive(Debug)]
pub struct NullAudioBackend<E = ()> {
    recorded_events: Vec<E>,
    max_recorded_events: usize,
    last_gain: f32,
}

impl<E> Default for NullAudioBackend<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> NullAudioBackend<E> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            recorded_events: Vec::new(),
            max_recorded_events: DEFAULT_MAX_NULL_RECORDED_EVENTS,
            last_gain: 0.0,
        }
    }

    #[must_use]
    pub const fn with_max_recorded_events(mut self, max_recorded_events: usize) -> Self {
        self.max_recorded_events = max_recorded_events;
        self
    }

    #[must_use]
    pub const fn max_recorded_events(&self) -> usize {
        self.max_recorded_events
    }

    #[must_use]
    pub fn recorded_events(&self) -> &[E] {
        &self.recorded_events
    }

    #[must_use]
    pub const fn last_gain(&self) -> f32 {
        self.last_gain
    }

    pub fn clear_recorded(&mut self) {
        self.recorded_events.clear();
    }
}

impl<E: Clone> AudioBackend<E> for NullAudioBackend<E> {
    fn play_events(&mut self, events: &[E], mixer: &AudioMixerState) {
        self.last_gain = mixer.effective_sfx_gain();
        let cap = self.max_recorded_events;
        if cap == 0 || events.is_empty() {
            return;
        }
        if events.len() >= cap {
            self.recorded_events.clear();
            let start = events.len() - cap;
            self.recorded_events.extend_from_slice(&events[start..]);
        } else {
            let new_len = self.recorded_events.len().saturating_add(events.len());
            if new_len > cap {
                let excess = new_len - cap;
                self.recorded_events.drain(..excess);
            }
            self.recorded_events.extend_from_slice(events);
        }
    }
}

#[must_use]
pub fn is_headless_ci_environment() -> bool {
    let ci_flag = std::env::var_os("CI").is_some()
        || std::env::var_os("GITHUB_ACTIONS").is_some()
        || std::env::var_os("UNBOUND_AUDIO_HEADLESS").is_some();
    if ci_flag {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none()
    }

    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[derive(Debug)]
pub struct AudioEngine<E, B = NullAudioBackend<E>> {
    mixer: AudioMixerState,
    backend: B,
    _event: PhantomData<fn(&[E])>,
}

impl<E> Default for AudioEngine<E, NullAudioBackend<E>>
where
    E: Clone,
{
    fn default() -> Self {
        Self::new(NullAudioBackend::new())
    }
}

impl<E, B> AudioEngine<E, B>
where
    B: AudioBackend<E>,
{
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            mixer: AudioMixerState::default(),
            backend,
            _event: PhantomData,
        }
    }

    #[must_use]
    pub const fn mixer(&self) -> &AudioMixerState {
        &self.mixer
    }

    pub fn mixer_mut(&mut self) -> &mut AudioMixerState {
        &mut self.mixer
    }

    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn submit_events(&mut self, events: &[E]) {
        if !events.is_empty() {
            self.backend.play_events(events, &self.mixer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AudioBackend, AudioEngine, AudioMixerState, DEFAULT_SAMPLE_RATE_HZ, Envelope,
        NullAudioBackend, ProceduralSynth, SfxPatch, SfxVoiceSpec, Waveform,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DummyAudioEvent {
        Ping,
        Confirm,
    }

    #[test]
    fn mixer_clamps_volume_and_respects_mute() {
        let mut mixer = AudioMixerState::default();
        mixer.set_master_volume(2.5);
        mixer.set_sfx_volume(0.5);
        assert!((mixer.effective_sfx_gain() - 0.5).abs() < 1e-6);

        mixer.set_master_volume(f32::NAN);
        assert!((mixer.effective_sfx_gain() - 0.5).abs() < 1e-6);

        assert!(mixer.toggle_mute());
        assert_eq!(mixer.effective_sfx_gain(), 0.0);
    }

    #[test]
    fn null_audio_engine_records_events_in_headless_mode() {
        let mut engine = AudioEngine::<DummyAudioEvent>::default();
        let events = [DummyAudioEvent::Ping, DummyAudioEvent::Confirm];
        engine.submit_events(&events);
        assert_eq!(engine.backend().recorded_events(), &events);
        assert!(engine.backend().last_gain() > 0.0);
    }

    #[test]
    fn procedural_synth_renders_bounded_pcm_and_clamps_sample_rate() {
        let synth = ProceduralSynth::new(DEFAULT_SAMPLE_RATE_HZ);
        let patch = SfxPatch {
            name: "test_ping",
            voices: vec![SfxVoiceSpec {
                waveform: Waveform::Sine,
                start_freq_hz: 440.0,
                end_freq_hz: 660.0,
                duration_secs: 0.08,
                delay_secs: 0.0,
                gain: 0.5,
                envelope: Envelope::percussive(0.005, 0.05),
            }],
        };
        let samples = synth.render_patch(&patch, 0.8);
        assert!(!samples.is_empty());
        assert!(
            samples
                .iter()
                .all(|&sample| sample.is_finite() && (-1.0..=1.0).contains(&sample))
        );

        let low_sr = ProceduralSynth::new(1_000);
        assert_eq!(low_sr.sample_rate_hz(), 8_000);
        assert!(low_sr.render_patch(&patch, 0.0).is_empty());
    }

    #[test]
    fn null_audio_backend_bounds_recorded_events() {
        let mut backend = NullAudioBackend::<u32>::new().with_max_recorded_events(3);
        let mixer = AudioMixerState::default();
        backend.play_events(&[1, 2], &mixer);
        backend.play_events(&[3, 4], &mixer);
        assert_eq!(backend.recorded_events(), &[2, 3, 4]);

        backend.play_events(&[10, 11, 12, 13], &mixer);
        assert_eq!(backend.recorded_events(), &[11, 12, 13]);

        let mut disabled = NullAudioBackend::<u32>::new().with_max_recorded_events(0);
        disabled.play_events(&[1, 2, 3], &mixer);
        assert!(disabled.recorded_events().is_empty());
    }
}
