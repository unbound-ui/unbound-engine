use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, EngineApp, EventOverflowPolicy, HashLayer, PieParticipant,
    Plugin, Stage, System, SystemContext, TimeMachineError, TimeMachineParticipant, Vec3,
};

use crate::AudioMixerState;
use crate::backend::{
    AudioBackendKind, AudioError, AudioServiceBackend, BackendPlayParams, NullServiceBackend,
    try_create_kira_hardware_backend, try_create_kira_mock_backend,
};
use crate::bus::{AudioBus, AudioBusPolicy, MasterDynamicsConfig};
use crate::command::{
    AudioCommand, AudioCommandEvent, AudioListenerState, AudioOcclusionParams, AudioPlayRequest,
    AudioRouting, AudioSource, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
    evaluate_multi_listener_spatial_gain,
};
use crate::ducking::{BusDuckingBusState, BusDuckingController, BusDuckingPreset, BusDuckingRule};
use crate::is_headless_ci_environment;
use crate::priority_group::{
    PriorityGroupDecision, PriorityGroupPolicy, VoiceConcurrencyPolicy,
    VoicePriorityGroupController,
};
use crate::reverb::{
    AudioObstacleSample, DEFAULT_OCCLUSION_ATTACK_SECS, DEFAULT_OCCLUSION_RELEASE_SECS,
    DEFAULT_REVERB_SMOOTHING_SECS, OcclusionSmoother, ReverbBlendResult, ReverbPresetParams,
    ReverbZone, ReverbZoneShape, ReverbZoneSmoother, aggregate_obstacles, evaluate_reverb_zones,
    evaluate_reverb_zones_with_scratch,
};
use crate::snapshot::{
    AudioBusBlendedState, AudioBusSnapshot, AudioBusSnapshotState, AudioSnapshotBlender,
    MixerSnapshotPreset,
};
use crate::spatial::{DopplerConfig, compute_doppler_pitch};
use crate::synth::{DEFAULT_SAMPLE_RATE_HZ, ProceduralSynth, SfxPatch};
use crate::telemetry::{AudioRejectionReason, AudioTelemetry, PlayedAudioRecord};

pub const DEFAULT_AUDIO_RNG_SEED: u64 = 0xA0D1_0001_5EED_0060;

const MAX_PROCESSED_EVENT_KEYS: usize = 4_096;

const MAX_COOLDOWN_ENTRIES: usize = 4_096;

pub const DEFAULT_MAX_PLAYED_RECORDS: usize = 1_024;

pub const DEFAULT_AUDIO_COMMAND_EVENT_CAPACITY: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AudioDriver {
    #[default]
    Auto,
    Kira,
    KiraMock,
    Null,
}

impl AudioDriver {
    #[must_use]
    pub fn from_cli_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut iter = args.into_iter();
        let mut selected = Self::Auto;
        while let Some(arg) = iter.next() {
            let text = arg.as_ref();
            if let Some(value) = text.strip_prefix("--audio-driver=") {
                selected = Self::parse_value(value);
            } else if text == "--audio-driver"
                && let Some(next_arg) = iter.next()
            {
                selected = Self::parse_value(next_arg.as_ref());
            }
        }
        selected
    }

    #[must_use]
    pub fn from_env_and_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let from_args = Self::from_cli_args(args);
        if from_args != Self::Auto {
            return from_args;
        }
        if let Ok(env_val) = std::env::var("UNBOUND_AUDIO_DRIVER") {
            return Self::parse_value(&env_val);
        }
        Self::Auto
    }

    fn parse_value(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "null" | "none" | "headless" => Self::Null,
            "kira" => Self::Kira,
            "kira-mock" | "mock" => Self::KiraMock,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioServiceConfig {
    pub driver: AudioDriver,
    pub rng_seed: u64,
    pub sample_rate_hz: u32,
    pub fixed_dt_secs: f32,
    pub bus_policies: BTreeMap<AudioBus, AudioBusPolicy>,
    pub dynamics: MasterDynamicsConfig,
    pub stop_all_fade_out_ms: u32,
    pub max_played_records: usize,
}

impl Default for AudioServiceConfig {
    fn default() -> Self {
        let mut bus_policies = BTreeMap::new();
        for bus in AudioBus::ALL {
            bus_policies.insert(bus, bus.default_policy());
        }
        Self {
            driver: AudioDriver::Auto,
            rng_seed: DEFAULT_AUDIO_RNG_SEED,
            sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            fixed_dt_secs: 1.0 / 60.0,
            bus_policies,
            dynamics: MasterDynamicsConfig::default(),
            stop_all_fade_out_ms: 15,
            max_played_records: DEFAULT_MAX_PLAYED_RECORDS,
        }
    }
}

impl AudioServiceConfig {
    #[must_use]
    pub fn headless() -> Self {
        Self {
            driver: AudioDriver::Null,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_driver(mut self, driver: AudioDriver) -> Self {
        self.driver = driver;
        self
    }

    #[must_use]
    pub fn with_cli_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.driver = AudioDriver::from_cli_args(args);
        self
    }

    #[must_use]
    pub const fn with_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = seed;
        self
    }

    #[must_use]
    pub fn with_bus_policy(mut self, bus: AudioBus, policy: AudioBusPolicy) -> Self {
        self.bus_policies.insert(bus, policy.sanitized());
        self
    }

    #[must_use]
    pub const fn with_max_played_records(mut self, max_played_records: usize) -> Self {
        self.max_played_records = max_played_records;
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActiveVoiceSnapshot {
    pub voice_id: u64,
    pub cue_id: String,
    pub bus: AudioBus,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub effective_gain: f32,
    pub spatial_attenuation_gain: f32,
    pub occlusion_factor: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioPieSnapshot {
    pub mixer: AudioMixerState,
    pub listener: AudioListenerState,
    pub secondary_listeners: BTreeMap<u32, AudioListenerState>,
    pub rng_state: u64,
    pub bus_policies: BTreeMap<AudioBus, AudioBusPolicy>,
    pub muted_buses: BTreeSet<AudioBus>,
    pub reverb_zones: BTreeMap<u64, ReverbZone>,
    pub reverb_fallback: ReverbPresetParams,
    pub reverb_state: ReverbPresetParams,
    pub dominant_reverb_zone_id: Option<u64>,
    pub reverb_smoothing_time_secs: f32,
    pub next_voice_id: u64,
    pub last_sim_tick: Option<u64>,
    pub listener_velocity: Vec3,
    pub snapshot_blender: AudioSnapshotBlender,
    pub ducking: BusDuckingController,
    pub doppler_config: DopplerConfig,
    pub priority_groups: VoicePriorityGroupController,
    pub active_voices: BTreeMap<u64, ActiveVoiceSnapshot>,
    pub active_occlusion_states: BTreeMap<u64, AudioOcclusionState>,
    pub cooldown_last_played_ms: BTreeMap<(AudioBus, String), u64>,
    pub processed_event_keys: BTreeSet<(u64, u32)>,
}

const PIE_SNAPSHOT_CODEC_MAGIC: [u8; 4] = *b"UATM";
const PIE_SNAPSHOT_CODEC_VERSION: u16 = 2;

impl AudioPieSnapshot {
    #[must_use]
    pub fn encode_deterministic_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&PIE_SNAPSHOT_CODEC_MAGIC);
        buf.extend_from_slice(&PIE_SNAPSHOT_CODEC_VERSION.to_le_bytes());

        tm_write_f32(&mut buf, self.mixer.master_volume);
        tm_write_f32(&mut buf, self.mixer.sfx_volume);
        buf.push(u8::from(self.mixer.muted));

        tm_write_listener(&mut buf, self.listener);
        tm_write_u32(&mut buf, self.secondary_listeners.len() as u32);
        for (&id, &state) in &self.secondary_listeners {
            tm_write_u32(&mut buf, id);
            tm_write_listener(&mut buf, state);
        }

        tm_write_u64(&mut buf, self.rng_state);

        for bus in AudioBus::ALL {
            let p = self
                .bus_policies
                .get(&bus)
                .copied()
                .unwrap_or_else(|| bus.default_policy())
                .sanitized();
            tm_write_u64(&mut buf, p.max_polyphony as u64);
            tm_write_u32(&mut buf, p.cooldown_ms);
            tm_write_u64(&mut buf, p.max_same_cue as u64);
            tm_write_u32(&mut buf, p.fade_out_ms);
            tm_write_f32(&mut buf, p.pitch_jitter_ratio);
            tm_write_f32(&mut buf, p.volume);
            buf.push(u8::from(self.muted_buses.contains(&bus)));
        }

        tm_write_u32(&mut buf, self.reverb_zones.len() as u32);
        for (&zone_id, zone) in &self.reverb_zones {
            tm_write_u64(&mut buf, zone_id);
            tm_write_i32(&mut buf, zone.priority);
            buf.push(u8::from(zone.enabled));
            tm_write_reverb_shape(&mut buf, zone.shape);
            tm_write_reverb_params(&mut buf, zone.params);
        }
        tm_write_reverb_params(&mut buf, self.reverb_fallback);
        tm_write_reverb_params(&mut buf, self.reverb_state);
        tm_write_option_u64(&mut buf, self.dominant_reverb_zone_id);
        tm_write_f32(&mut buf, self.reverb_smoothing_time_secs);

        tm_write_u64(&mut buf, self.next_voice_id);
        tm_write_option_u64(&mut buf, self.last_sim_tick);
        tm_write_vec3(&mut buf, self.listener_velocity);

        self.snapshot_blender.write_deterministic(&mut buf);
        self.ducking.write_deterministic(&mut buf);

        buf.push(u8::from(self.doppler_config.enabled));
        tm_write_f32(&mut buf, self.doppler_config.speed_of_sound_mps);
        tm_write_f32(&mut buf, self.doppler_config.doppler_factor);
        tm_write_f32(&mut buf, self.doppler_config.min_pitch);
        tm_write_f32(&mut buf, self.doppler_config.max_pitch);

        self.priority_groups.write_deterministic(&mut buf);

        tm_write_u32(&mut buf, self.active_voices.len() as u32);
        for (&vid, entry) in &self.active_voices {
            tm_write_u64(&mut buf, vid);
            tm_write_str(&mut buf, &entry.cue_id);
            buf.push(entry.bus.priority());
            tm_write_u64(&mut buf, entry.started_at_ms);
            tm_write_option_u64(&mut buf, entry.expires_at_ms);
            tm_write_f32(&mut buf, entry.effective_gain);
            tm_write_f32(&mut buf, entry.spatial_attenuation_gain);
            tm_write_f32(&mut buf, entry.occlusion_factor);
        }

        tm_write_u32(&mut buf, self.active_occlusion_states.len() as u32);
        for (&vid, state) in &self.active_occlusion_states {
            tm_write_u64(&mut buf, vid);
            tm_write_f32(&mut buf, state.occlusion_factor);
            tm_write_f32(&mut buf, state.occlusion_gain);
            tm_write_f32(&mut buf, state.suggested_lpf_cutoff_hz);
        }

        tm_write_u32(&mut buf, self.cooldown_last_played_ms.len() as u32);
        for ((bus, cue), &ts) in &self.cooldown_last_played_ms {
            buf.push(bus.priority());
            tm_write_str(&mut buf, cue);
            tm_write_u64(&mut buf, ts);
        }

        tm_write_u32(&mut buf, self.processed_event_keys.len() as u32);
        for &(tick, seq) in &self.processed_event_keys {
            tm_write_u64(&mut buf, tick);
            tm_write_u32(&mut buf, seq);
        }

        buf
    }

    pub fn decode_deterministic_bytes(bytes: &[u8]) -> Result<Self, AudioError> {
        let mut cursor = bytes;
        let magic = tm_read_bytes::<4>(&mut cursor)?;
        if magic != PIE_SNAPSHOT_CODEC_MAGIC {
            return Err(AudioError::InvalidSnapshot {
                reason: "invalid audio time machine snapshot magic".to_owned(),
            });
        }
        let version = tm_read_u16(&mut cursor)?;
        if version != PIE_SNAPSHOT_CODEC_VERSION {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("unsupported audio time machine snapshot version {version}"),
            });
        }

        let mut mixer = AudioMixerState::default();
        mixer.set_master_volume(tm_read_f32(&mut cursor)?);
        mixer.set_sfx_volume(tm_read_f32(&mut cursor)?);
        mixer.muted = tm_read_u8(&mut cursor)? != 0;

        let listener = tm_read_listener(&mut cursor)?;
        let sec_count = tm_read_u32(&mut cursor)? as usize;
        if sec_count > 1_024 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("secondary listener count {sec_count} exceeds limit"),
            });
        }
        let mut secondary_listeners = BTreeMap::new();
        for _ in 0..sec_count {
            let id = tm_read_u32(&mut cursor)?;
            let state = tm_read_listener(&mut cursor)?;
            secondary_listeners.insert(id, state);
        }

        let rng_state = tm_read_u64(&mut cursor)?;

        let mut bus_policies = BTreeMap::new();
        let mut muted_buses = BTreeSet::new();
        for bus in AudioBus::ALL {
            let max_polyphony = tm_read_u64(&mut cursor)? as usize;
            let cooldown_ms = tm_read_u32(&mut cursor)?;
            let max_same_cue = tm_read_u64(&mut cursor)? as usize;
            let fade_out_ms = tm_read_u32(&mut cursor)?;
            let pitch_jitter_ratio = tm_read_f32(&mut cursor)?;
            let volume = tm_read_f32(&mut cursor)?;
            let muted = tm_read_u8(&mut cursor)? != 0;
            bus_policies.insert(
                bus,
                AudioBusPolicy {
                    max_polyphony,
                    cooldown_ms,
                    max_same_cue,
                    fade_out_ms,
                    pitch_jitter_ratio,
                    volume,
                }
                .sanitized(),
            );
            if muted {
                muted_buses.insert(bus);
            }
        }

        let zone_count = tm_read_u32(&mut cursor)? as usize;
        if zone_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("reverb zone count {zone_count} exceeds limit"),
            });
        }
        let mut reverb_zones = BTreeMap::new();
        for _ in 0..zone_count {
            let zone_id = tm_read_u64(&mut cursor)?;
            let priority = tm_read_i32(&mut cursor)?;
            let enabled = tm_read_u8(&mut cursor)? != 0;
            let shape = tm_read_reverb_shape(&mut cursor)?;
            let params = tm_read_reverb_params(&mut cursor)?;
            reverb_zones.insert(
                zone_id,
                ReverbZone {
                    zone_id,
                    priority,
                    enabled,
                    shape,
                    params,
                },
            );
        }
        let reverb_fallback = tm_read_reverb_params(&mut cursor)?;
        let reverb_state = tm_read_reverb_params(&mut cursor)?;
        let dominant_reverb_zone_id = tm_read_option_u64(&mut cursor)?;
        let reverb_smoothing_time_secs = tm_read_f32(&mut cursor)?;

        let next_voice_id = tm_read_u64(&mut cursor)?;
        let last_sim_tick = tm_read_option_u64(&mut cursor)?;
        let listener_velocity = tm_read_vec3(&mut cursor)?;

        let snapshot_blender = AudioSnapshotBlender::read_deterministic(&mut cursor)?;
        let ducking = BusDuckingController::read_deterministic(&mut cursor)?;

        let doppler_config = DopplerConfig {
            enabled: tm_read_u8(&mut cursor)? != 0,
            speed_of_sound_mps: tm_read_f32(&mut cursor)?,
            doppler_factor: tm_read_f32(&mut cursor)?,
            min_pitch: tm_read_f32(&mut cursor)?,
            max_pitch: tm_read_f32(&mut cursor)?,
        }
        .sanitized();

        let priority_groups = VoicePriorityGroupController::read_deterministic(&mut cursor)?;

        let voice_count = tm_read_u32(&mut cursor)? as usize;
        if voice_count > 65_536 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("active voice count {voice_count} exceeds limit"),
            });
        }
        let mut active_voices = BTreeMap::new();
        for _ in 0..voice_count {
            let voice_id = tm_read_u64(&mut cursor)?;
            let cue_id = tm_read_str(&mut cursor)?;
            let bus = tm_wire_to_bus(tm_read_u8(&mut cursor)?)?;
            let started_at_ms = tm_read_u64(&mut cursor)?;
            let expires_at_ms = tm_read_option_u64(&mut cursor)?;
            let effective_gain = tm_read_f32(&mut cursor)?;
            let spatial_attenuation_gain = tm_read_f32(&mut cursor)?;
            let occlusion_factor = tm_read_f32(&mut cursor)?;
            active_voices.insert(
                voice_id,
                ActiveVoiceSnapshot {
                    voice_id,
                    cue_id,
                    bus,
                    started_at_ms,
                    expires_at_ms,
                    effective_gain,
                    spatial_attenuation_gain,
                    occlusion_factor,
                },
            );
        }

        let occ_count = tm_read_u32(&mut cursor)? as usize;
        if occ_count > 65_536 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("active occlusion count {occ_count} exceeds limit"),
            });
        }
        let mut active_occlusion_states = BTreeMap::new();
        for _ in 0..occ_count {
            let voice_id = tm_read_u64(&mut cursor)?;
            let occlusion_factor = tm_read_f32(&mut cursor)?;
            let occlusion_gain = tm_read_f32(&mut cursor)?;
            let suggested_lpf_cutoff_hz = tm_read_f32(&mut cursor)?;
            active_occlusion_states.insert(
                voice_id,
                AudioOcclusionState {
                    occlusion_factor,
                    occlusion_gain,
                    suggested_lpf_cutoff_hz,
                },
            );
        }

        let cd_count = tm_read_u32(&mut cursor)? as usize;
        if cd_count > MAX_COOLDOWN_ENTRIES {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("cooldown entry count {cd_count} exceeds limit"),
            });
        }
        let mut cooldown_last_played_ms = BTreeMap::new();
        for _ in 0..cd_count {
            let bus = tm_wire_to_bus(tm_read_u8(&mut cursor)?)?;
            let cue_id = tm_read_str(&mut cursor)?;
            let ts = tm_read_u64(&mut cursor)?;
            cooldown_last_played_ms.insert((bus, cue_id), ts);
        }

        let key_count = tm_read_u32(&mut cursor)? as usize;
        if key_count > MAX_PROCESSED_EVENT_KEYS {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("processed event key count {key_count} exceeds limit"),
            });
        }
        let mut processed_event_keys = BTreeSet::new();
        for _ in 0..key_count {
            let tick = tm_read_u64(&mut cursor)?;
            let seq = tm_read_u32(&mut cursor)?;
            processed_event_keys.insert((tick, seq));
        }

        if !cursor.is_empty() {
            return Err(AudioError::InvalidSnapshot {
                reason: "trailing bytes in audio time machine snapshot".to_owned(),
            });
        }

        Ok(Self {
            mixer,
            listener,
            secondary_listeners,
            rng_state,
            bus_policies,
            muted_buses,
            reverb_zones,
            reverb_fallback,
            reverb_state,
            dominant_reverb_zone_id,
            reverb_smoothing_time_secs,
            next_voice_id,
            last_sim_tick,
            listener_velocity,
            snapshot_blender,
            ducking,
            doppler_config,
            priority_groups,
            active_voices,
            active_occlusion_states,
            cooldown_last_played_ms,
            processed_event_keys,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioOcclusionState {
    pub occlusion_factor: f32,
    pub occlusion_gain: f32,
    pub suggested_lpf_cutoff_hz: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioPlaybackHandle {
    pub voice_id: u64,
    pub bus: AudioBus,
    pub routing: AudioRouting,
    pub effective_gain: f32,
    pub effective_pitch: f32,
    pub occlusion_factor: f32,
    pub suggested_lpf_cutoff_hz: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AudioPlayOutcome {
    Played(AudioPlaybackHandle),
    Skipped(AudioRejectionReason),
}

impl AudioPlayOutcome {
    #[must_use]
    pub const fn handle(self) -> Option<AudioPlaybackHandle> {
        match self {
            Self::Played(handle) => Some(handle),
            Self::Skipped(_) => None,
        }
    }

    #[must_use]
    pub const fn rejection(self) -> Option<AudioRejectionReason> {
        match self {
            Self::Played(_) => None,
            Self::Skipped(reason) => Some(reason),
        }
    }
}

pub struct AudioService {
    config: AudioServiceConfig,
    mixer: AudioMixerState,
    listener: AudioListenerState,
    secondary_listeners: BTreeMap<u32, AudioListenerState>,
    last_listener_position: Vec3,
    listener_velocity: Vec3,
    last_sim_tick: Option<u64>,
    muted_buses: BTreeSet<AudioBus>,
    reverb_zones: BTreeMap<u64, ReverbZone>,
    reverb_fallback: ReverbPresetParams,
    reverb_smoother: ReverbZoneSmoother,
    snapshot_blender: AudioSnapshotBlender,
    ducking: BusDuckingController,
    doppler_config: DopplerConfig,
    priority_groups: VoicePriorityGroupController,
    pie_snapshot: Option<AudioPieSnapshot>,
    synth: ProceduralSynth,
    rng: DeterministicRng,
    backend_kind: AudioBackendKind,
    backend_init_error: Option<String>,
    backend: Mutex<Box<dyn AudioServiceBackend>>,
    next_voice_id: u64,
    active_voices: BTreeMap<u64, ActiveVoiceSnapshot>,
    active_occlusion_states: BTreeMap<u64, AudioOcclusionState>,
    active_occlusion_smoothers: BTreeMap<u64, (OcclusionSmoother, AudioOcclusionParams)>,
    occlusion_update_scratch: Vec<(u64, AudioOcclusionState)>,
    reverb_eval_scratch: Vec<(i32, u64, f32, ReverbPresetParams)>,
    listener_eval_scratch: Vec<(u32, AudioListenerState)>,
    cooldown_last_played_ms: [BTreeMap<String, u64>; 4],
    processed_event_keys: BTreeSet<(u64, u32)>,
    telemetry: AudioTelemetry,
    played_records: Vec<PlayedAudioRecord>,
}

impl fmt::Debug for AudioService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioService")
            .field("backend_kind", &self.backend_kind)
            .field("mixer", &self.mixer)
            .field("active_voices", &self.active_voices.len())
            .field("telemetry", &self.telemetry)
            .finish()
    }
}

impl Default for AudioService {
    fn default() -> Self {
        Self::new(AudioServiceConfig::default())
    }
}

impl AudioService {
    #[must_use]
    pub fn new(mut config: AudioServiceConfig) -> Self {
        for bus in AudioBus::ALL {
            let policy = config
                .bus_policies
                .get(&bus)
                .copied()
                .unwrap_or_else(|| bus.default_policy())
                .sanitized();
            config.bus_policies.insert(bus, policy);
        }
        if !config.fixed_dt_secs.is_finite() || config.fixed_dt_secs <= 0.0 {
            config.fixed_dt_secs = 1.0 / 60.0;
        }
        config.dynamics = config.dynamics.sanitized();
        config.stop_all_fade_out_ms = config.stop_all_fade_out_ms.clamp(1, 500);

        let (backend, backend_init_error) = select_backend(&config);
        let backend_kind = backend.kind();
        let mut snapshot_blender = AudioSnapshotBlender::new();
        for bus in AudioBus::ALL {
            if let Some(policy) = config.bus_policies.get(&bus) {
                snapshot_blender.set_baseline_bus_state(
                    bus,
                    AudioBusSnapshotState::new(
                        policy.volume,
                        false,
                        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                    ),
                );
            }
        }

        Self {
            synth: ProceduralSynth::new(config.sample_rate_hz),
            rng: DeterministicRng::new(config.rng_seed),
            config,
            mixer: AudioMixerState::default(),
            listener: AudioListenerState::default(),
            secondary_listeners: BTreeMap::new(),
            last_listener_position: Vec3::ZERO,
            listener_velocity: Vec3::ZERO,
            last_sim_tick: None,
            muted_buses: BTreeSet::new(),
            reverb_zones: BTreeMap::new(),
            reverb_fallback: ReverbPresetParams::dry(),
            reverb_smoother: ReverbZoneSmoother::new(
                ReverbPresetParams::dry(),
                DEFAULT_REVERB_SMOOTHING_SECS,
            ),
            snapshot_blender,
            ducking: BusDuckingController::new(),
            doppler_config: DopplerConfig::default(),
            priority_groups: VoicePriorityGroupController::new(),
            pie_snapshot: None,
            backend_kind,
            backend_init_error,
            backend: Mutex::new(backend),
            next_voice_id: 1,
            active_voices: BTreeMap::new(),
            active_occlusion_states: BTreeMap::new(),
            active_occlusion_smoothers: BTreeMap::new(),
            occlusion_update_scratch: Vec::new(),
            reverb_eval_scratch: Vec::new(),
            listener_eval_scratch: Vec::with_capacity(4),
            cooldown_last_played_ms: [
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ],
            processed_event_keys: BTreeSet::new(),
            telemetry: AudioTelemetry::default(),
            played_records: Vec::new(),
        }
    }

    #[must_use]
    pub fn headless() -> Self {
        Self::new(AudioServiceConfig::headless())
    }

    #[must_use]
    pub fn from_cli_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::new(AudioServiceConfig::default().with_cli_args(args))
    }

    #[must_use]
    pub const fn backend_kind(&self) -> AudioBackendKind {
        self.backend_kind
    }

    #[must_use]
    pub fn backend_init_error(&self) -> Option<&str> {
        self.backend_init_error.as_deref()
    }

    #[must_use]
    pub const fn is_null_backend(&self) -> bool {
        matches!(self.backend_kind, AudioBackendKind::Null)
    }

    #[must_use]
    pub const fn mixer(&self) -> &AudioMixerState {
        &self.mixer
    }

    pub fn set_master_volume(&mut self, volume: f32) {
        if !volume.is_finite() {
            self.telemetry.record_sanitized_input();
        }
        self.mixer.set_master_volume(volume);
        let effective = if self.mixer.muted {
            0.0
        } else {
            self.mixer.master_volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective);
        }
    }

    pub fn set_sfx_volume(&mut self, volume: f32) {
        if !volume.is_finite() {
            self.telemetry.record_sanitized_input();
        }
        self.mixer.set_sfx_volume(volume);
    }

    pub fn toggle_mute(&mut self) -> bool {
        let muted = self.mixer.toggle_mute();
        let effective = if muted { 0.0 } else { self.mixer.master_volume };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective);
        }
        muted
    }

    #[must_use]
    pub const fn listener(&self) -> AudioListenerState {
        self.listener
    }

    pub fn set_listener(&mut self, listener: AudioListenerState) {
        if !listener.position.is_finite()
            || !listener.forward.is_finite()
            || !listener.up.is_finite()
        {
            self.telemetry.record_malformed_spatial();
            return;
        }
        if listener.is_valid() {
            self.listener = listener;
        } else if let Some(clean) = listener.sanitized() {
            self.telemetry.record_malformed_spatial();
            self.listener = clean;
        } else {
            self.telemetry.record_malformed_spatial();
        }
    }

    #[must_use]
    pub const fn listener_velocity(&self) -> Vec3 {
        self.listener_velocity
    }

    pub fn set_secondary_listener(&mut self, listener_id: u32, listener: AudioListenerState) {
        if listener_id == 0 {
            self.set_listener(listener);
            return;
        }
        if !listener.position.is_finite()
            || !listener.forward.is_finite()
            || !listener.up.is_finite()
        {
            self.telemetry.record_malformed_spatial();
            return;
        }
        if listener.is_valid() {
            self.secondary_listeners.insert(listener_id, listener);
        } else if let Some(clean) = listener.sanitized() {
            self.telemetry.record_malformed_spatial();
            self.secondary_listeners.insert(listener_id, clean);
        } else {
            self.telemetry.record_malformed_spatial();
        }
    }

    pub fn remove_secondary_listener(&mut self, listener_id: u32) -> bool {
        self.secondary_listeners.remove(&listener_id).is_some()
    }

    pub fn clear_secondary_listeners(&mut self) {
        self.secondary_listeners.clear();
    }

    #[must_use]
    pub fn listener_count(&self) -> usize {
        1 + self.secondary_listeners.len()
    }

    #[must_use]
    pub const fn secondary_listeners(&self) -> &BTreeMap<u32, AudioListenerState> {
        &self.secondary_listeners
    }

    pub fn set_bus_muted(&mut self, bus: AudioBus, muted: bool) {
        if muted {
            self.muted_buses.insert(bus);
        } else {
            self.muted_buses.remove(&bus);
        }
        let target_gain = if muted {
            0.0
        } else {
            self.bus_policy(bus).volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_bus_volume(bus, target_gain);
        }
    }

    #[must_use]
    pub fn is_bus_muted(&self, bus: AudioBus) -> bool {
        self.muted_buses.contains(&bus)
    }

    pub fn upsert_reverb_zone(&mut self, mut zone: ReverbZone) -> bool {
        if zone.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        if zone.shape.has_malformed_params() {
            return false;
        }
        zone.params = zone.params.sanitized();
        self.reverb_zones.insert(zone.zone_id, zone);
        true
    }

    pub fn remove_reverb_zone(&mut self, zone_id: u64) -> bool {
        self.reverb_zones.remove(&zone_id).is_some()
    }

    pub fn clear_reverb_zones(&mut self) {
        self.reverb_zones.clear();
    }

    #[must_use]
    pub fn reverb_zone_count(&self) -> usize {
        self.reverb_zones.len()
    }

    #[must_use]
    pub const fn reverb_state(&self) -> ReverbPresetParams {
        self.reverb_smoother.current()
    }

    #[must_use]
    pub const fn dominant_reverb_zone_id(&self) -> Option<u64> {
        self.reverb_smoother.dominant_zone_id()
    }

    pub fn set_reverb_smoothing_time_secs(&mut self, secs: f32) {
        if !secs.is_finite() || secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        self.reverb_smoother.set_smoothing_time_secs(secs);
    }

    #[must_use]
    pub fn evaluate_reverb_at(&self, position: Vec3) -> ReverbBlendResult {
        evaluate_reverb_zones(self.reverb_zones.values(), position, self.reverb_fallback)
    }

    pub fn register_bus_snapshot(&mut self, snapshot: AudioBusSnapshot) -> bool {
        if snapshot.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        let ok = self.snapshot_blender.register_snapshot(snapshot);
        if ok && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        ok
    }

    pub fn remove_bus_snapshot(&mut self, name: &str) -> bool {
        let removed = self.snapshot_blender.remove_snapshot(name);
        if removed {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        removed
    }

    pub fn activate_bus_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        let activated = self
            .snapshot_blender
            .activate_snapshot(name, transition_secs);
        if activated && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        activated
    }

    pub fn deactivate_bus_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        let deactivated = self
            .snapshot_blender
            .deactivate_snapshot(name, transition_secs);
        if deactivated && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        deactivated
    }

    pub fn clear_bus_snapshots(&mut self, transition_secs: f32) {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        self.snapshot_blender
            .clear_active_snapshots(transition_secs);
        if !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
    }

    #[must_use]
    pub fn active_bus_snapshot_name(&self) -> Option<&str> {
        self.snapshot_blender.active_snapshot_name()
    }

    #[must_use]
    pub const fn is_bus_snapshot_transitioning(&self) -> bool {
        self.snapshot_blender.is_transitioning()
    }

    #[must_use]
    pub fn bus_snapshot_state(&self, bus: AudioBus) -> AudioBusBlendedState {
        self.snapshot_blender.current_bus_state(bus)
    }

    #[must_use]
    pub const fn snapshot_blender(&self) -> &AudioSnapshotBlender {
        &self.snapshot_blender
    }

    #[must_use]
    pub fn snapshot_state_hash(&self) -> u64 {
        self.snapshot_blender.state_hash()
    }

    pub fn register_mixer_preset(&mut self, preset: MixerSnapshotPreset) -> bool {
        self.register_bus_snapshot(preset.build())
    }

    pub fn register_standard_mixer_presets(&mut self) {
        for preset in MixerSnapshotPreset::ALL {
            let _ = self.register_mixer_preset(preset);
        }
    }

    pub fn activate_mixer_preset(
        &mut self,
        preset: MixerSnapshotPreset,
        transition_secs: f32,
    ) -> bool {
        self.activate_bus_snapshot(preset.name(), transition_secs)
    }

    pub fn deactivate_mixer_preset(
        &mut self,
        preset: MixerSnapshotPreset,
        transition_secs: f32,
    ) -> bool {
        self.deactivate_bus_snapshot(preset.name(), transition_secs)
    }

    pub fn register_ducking_rule(&mut self, rule: BusDuckingRule) -> bool {
        if rule.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        let ok = self.ducking.register_rule(rule);
        if ok {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        ok
    }

    pub fn register_ducking_preset(&mut self, preset: BusDuckingPreset) -> bool {
        self.register_ducking_rule(preset.build())
    }

    pub fn register_standard_ducking_presets(&mut self) {
        for preset in BusDuckingPreset::ALL {
            let _ = self.register_ducking_preset(preset);
        }
    }

    pub fn remove_ducking_rule(&mut self, name: &str) -> bool {
        let removed = self.ducking.remove_rule(name);
        if removed {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        removed
    }

    pub fn trigger_bus_ducking(
        &mut self,
        rule_name: &str,
        hold_override_secs: Option<f32>,
    ) -> bool {
        if hold_override_secs.is_some_and(|s| !s.is_finite() || s < 0.0) {
            self.telemetry.record_sanitized_input();
        }
        let triggered = self.ducking.trigger_rule(rule_name, hold_override_secs);
        if triggered {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        triggered
    }

    #[must_use]
    pub fn bus_ducking_state(&self, bus: AudioBus) -> BusDuckingBusState {
        self.ducking.bus_state(bus)
    }

    #[must_use]
    pub const fn ducking_controller(&self) -> &BusDuckingController {
        &self.ducking
    }

    #[must_use]
    pub fn ducking_state_hash(&self) -> u64 {
        self.ducking.state_hash()
    }

    #[must_use]
    pub fn active_voice_snapshot(&self, voice_id: u64) -> Option<ActiveVoiceSnapshot> {
        self.active_voices.get(&voice_id).cloned()
    }

    #[must_use]
    pub fn export_time_machine_bytes(&self) -> Vec<u8> {
        self.capture_pie_snapshot().encode_deterministic_bytes()
    }

    pub fn import_time_machine_bytes(&mut self, bytes: &[u8]) -> Result<(), AudioError> {
        let snapshot = AudioPieSnapshot::decode_deterministic_bytes(bytes)?;
        self.restore_pie_snapshot(&snapshot);
        Ok(())
    }

    #[must_use]
    pub fn deterministic_blake3_hash(&self) -> [u8; 32] {
        <Self as PieParticipant>::state_hash(self)
    }

    #[must_use]
    pub const fn doppler_config(&self) -> DopplerConfig {
        self.doppler_config
    }

    pub fn set_doppler_config(&mut self, config: DopplerConfig) {
        if config.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        self.doppler_config = config.sanitized();
    }

    pub fn register_priority_group(&mut self, policy: PriorityGroupPolicy) -> bool {
        if policy.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        self.priority_groups.register_group(policy)
    }

    pub fn register_concurrency_policy(&mut self, policy: VoiceConcurrencyPolicy) -> bool {
        self.register_priority_group(policy)
    }

    pub fn remove_priority_group(&mut self, name: &str) -> bool {
        self.priority_groups.remove_group(name)
    }

    #[must_use]
    pub fn priority_group_policy(&self, name: &str) -> Option<&PriorityGroupPolicy> {
        self.priority_groups.policy(name)
    }

    #[must_use]
    pub fn active_voices_in_group(&self, name: &str) -> usize {
        self.priority_groups.active_voices_in_group(name)
    }

    #[must_use]
    pub const fn priority_group_controller(&self) -> &VoicePriorityGroupController {
        &self.priority_groups
    }

    #[must_use]
    pub fn priority_group_state_hash(&self) -> u64 {
        self.priority_groups.state_hash_u64()
    }

    #[must_use]
    pub fn bus_policy(&self, bus: AudioBus) -> AudioBusPolicy {
        self.config
            .bus_policies
            .get(&bus)
            .copied()
            .unwrap_or_else(|| bus.default_policy())
    }

    pub fn set_bus_policy(&mut self, bus: AudioBus, policy: AudioBusPolicy) {
        if !policy.volume.is_finite()
            || !policy.pitch_jitter_ratio.is_finite()
            || policy.max_polyphony == 0
        {
            self.telemetry.record_sanitized_input();
        }
        let clean = policy.sanitized();
        self.config.bus_policies.insert(bus, clean);
        self.snapshot_blender.set_baseline_bus_state(
            bus,
            AudioBusSnapshotState::new(
                clean.volume,
                self.muted_buses.contains(&bus),
                DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            ),
        );
        let backend_gain = if self.muted_buses.contains(&bus) {
            0.0
        } else {
            clean.volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_bus_volume(bus, backend_gain);
        }
    }

    #[must_use]
    pub const fn telemetry(&self) -> &AudioTelemetry {
        &self.telemetry
    }

    #[must_use]
    pub fn played_records(&self) -> &[PlayedAudioRecord] {
        &self.played_records
    }

    pub fn clear_played_records(&mut self) {
        self.played_records.clear();
    }

    #[must_use]
    pub const fn max_played_records(&self) -> usize {
        self.config.max_played_records
    }

    pub fn set_max_played_records(&mut self, max_played_records: usize) {
        self.config.max_played_records = max_played_records;
        if max_played_records == 0 {
            self.played_records.clear();
        } else if self.played_records.len() > max_played_records {
            let excess = self.played_records.len() - max_played_records;
            self.played_records.drain(..excess);
        }
    }

    #[must_use]
    pub fn active_voices(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub fn active_voices_on(&self, bus: AudioBus) -> usize {
        self.active_voices
            .values()
            .filter(|entry| entry.bus == bus)
            .count()
    }

    #[must_use]
    pub fn cooldown_entry_count(&self) -> usize {
        self.cooldown_last_played_ms.iter().map(BTreeMap::len).sum()
    }

    #[must_use]
    pub fn processed_event_key_count(&self) -> usize {
        self.processed_event_keys.len()
    }

    pub fn clear_cooldowns(&mut self) {
        for map in &mut self.cooldown_last_played_ms {
            map.clear();
        }
        self.priority_groups.clear_cooldowns();
    }

    pub fn clear_processed_event_keys(&mut self) {
        self.processed_event_keys.clear();
    }

    #[must_use]
    pub fn active_occlusion_count(&self) -> usize {
        self.active_occlusion_states.len()
    }

    #[must_use]
    pub fn voice_occlusion(&self, voice_id: u64) -> Option<AudioOcclusionState> {
        self.active_occlusion_states.get(&voice_id).copied()
    }

    pub fn set_voice_occlusion(
        &mut self,
        voice_id: u64,
        occlusion: AudioOcclusionParams,
    ) -> Option<AudioOcclusionState> {
        if !self.active_voices.contains_key(&voice_id) {
            return None;
        }
        if occlusion.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        let clean = occlusion.sanitized();
        let state = AudioOcclusionState {
            occlusion_factor: clean.occlusion,
            occlusion_gain: clean.evaluate_gain_scale(),
            suggested_lpf_cutoff_hz: clean.evaluate_lpf_cutoff_hz(),
        };
        self.active_occlusion_states.insert(voice_id, state);
        if let Some((smoother, params)) = self.active_occlusion_smoothers.get_mut(&voice_id) {
            smoother.snap(clean.occlusion, 0.0);
            *params = clean;
        }
        self.telemetry
            .record_occlusion(state.occlusion_factor, state.suggested_lpf_cutoff_hz);
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_voice_occlusion(
                voice_id,
                state.occlusion_factor,
                state.suggested_lpf_cutoff_hz,
            );
        }
        Some(state)
    }

    pub fn set_voice_obstacles(
        &mut self,
        voice_id: u64,
        obstacles: &[AudioObstacleSample],
        base_params: Option<AudioOcclusionParams>,
    ) -> Option<AudioOcclusionState> {
        if !self.active_voices.contains_key(&voice_id) {
            return None;
        }
        if obstacles
            .iter()
            .any(AudioObstacleSample::has_malformed_params)
        {
            self.telemetry.record_sanitized_input();
        }
        if base_params.is_some_and(|p| p.has_malformed_params()) {
            self.telemetry.record_sanitized_input();
        }
        let aggregated = aggregate_obstacles(obstacles);
        let initial_occ = self
            .active_occlusion_states
            .get(&voice_id)
            .map_or(0.0, |s| s.occlusion_factor);
        let base = base_params.unwrap_or_default().sanitized();
        let (smoother, stored_params) = self
            .active_occlusion_smoothers
            .entry(voice_id)
            .or_insert_with(|| {
                (
                    OcclusionSmoother::new(
                        initial_occ,
                        0.0,
                        DEFAULT_OCCLUSION_ATTACK_SECS,
                        DEFAULT_OCCLUSION_RELEASE_SECS,
                    ),
                    base,
                )
            });
        *stored_params = base;
        smoother.set_targets(aggregated.occlusion, aggregated.obstruction);
        let direct = smoother.combined_direct_factor();
        let eval_params = AudioOcclusionParams {
            occlusion: direct,
            ..*stored_params
        }
        .sanitized();
        let state = AudioOcclusionState {
            occlusion_factor: eval_params.occlusion,
            occlusion_gain: eval_params.evaluate_gain_scale(),
            suggested_lpf_cutoff_hz: eval_params.evaluate_lpf_cutoff_hz(),
        };
        self.active_occlusion_states.insert(voice_id, state);
        Some(state)
    }

    #[must_use]
    pub fn voice_reverb_send_scale(&self, voice_id: u64) -> f32 {
        if let Some((smoother, _)) = self.active_occlusion_smoothers.get(&voice_id) {
            return smoother.reverb_send_scale();
        }
        if let Some(state) = self.active_occlusion_states.get(&voice_id) {
            return (1.0 - state.occlusion_factor).clamp(0.0, 1.0);
        }
        1.0
    }

    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.active_voices.is_empty()
            && self.active_occlusion_states.is_empty()
            && self.active_occlusion_smoothers.is_empty()
            && self
                .cooldown_last_played_ms
                .iter()
                .all(BTreeMap::is_empty)
            && self.processed_event_keys.is_empty()
            && !self.snapshot_blender.is_transitioning()
            && !self.ducking.is_ducking_active()
            && self.priority_groups.is_pie_clean()
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        hash_f32(&mut h, self.mixer.master_volume);
        hash_f32(&mut h, self.mixer.sfx_volume);
        hash_u8(&mut h, u8::from(self.mixer.muted));

        hash_listener(&mut h, self.listener);
        hash_u64(&mut h, self.secondary_listeners.len() as u64);
        for (&id, &state) in &self.secondary_listeners {
            hash_u32(&mut h, id);
            hash_listener(&mut h, state);
        }
        hash_vec3(&mut h, self.listener_velocity);
        hash_option_u64(&mut h, self.last_sim_tick);

        hash_u64(&mut h, self.rng.state());
        hash_u64(&mut h, self.next_voice_id);

        for bus in AudioBus::ALL {
            let p = self.bus_policy(bus);
            hash_u8(&mut h, bus.priority());
            hash_u64(&mut h, p.max_polyphony as u64);
            hash_u32(&mut h, p.cooldown_ms);
            hash_u64(&mut h, p.max_same_cue as u64);
            hash_u32(&mut h, p.fade_out_ms);
            hash_f32(&mut h, p.pitch_jitter_ratio);
            hash_f32(&mut h, p.volume);
            hash_u8(&mut h, u8::from(self.muted_buses.contains(&bus)));
        }

        hash_reverb_params(&mut h, self.reverb_fallback);
        hash_reverb_params(&mut h, self.reverb_smoother.current());
        hash_option_u64(&mut h, self.reverb_smoother.dominant_zone_id());
        hash_f32(&mut h, self.reverb_smoother.smoothing_time_secs());
        hash_u64(&mut h, self.reverb_zones.len() as u64);
        for (&zone_id, zone) in &self.reverb_zones {
            hash_u64(&mut h, zone_id);
            hash_i32(&mut h, zone.priority);
            hash_u8(&mut h, u8::from(zone.enabled));
            hash_reverb_shape(&mut h, zone.shape);
            hash_reverb_params(&mut h, zone.params);
        }

        hash_u64(&mut h, self.active_voices.len() as u64);
        for (&vid, entry) in &self.active_voices {
            hash_u64(&mut h, vid);
            hash_bytes(&mut h, entry.cue_id.as_bytes());
            hash_u8(&mut h, entry.bus.priority());
            hash_u64(&mut h, entry.started_at_ms);
            hash_option_u64(&mut h, entry.expires_at_ms);
            hash_f32(&mut h, entry.effective_gain);
            hash_f32(&mut h, entry.spatial_attenuation_gain);
            hash_f32(&mut h, entry.occlusion_factor);
        }

        hash_u64(&mut h, self.active_occlusion_states.len() as u64);
        for (&vid, state) in &self.active_occlusion_states {
            hash_u64(&mut h, vid);
            hash_f32(&mut h, state.occlusion_factor);
            hash_f32(&mut h, state.occlusion_gain);
            hash_f32(&mut h, state.suggested_lpf_cutoff_hz);
        }

        hash_u64(&mut h, self.cooldown_entry_count() as u64);
        for bus in AudioBus::ALL {
            for (cue, &ts) in &self.cooldown_last_played_ms[bus.priority() as usize] {
                hash_u8(&mut h, bus.priority());
                hash_bytes(&mut h, cue.as_bytes());
                hash_u64(&mut h, ts);
            }
        }

        hash_u64(&mut h, self.processed_event_keys.len() as u64);
        for &(tick, seq) in &self.processed_event_keys {
            hash_u64(&mut h, tick);
            hash_u32(&mut h, seq);
        }

        hash_u64(&mut h, self.snapshot_blender.state_hash());
        hash_u64(&mut h, self.ducking.state_hash());
        hash_u8(&mut h, u8::from(self.doppler_config.enabled));
        hash_f32(&mut h, self.doppler_config.speed_of_sound_mps);
        hash_f32(&mut h, self.doppler_config.doppler_factor);
        hash_f32(&mut h, self.doppler_config.min_pitch);
        hash_f32(&mut h, self.doppler_config.max_pitch);
        hash_u64(&mut h, self.priority_groups.state_hash_u64());

        h
    }

    #[must_use]
    pub fn capture_pie_snapshot(&self) -> AudioPieSnapshot {
        AudioPieSnapshot {
            mixer: self.mixer,
            listener: self.listener,
            secondary_listeners: self.secondary_listeners.clone(),
            rng_state: self.rng.state(),
            bus_policies: self.config.bus_policies.clone(),
            muted_buses: self.muted_buses.clone(),
            reverb_zones: self.reverb_zones.clone(),
            reverb_fallback: self.reverb_fallback,
            reverb_state: self.reverb_smoother.current(),
            dominant_reverb_zone_id: self.reverb_smoother.dominant_zone_id(),
            reverb_smoothing_time_secs: self.reverb_smoother.smoothing_time_secs(),
            next_voice_id: self.next_voice_id,
            last_sim_tick: self.last_sim_tick,
            listener_velocity: self.listener_velocity,
            snapshot_blender: self.snapshot_blender.clone(),
            ducking: self.ducking.clone(),
            doppler_config: self.doppler_config,
            priority_groups: self.priority_groups.clone(),
            active_voices: self.active_voices.clone(),
            active_occlusion_states: self.active_occlusion_states.clone(),
            cooldown_last_played_ms: {
                let mut flat = BTreeMap::new();
                for bus in AudioBus::ALL {
                    for (cue, &ts) in &self.cooldown_last_played_ms[bus.priority() as usize] {
                        flat.insert((bus, cue.clone()), ts);
                    }
                }
                flat
            },
            processed_event_keys: self.processed_event_keys.clone(),
        }
    }

    pub fn reset_pie_runtime(&mut self) {
        self.stop_all();
        self.clear_played_records();
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &AudioPieSnapshot) {
        self.reset_pie_runtime();

        let mut restored_mixer = AudioMixerState::default();
        restored_mixer.set_master_volume(snapshot.mixer.master_volume);
        restored_mixer.set_sfx_volume(snapshot.mixer.sfx_volume);
        restored_mixer.muted = snapshot.mixer.muted;
        self.mixer = restored_mixer;

        self.listener = if snapshot.listener.is_valid() {
            snapshot.listener
        } else {
            snapshot.listener.sanitized().unwrap_or_default()
        };
        self.last_listener_position = self.listener.position;
        self.listener_velocity = if snapshot.listener_velocity.is_finite() {
            snapshot.listener_velocity
        } else {
            Vec3::ZERO
        };

        self.secondary_listeners.clear();
        for (&id, &state) in &snapshot.secondary_listeners {
            if id == 0 {
                continue;
            }
            if state.is_valid() {
                self.secondary_listeners.insert(id, state);
            } else if let Some(clean) = state.sanitized() {
                self.secondary_listeners.insert(id, clean);
            }
        }

        self.rng = DeterministicRng::new(snapshot.rng_state);
        self.next_voice_id = snapshot.next_voice_id.max(1);
        self.last_sim_tick = snapshot.last_sim_tick;

        self.config.bus_policies.clear();
        for bus in AudioBus::ALL {
            let policy = snapshot
                .bus_policies
                .get(&bus)
                .copied()
                .unwrap_or_else(|| bus.default_policy())
                .sanitized();
            self.config.bus_policies.insert(bus, policy);
        }
        self.muted_buses = snapshot.muted_buses.clone();

        self.reverb_zones.clear();
        for (&zone_id, zone) in &snapshot.reverb_zones {
            if !zone.shape.has_malformed_params() {
                let mut clean_zone = *zone;
                clean_zone.params = clean_zone.params.sanitized();
                self.reverb_zones.insert(zone_id, clean_zone);
            }
        }
        self.reverb_fallback = snapshot.reverb_fallback.sanitized();
        self.reverb_smoother =
            ReverbZoneSmoother::new(snapshot.reverb_state, snapshot.reverb_smoothing_time_secs);
        self.reverb_smoother
            .reset(snapshot.reverb_state, snapshot.dominant_reverb_zone_id);
        self.snapshot_blender = snapshot.snapshot_blender.clone();
        self.ducking = snapshot.ducking.clone();
        self.doppler_config = snapshot.doppler_config.sanitized();
        self.priority_groups = snapshot.priority_groups.clone();
        self.active_voices = snapshot.active_voices.clone();
        self.active_occlusion_states = snapshot.active_occlusion_states.clone();
        for map in &mut self.cooldown_last_played_ms {
            map.clear();
        }
        for ((bus, cue), &ts) in &snapshot.cooldown_last_played_ms {
            self.cooldown_last_played_ms[bus.priority() as usize].insert(cue.clone(), ts);
        }
        self.processed_event_keys = snapshot.processed_event_keys.clone();

        let effective_master = if self.mixer.muted {
            0.0
        } else {
            self.mixer.master_volume.clamp(0.0, 1.0)
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective_master);
            for (&bus, policy) in &self.config.bus_policies {
                let effective_bus = if self.muted_buses.contains(&bus) {
                    0.0
                } else {
                    policy.volume
                };
                guard.set_bus_volume(bus, effective_bus);
            }
        }
        self.sync_snapshot_bus_volumes_to_backend();
    }

    #[must_use]
    pub const fn synth(&self) -> &ProceduralSynth {
        &self.synth
    }

    pub fn advance_sim_tick(&mut self, sim_tick: u64) {
        let now_ms = self.sim_tick_to_ms(sim_tick);
        self.reap_expired_voices(now_ms);
        let _ = self.priority_groups.reap_expired_discard(sim_tick);

        let delta_ticks = match self.last_sim_tick {
            Some(prev) => sim_tick.saturating_sub(prev),
            None => u64::from(sim_tick > 0),
        };
        let dt_secs = (delta_ticks as f32 * self.config.fixed_dt_secs).clamp(0.0, 1.0);
        if dt_secs > 1e-6 {
            let delta_pos = self.listener.position - self.last_listener_position;
            let vel = delta_pos / dt_secs;
            self.listener_velocity = if vel.is_finite() { vel } else { Vec3::ZERO };
        } else {
            self.listener_velocity = Vec3::ZERO;
        }
        self.last_listener_position = self.listener.position;
        self.last_sim_tick = Some(sim_tick);

        if dt_secs > 0.0 {
            let mut bus_volumes_dirty = false;
            if self.snapshot_blender.is_transitioning() {
                let _ = self.snapshot_blender.step(dt_secs);
                bus_volumes_dirty = true;
            }
            if self.ducking.is_ducking_active() {
                let _ = self.ducking.step(dt_secs);
                bus_volumes_dirty = true;
            }
            if bus_volumes_dirty {
                self.sync_snapshot_bus_volumes_to_backend();
            }

            if !self.reverb_zones.is_empty()
                || self.reverb_smoother.current() != self.reverb_fallback
                || self.reverb_smoother.dominant_zone_id().is_some()
            {
                let blended = evaluate_reverb_zones_with_scratch(
                    self.reverb_zones.values(),
                    self.listener.position,
                    self.reverb_fallback,
                    &mut self.reverb_eval_scratch,
                );
                let smoothed = self.reverb_smoother.step(blended, dt_secs);
                self.telemetry
                    .record_reverb(self.reverb_smoother.dominant_zone_id(), smoothed.wet_mix);
            }

            self.occlusion_update_scratch.clear();
            for (&voice_id, (smoother, base_params)) in &mut self.active_occlusion_smoothers {
                let _ = smoother.step(dt_secs);
                let direct = smoother.combined_direct_factor();
                let eval_params = AudioOcclusionParams {
                    occlusion: direct,
                    ..*base_params
                }
                .sanitized();
                let state = AudioOcclusionState {
                    occlusion_factor: eval_params.occlusion,
                    occlusion_gain: eval_params.evaluate_gain_scale(),
                    suggested_lpf_cutoff_hz: eval_params.evaluate_lpf_cutoff_hz(),
                };
                self.occlusion_update_scratch.push((voice_id, state));
            }
            if !self.occlusion_update_scratch.is_empty() {
                let mut backend_guard = self.backend.lock().ok();
                for &(voice_id, state) in &self.occlusion_update_scratch {
                    self.active_occlusion_states.insert(voice_id, state);
                    self.telemetry
                        .record_occlusion(state.occlusion_factor, state.suggested_lpf_cutoff_hz);
                    if let Some(guard) = backend_guard.as_deref_mut() {
                        guard.set_voice_occlusion(
                            voice_id,
                            state.occlusion_factor,
                            state.suggested_lpf_cutoff_hz,
                        );
                    }
                }
            }
        }
    }

    pub fn play_synth_patch(
        &mut self,
        cue_id: impl Into<String>,
        bus: AudioBus,
        patch: SfxPatch,
        sim_tick: u64,
    ) -> Result<AudioPlayOutcome, AudioError> {
        self.play(AudioPlayRequest::procedural(cue_id, bus, patch), sim_tick)
    }

    pub fn play(
        &mut self,
        request: AudioPlayRequest,
        sim_tick: u64,
    ) -> Result<AudioPlayOutcome, AudioError> {
        let now_ms = self.sim_tick_to_ms(sim_tick);
        self.reap_expired_voices(now_ms);
        let _ = self.priority_groups.reap_expired_discard(sim_tick);

        let format = request.source.format();
        if request.loop_config.enabled && !format.supports_seamless_loop() {
            self.telemetry.unsupported_loop_format_count = self
                .telemetry
                .unsupported_loop_format_count
                .saturating_add(1);
            return Err(AudioError::UnsupportedLoopFormat {
                format: format.as_str(),
            });
        }

        if !request.volume.is_finite()
            || request.volume <= 0.0
            || !request.pitch.is_finite()
            || request.pitch <= 0.0
        {
            self.telemetry.invalid_gain_count = self.telemetry.invalid_gain_count.saturating_add(1);
            if !request.volume.is_finite() || !request.pitch.is_finite() {
                self.telemetry.record_sanitized_input();
            }
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
        }

        let policy = self.bus_policy(request.bus);
        let base_gain = self.compute_bus_effective_gain(request.bus, policy, request.volume);
        if base_gain <= 0.0 {
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::Muted));
        }

        if request
            .occlusion
            .is_some_and(|occ| occ.has_malformed_params())
        {
            self.telemetry.record_sanitized_input();
        }
        let (spatial_gain, occlusion_state, doppler_pitch_scale, spatial_distance) =
            match request.spatial {
                Some(spatial) => {
                    if spatial.has_malformed_params() || !self.listener.position.is_finite() {
                        self.telemetry.record_malformed_spatial();
                    }
                    let Some(clean_spatial) = spatial.sanitized() else {
                        self.telemetry.culled_by_distance =
                            self.telemetry.culled_by_distance.saturating_add(1);
                        return Ok(AudioPlayOutcome::Skipped(
                            AudioRejectionReason::CulledByDistance,
                        ));
                    };
                    self.listener_eval_scratch.clear();
                    self.listener_eval_scratch.push((0_u32, self.listener));
                    for (&id, &state) in &self.secondary_listeners {
                        self.listener_eval_scratch.push((id, state));
                    }
                    let Some(multi_eval) = evaluate_multi_listener_spatial_gain(
                        &clean_spatial,
                        &self.listener_eval_scratch,
                        request.occlusion,
                    ) else {
                        self.telemetry.culled_by_distance =
                            self.telemetry.culled_by_distance.saturating_add(1);
                        return Ok(AudioPlayOutcome::Skipped(
                            AudioRejectionReason::CulledByDistance,
                        ));
                    };
                    let listener_pos = if multi_eval.listener_id == 0 {
                        self.listener.position
                    } else {
                        self.secondary_listeners
                            .get(&multi_eval.listener_id)
                            .map_or(self.listener.position, |s| s.position)
                    };
                    let listener_vel = if multi_eval.listener_id == 0 {
                        self.listener_velocity
                    } else {
                        Vec3::ZERO
                    };
                    let doppler_scale =
                        if request.source_velocity.is_some() || listener_vel != Vec3::ZERO {
                            let doppler = compute_doppler_pitch(
                                clean_spatial.position,
                                request.source_velocity.unwrap_or(Vec3::ZERO),
                                listener_pos,
                                listener_vel,
                                self.doppler_config,
                            );
                            if doppler.sanitized {
                                self.telemetry.record_sanitized_input();
                            }
                            doppler.pitch_scale
                        } else {
                            1.0
                        };
                    let eval = multi_eval.evaluation;
                    let state = request.occlusion.map(|_| AudioOcclusionState {
                        occlusion_factor: eval.occlusion_factor,
                        occlusion_gain: eval.occlusion_gain,
                        suggested_lpf_cutoff_hz: eval.suggested_lpf_cutoff_hz,
                    });
                    (
                        eval.combined_gain,
                        state,
                        doppler_scale,
                        Some(multi_eval.distance),
                    )
                }
                None => match request.occlusion {
                    Some(occ) => {
                        let clean = occ.sanitized();
                        let occ_gain = clean.evaluate_gain_scale();
                        let lpf_hz = clean.evaluate_lpf_cutoff_hz();
                        (
                            occ_gain,
                            Some(AudioOcclusionState {
                                occlusion_factor: clean.occlusion,
                                occlusion_gain: occ_gain,
                                suggested_lpf_cutoff_hz: lpf_hz,
                            }),
                            1.0,
                            None,
                        )
                    }
                    None => (1.0, None, 1.0, None),
                },
            };
        let occlusion_factor = occlusion_state.map_or(0.0, |state| state.occlusion_factor);
        let base_lpf_cutoff_hz = match occlusion_state {
            Some(state) => state.suggested_lpf_cutoff_hz,
            None => DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        };
        let snapshot_lpf_cutoff_hz = if self.snapshot_blender.is_active_or_transitioning() {
            base_lpf_cutoff_hz.min(
                self.snapshot_blender
                    .current_bus_state(request.bus)
                    .lowpass_cutoff_hz,
            )
        } else {
            base_lpf_cutoff_hz
        };
        let suggested_lpf_cutoff_hz =
            snapshot_lpf_cutoff_hz.min(self.ducking.bus_state(request.bus).lowpass_cutoff_hz);
        let effective_gain = (base_gain * spatial_gain).clamp(0.0, 1.0);
        if effective_gain <= 0.0 {
            self.telemetry.culled_by_distance = self.telemetry.culled_by_distance.saturating_add(1);
            return Ok(AudioPlayOutcome::Skipped(
                AudioRejectionReason::CulledByDistance,
            ));
        }

        if policy.cooldown_ms > 0
            && let Some(&last_ms) = self.cooldown_last_played_ms[request.bus.priority() as usize]
                .get(request.cue_id.as_str())
            && now_ms.saturating_sub(last_ms) < u64::from(policy.cooldown_ms)
        {
            self.telemetry.dropped_by_cooldown =
                self.telemetry.dropped_by_cooldown.saturating_add(1);
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::Cooldown));
        }

        let pending_group_commit = if let Some(ref group_name) = request.priority_group {
            match self.priority_groups.check_admission_with_distance(
                group_name,
                request.voice_priority,
                spatial_distance,
                sim_tick,
            ) {
                Some(PriorityGroupDecision::RejectCooldown { .. }) => {
                    self.telemetry.dropped_by_group_cooldown =
                        self.telemetry.dropped_by_group_cooldown.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::PriorityGroupCooldown,
                    ));
                }
                Some(PriorityGroupDecision::RejectPriority { .. }) => {
                    self.telemetry.dropped_by_group_priority =
                        self.telemetry.dropped_by_group_priority.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::PriorityGroupFull,
                    ));
                }
                Some(PriorityGroupDecision::Allow {
                    victim_voice_id,
                    fade_out_ms,
                    resolved_priority,
                }) => Some((resolved_priority, victim_voice_id, fade_out_ms)),
                None => None,
            }
        } else {
            None
        };

        let routing = request.source.resolve_routing(request.bus);
        if request
            .duration_override_secs
            .is_some_and(|d| !d.is_finite() || d <= 0.0)
        {
            self.telemetry.record_sanitized_input();
        }
        let duration_secs = request
            .duration_override_secs
            .filter(|d| d.is_finite() && *d > 0.0)
            .or_else(|| request.source.estimated_duration_secs());
        let (pcm, file_path, from_synth, rendered_samples) = match request.source {
            AudioSource::Procedural(ref patch) => {
                let rendered = self.synth.render_patch(patch, 1.0);
                if rendered.is_empty() {
                    self.telemetry.invalid_gain_count =
                        self.telemetry.invalid_gain_count.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
                }
                let len = rendered.len();
                (
                    Some((rendered, self.synth.sample_rate_hz())),
                    None,
                    true,
                    len,
                )
            }
            AudioSource::PcmBuffer {
                mut samples,
                sample_rate_hz,
            } => {
                if samples.is_empty() {
                    self.telemetry.invalid_gain_count =
                        self.telemetry.invalid_gain_count.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
                }
                let mut non_finite_count = 0_u64;
                for sample in &mut samples {
                    if !sample.is_finite() {
                        *sample = 0.0;
                        non_finite_count = non_finite_count.saturating_add(1);
                    } else {
                        *sample = sample.clamp(-1.0, 1.0);
                    }
                }
                self.telemetry
                    .record_sanitized_pcm_samples(non_finite_count);
                let len = samples.len();
                (Some((samples, sample_rate_hz)), None, false, len)
            }
            AudioSource::File { path, .. } => (None, Some(path), false, 0),
        };

        if let Some((_, Some(victim_id), group_fade_ms)) = pending_group_commit {
            self.steal_voice(victim_id, group_fade_ms);
            self.telemetry.group_stolen_voices =
                self.telemetry.group_stolen_voices.saturating_add(1);
        }
        self.enforce_polyphony_guardrails(request.bus, &request.cue_id, policy);

        let jitter = if request.apply_pitch_jitter && policy.pitch_jitter_ratio > 0.0 {
            self.rng
                .range_f32(-policy.pitch_jitter_ratio, policy.pitch_jitter_ratio)
        } else {
            0.0
        };
        let min_pitch_clamp = 0.25_f32.min(self.doppler_config.min_pitch);
        let max_pitch_clamp = 4.0_f32.max(self.doppler_config.max_pitch);
        let effective_pitch = (request.pitch * doppler_pitch_scale * (1.0 + jitter))
            .clamp(min_pitch_clamp, max_pitch_clamp);

        let voice_id = self.next_voice_id;
        self.next_voice_id = self.next_voice_id.saturating_add(1);

        let backend_params = BackendPlayParams {
            voice_id,
            bus: request.bus,
            routing,
            gain: effective_gain,
            pitch: effective_pitch,
            loop_config: request.loop_config,
            pcm,
            file_path,
            occlusion_factor,
            suggested_lpf_cutoff_hz,
        };

        if let Ok(mut guard) = self.backend.lock() {
            guard.play(backend_params)?;
        }

        let expires_at_ms = if request.loop_config.enabled {
            None
        } else {
            let secs = duration_secs.unwrap_or(0.5);
            let dur_ms = ((f64::from(secs) / f64::from(effective_pitch)) * 1000.0)
                .ceil()
                .max(1.0) as u64;
            Some(now_ms.saturating_add(dur_ms))
        };

        self.active_voices.insert(
            voice_id,
            ActiveVoiceSnapshot {
                voice_id,
                cue_id: request.cue_id.clone(),
                bus: request.bus,
                started_at_ms: now_ms,
                expires_at_ms,
                effective_gain,
                spatial_attenuation_gain: spatial_gain,
                occlusion_factor,
            },
        );
        if self
            .ducking
            .trigger_for_playback(request.bus, &request.cue_id)
            > 0
        {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        if let Some((resolved_priority, victim_voice_id, _)) = pending_group_commit
            && let Some(group_name) = request.priority_group.as_deref()
        {
            let expires_at_tick = if request.loop_config.enabled {
                None
            } else {
                let secs = duration_secs.unwrap_or(0.5);
                let ticks = ((f64::from(secs) / f64::from(effective_pitch))
                    / f64::from(self.config.fixed_dt_secs))
                .ceil()
                .max(1.0) as u64;
                Some(sim_tick.saturating_add(ticks))
            };
            self.priority_groups.commit_voice_with_distance(
                voice_id,
                group_name,
                resolved_priority,
                spatial_distance,
                sim_tick,
                expires_at_tick,
                victim_voice_id,
            );
        }
        if let Some(state) = occlusion_state {
            self.active_occlusion_states.insert(voice_id, state);
            self.telemetry
                .record_occlusion(state.occlusion_factor, state.suggested_lpf_cutoff_hz);
        }
        let cooldown_map = &mut self.cooldown_last_played_ms[request.bus.priority() as usize];
        if let Some(slot) = cooldown_map.get_mut(request.cue_id.as_str()) {
            *slot = now_ms;
        } else {
            cooldown_map.insert(request.cue_id.clone(), now_ms);
        }
        while self.cooldown_entry_count() > MAX_COOLDOWN_ENTRIES {
            let mut evicted = false;
            for map in &mut self.cooldown_last_played_ms {
                if map.pop_first().is_some() {
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                break;
            }
        }

        let active_on_bus = self.active_voices_on(request.bus);
        self.telemetry
            .record_play(request.bus, routing, from_synth, active_on_bus);
        let max_records = self.config.max_played_records;
        if max_records > 0 {
            if self.played_records.len() >= max_records {
                let excess = self.played_records.len() + 1 - max_records;
                self.played_records.drain(..excess);
            }
            self.played_records.push(PlayedAudioRecord {
                voice_id,
                cue_id: request.cue_id,
                bus: request.bus,
                routing,
                effective_gain,
                effective_pitch,
                looping: request.loop_config.enabled,
                sim_tick,
                from_synth,
                rendered_samples,
                occlusion_factor,
                suggested_lpf_cutoff_hz,
            });
        }

        Ok(AudioPlayOutcome::Played(AudioPlaybackHandle {
            voice_id,
            bus: request.bus,
            routing,
            effective_gain,
            effective_pitch,
            occlusion_factor,
            suggested_lpf_cutoff_hz,
        }))
    }

    pub fn consume_command_event(
        &mut self,
        event: AudioCommandEvent,
    ) -> Result<Option<AudioPlayOutcome>, AudioError> {
        let key = (event.sim_tick, event.event_seq);
        if self.processed_event_keys.contains(&key) {
            self.telemetry.dropped_by_sim_tick_dedup =
                self.telemetry.dropped_by_sim_tick_dedup.saturating_add(1);
            return Ok(Some(AudioPlayOutcome::Skipped(
                AudioRejectionReason::DuplicateSimTick,
            )));
        }
        self.record_processed_event_key(key);

        match event.command {
            AudioCommand::Play(request) => self.play(request, event.sim_tick).map(Some),
            AudioCommand::StopVoice(voice_id) => {
                self.stop_voice(voice_id);
                Ok(None)
            }
            AudioCommand::StopBus(bus) => {
                self.stop_bus(bus);
                Ok(None)
            }
            AudioCommand::StopAll => {
                self.stop_all();
                Ok(None)
            }
            AudioCommand::SetListener(listener) => {
                self.set_listener(listener);
                Ok(None)
            }
            AudioCommand::SetVoiceOcclusion {
                voice_id,
                occlusion,
            } => {
                let _ = self.set_voice_occlusion(voice_id, occlusion);
                Ok(None)
            }
            AudioCommand::SetSecondaryListener {
                listener_id,
                listener,
            } => {
                self.set_secondary_listener(listener_id, listener);
                Ok(None)
            }
            AudioCommand::RemoveSecondaryListener(listener_id) => {
                let _ = self.remove_secondary_listener(listener_id);
                Ok(None)
            }
            AudioCommand::SetBusMuted { bus, muted } => {
                self.set_bus_muted(bus, muted);
                Ok(None)
            }
            AudioCommand::UpsertReverbZone(zone) => {
                let _ = self.upsert_reverb_zone(zone);
                Ok(None)
            }
            AudioCommand::RemoveReverbZone(zone_id) => {
                let _ = self.remove_reverb_zone(zone_id);
                Ok(None)
            }
            AudioCommand::ActivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.activate_bus_snapshot(&name, transition_secs);
                Ok(None)
            }
            AudioCommand::DeactivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.deactivate_bus_snapshot(&name, transition_secs);
                Ok(None)
            }
            AudioCommand::ActivateMixerPreset {
                preset,
                transition_secs,
            } => {
                let _ = self.activate_mixer_preset(preset, transition_secs);
                Ok(None)
            }
            AudioCommand::DeactivateMixerPreset {
                preset,
                transition_secs,
            } => {
                let _ = self.deactivate_mixer_preset(preset, transition_secs);
                Ok(None)
            }
            AudioCommand::RegisterDuckingRule(rule) => {
                let _ = self.register_ducking_rule(rule);
                Ok(None)
            }
            AudioCommand::RemoveDuckingRule(name) => {
                let _ = self.remove_ducking_rule(&name);
                Ok(None)
            }
            AudioCommand::TriggerBusDucking {
                rule_name,
                hold_override_secs,
            } => {
                let _ = self.trigger_bus_ducking(&rule_name, hold_override_secs);
                Ok(None)
            }
            AudioCommand::RegisterPriorityGroup(policy) => {
                let _ = self.register_priority_group(policy);
                Ok(None)
            }
            AudioCommand::RemovePriorityGroup(name) => {
                let _ = self.remove_priority_group(&name);
                Ok(None)
            }
        }
    }

    pub fn consume_command_event_ref(
        &mut self,
        event: &AudioCommandEvent,
    ) -> Result<Option<AudioPlayOutcome>, AudioError> {
        let key = (event.sim_tick, event.event_seq);
        if self.processed_event_keys.contains(&key) {
            self.telemetry.dropped_by_sim_tick_dedup =
                self.telemetry.dropped_by_sim_tick_dedup.saturating_add(1);
            return Ok(Some(AudioPlayOutcome::Skipped(
                AudioRejectionReason::DuplicateSimTick,
            )));
        }
        self.record_processed_event_key(key);

        match &event.command {
            AudioCommand::Play(request) => self.play(request.clone(), event.sim_tick).map(Some),
            AudioCommand::StopVoice(voice_id) => {
                self.stop_voice(*voice_id);
                Ok(None)
            }
            AudioCommand::StopBus(bus) => {
                self.stop_bus(*bus);
                Ok(None)
            }
            AudioCommand::StopAll => {
                self.stop_all();
                Ok(None)
            }
            AudioCommand::SetListener(listener) => {
                self.set_listener(*listener);
                Ok(None)
            }
            AudioCommand::SetVoiceOcclusion {
                voice_id,
                occlusion,
            } => {
                let _ = self.set_voice_occlusion(*voice_id, *occlusion);
                Ok(None)
            }
            AudioCommand::SetSecondaryListener {
                listener_id,
                listener,
            } => {
                self.set_secondary_listener(*listener_id, *listener);
                Ok(None)
            }
            AudioCommand::RemoveSecondaryListener(listener_id) => {
                let _ = self.remove_secondary_listener(*listener_id);
                Ok(None)
            }
            AudioCommand::SetBusMuted { bus, muted } => {
                self.set_bus_muted(*bus, *muted);
                Ok(None)
            }
            AudioCommand::UpsertReverbZone(zone) => {
                let _ = self.upsert_reverb_zone(*zone);
                Ok(None)
            }
            AudioCommand::RemoveReverbZone(zone_id) => {
                let _ = self.remove_reverb_zone(*zone_id);
                Ok(None)
            }
            AudioCommand::ActivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.activate_bus_snapshot(name, *transition_secs);
                Ok(None)
            }
            AudioCommand::DeactivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.deactivate_bus_snapshot(name, *transition_secs);
                Ok(None)
            }
            AudioCommand::ActivateMixerPreset {
                preset,
                transition_secs,
            } => {
                let _ = self.activate_mixer_preset(*preset, *transition_secs);
                Ok(None)
            }
            AudioCommand::DeactivateMixerPreset {
                preset,
                transition_secs,
            } => {
                let _ = self.deactivate_mixer_preset(*preset, *transition_secs);
                Ok(None)
            }
            AudioCommand::RegisterDuckingRule(rule) => {
                let _ = self.register_ducking_rule(rule.clone());
                Ok(None)
            }
            AudioCommand::RemoveDuckingRule(name) => {
                let _ = self.remove_ducking_rule(name);
                Ok(None)
            }
            AudioCommand::TriggerBusDucking {
                rule_name,
                hold_override_secs,
            } => {
                let _ = self.trigger_bus_ducking(rule_name, *hold_override_secs);
                Ok(None)
            }
            AudioCommand::RegisterPriorityGroup(policy) => {
                let _ = self.register_priority_group(policy.clone());
                Ok(None)
            }
            AudioCommand::RemovePriorityGroup(name) => {
                let _ = self.remove_priority_group(name);
                Ok(None)
            }
        }
    }

    pub fn consume_event_slice_discard(&mut self, events: &[AudioCommandEvent]) -> usize {
        for event in events {
            let _ = self.consume_command_event_ref(event);
        }
        events.len()
    }

    pub fn consume_event_slice(
        &mut self,
        events: &[AudioCommandEvent],
    ) -> Vec<Result<Option<AudioPlayOutcome>, AudioError>> {
        let mut results = Vec::with_capacity(events.len());
        for event in events {
            results.push(self.consume_command_event_ref(event));
        }
        results
    }

    pub fn stop_voice(&mut self, voice_id: u64) {
        self.active_occlusion_states.remove(&voice_id);
        self.active_occlusion_smoothers.remove(&voice_id);
        self.priority_groups.remove_voice(voice_id);
        if let Some(entry) = self.active_voices.remove(&voice_id) {
            let fade_ms = self.bus_policy(entry.bus).fade_out_ms;
            self.telemetry.last_fade_out_ms = Some(fade_ms);
            if let Ok(mut guard) = self.backend.lock() {
                guard.stop_voice(voice_id, fade_ms);
            }
        }
    }

    pub fn stop_bus(&mut self, bus: AudioBus) {
        let fade_ms = self.bus_policy(bus).fade_out_ms;
        self.active_voices.retain(|_, entry| entry.bus != bus);
        self.active_occlusion_states
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.active_occlusion_smoothers
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.priority_groups
            .retain_voices(|voice_id| self.active_voices.contains_key(&voice_id));
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_bus(bus, fade_ms);
        }
    }

    pub fn stop_all(&mut self) {
        let fade_ms = self.config.stop_all_fade_out_ms;
        self.active_voices.clear();
        self.active_occlusion_states.clear();
        self.active_occlusion_smoothers.clear();
        for map in &mut self.cooldown_last_played_ms {
            map.clear();
        }
        self.processed_event_keys.clear();
        self.listener_velocity = Vec3::ZERO;
        self.reverb_smoother.reset(self.reverb_fallback, None);
        self.snapshot_blender.clear_active_and_transitions();
        self.ducking.clear_runtime();
        self.priority_groups.clear_runtime();
        self.telemetry.stop_all_count = self.telemetry.stop_all_count.saturating_add(1);
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        self.telemetry.clear_occlusion_probe();
        self.telemetry.clear_reverb_probe();
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_all(fade_ms);
        }
    }

    fn sync_snapshot_bus_volumes_to_backend(&mut self) {
        if let Ok(mut guard) = self.backend.lock() {
            for bus in AudioBus::ALL {
                let base_gain = if self.muted_buses.contains(&bus) {
                    0.0
                } else if self.snapshot_blender.is_active_or_transitioning() {
                    let state = self.snapshot_blender.current_bus_state(bus);
                    if state.muted { 0.0 } else { state.gain }
                } else {
                    self.bus_policy(bus).volume
                };
                let duck_scale = self.ducking.bus_state(bus).gain_multiplier.clamp(0.0, 1.0);
                let target_gain = (base_gain * duck_scale).clamp(0.0, 1.0);
                guard.set_bus_volume(bus, target_gain);
            }
        }
    }

    fn sim_tick_to_ms(&self, sim_tick: u64) -> u64 {
        let ms_per_tick = f64::from(self.config.fixed_dt_secs) * 1000.0;
        ((sim_tick as f64) * ms_per_tick).round().max(0.0) as u64
    }

    fn compute_bus_effective_gain(
        &self,
        bus: AudioBus,
        policy: AudioBusPolicy,
        request_volume: f32,
    ) -> f32 {
        if self.mixer.muted || self.muted_buses.contains(&bus) {
            return 0.0;
        }
        let master = if self.mixer.master_volume.is_finite() {
            self.mixer.master_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let sfx_scale = match bus {
            AudioBus::BgmAmbience => 1.0,
            AudioBus::WorldSfx | AudioBus::PlayerCritical | AudioBus::Ui => {
                if self.mixer.sfx_volume.is_finite() {
                    self.mixer.sfx_volume.clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
        };
        let policy_vol = if self.snapshot_blender.is_active_or_transitioning() {
            let snap_state = self.snapshot_blender.current_bus_state(bus);
            if snap_state.muted || !snap_state.gain.is_finite() {
                0.0
            } else {
                snap_state.gain.clamp(0.0, 1.0)
            }
        } else if policy.volume.is_finite() {
            policy.volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let req_vol = if request_volume.is_finite() {
            request_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let duck_scale = self.ducking.bus_state(bus).gain_multiplier.clamp(0.0, 1.0);
        let gain = master * sfx_scale * policy_vol * duck_scale * req_vol;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    fn reap_expired_voices(&mut self, now_ms: u64) {
        let before = self.active_voices.len();
        self.active_voices
            .retain(|_, entry| match entry.expires_at_ms {
                Some(end_ms) => now_ms < end_ms,
                None => true,
            });
        if self.active_voices.len() < before {
            self.active_occlusion_states
                .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
            self.active_occlusion_smoothers
                .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
            self.priority_groups
                .retain_voices(|voice_id| self.active_voices.contains_key(&voice_id));
        }
    }

    fn enforce_polyphony_guardrails(
        &mut self,
        bus: AudioBus,
        cue_id: &str,
        policy: AudioBusPolicy,
    ) {
        while self.active_same_cue_count(bus, cue_id) >= policy.max_same_cue {
            let Some(victim_id) = self.oldest_voice_id_matching(bus, Some(cue_id)) else {
                break;
            };
            self.steal_voice(victim_id, policy.fade_out_ms);
        }

        while self.active_voices_on(bus) >= policy.max_polyphony {
            let Some(victim_id) = self.oldest_voice_id_matching(bus, None) else {
                break;
            };
            self.steal_voice(victim_id, policy.fade_out_ms);
        }
    }

    fn active_same_cue_count(&self, bus: AudioBus, cue_id: &str) -> usize {
        self.active_voices
            .values()
            .filter(|entry| entry.bus == bus && entry.cue_id == cue_id)
            .count()
    }

    fn oldest_voice_id_matching(&self, bus: AudioBus, cue_filter: Option<&str>) -> Option<u64> {
        self.active_voices
            .values()
            .filter(|entry| {
                entry.bus == bus && cue_filter.is_none_or(|target| entry.cue_id == target)
            })
            .min_by_key(|entry| (entry.started_at_ms, entry.voice_id))
            .map(|entry| entry.voice_id)
    }

    fn steal_voice(&mut self, victim_id: u64, fade_out_ms: u32) {
        self.active_occlusion_states.remove(&victim_id);
        self.active_occlusion_smoothers.remove(&victim_id);
        self.priority_groups.remove_voice(victim_id);
        if let Some(entry) = self.active_voices.remove(&victim_id) {
            self.telemetry.record_steal(entry.bus, fade_out_ms);
            if let Ok(mut guard) = self.backend.lock() {
                guard.stop_voice(victim_id, fade_out_ms);
            }
        }
    }

    fn record_processed_event_key(&mut self, key: (u64, u32)) {
        self.processed_event_keys.insert(key);
        while self.processed_event_keys.len() > MAX_PROCESSED_EVENT_KEYS {
            if let Some(oldest) = self.processed_event_keys.first().copied() {
                self.processed_event_keys.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

impl PieParticipant for AudioService {
    fn participant_name(&self) -> &'static str {
        "audio_service"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Self::capture_pie_snapshot(self));
    }

    fn reset_pie_state(&mut self) {
        self.reset_pie_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            Self::restore_pie_snapshot(self, &saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(Self::state_hash(self));
        hasher.write_bytes(&self.priority_groups.state_hash());
        hasher.write_bytes(&self.ducking.blake3_hash());
        hasher.finalize()
    }
}

impl TimeMachineParticipant for AudioService {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.export_time_machine_bytes()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.import_time_machine_bytes(bytes).map_err(|err| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: err.to_string(),
            }
        })
    }
}

fn select_backend(config: &AudioServiceConfig) -> (Box<dyn AudioServiceBackend>, Option<String>) {
    match config.driver {
        AudioDriver::Null => (Box::new(NullServiceBackend::new()), None),
        AudioDriver::KiraMock => match try_create_kira_mock_backend(&config.dynamics) {
            Ok(backend) => (backend, None),
            Err(err) => (Box::new(NullServiceBackend::new()), Some(err.to_string())),
        },
        AudioDriver::Kira => match try_create_kira_hardware_backend(&config.dynamics) {
            Ok(backend) => (backend, None),
            Err(hw_err) => {
                let reason = hw_err.to_string();
                match try_create_kira_mock_backend(&config.dynamics) {
                    Ok(mock) => (mock, Some(reason)),
                    Err(_) => (Box::new(NullServiceBackend::new()), Some(reason)),
                }
            }
        },
        AudioDriver::Auto => {
            if is_headless_ci_environment() {
                (Box::new(NullServiceBackend::new()), None)
            } else {
                match try_create_kira_hardware_backend(&config.dynamics) {
                    Ok(backend) => (backend, None),
                    Err(err) => {
                        let reason = err.to_string();
                        eprintln!(
                            "[unbound-engine-audio] hardware audio output unavailable, falling back to null backend: {reason}"
                        );
                        (Box::new(NullServiceBackend::new()), Some(reason))
                    }
                }
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct AudioConsumeSystem;

impl System for AudioConsumeSystem {
    fn name(&self) -> &'static str {
        "unbound_engine_audio::consume_events"
    }

    fn run(&mut self, ctx: &mut SystemContext<'_>) {
        let current_tick = ctx.time.tick;

        if let Some(service) = ctx.resources.get_mut::<AudioService>() {
            service.advance_sim_tick(current_tick);
            for event in ctx.events.read_iter::<AudioCommandEvent>() {
                let _ = service.consume_command_event_ref(event);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct AudioPlugin {
    config: AudioServiceConfig,
}

impl Default for AudioPlugin {
    fn default() -> Self {
        Self::new(AudioServiceConfig::default())
    }
}

impl AudioPlugin {
    #[must_use]
    pub const fn new(config: AudioServiceConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn headless() -> Self {
        Self::new(AudioServiceConfig::headless())
    }
}

impl Plugin for AudioPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_audio::AudioPlugin"
    }

    fn build(&self, app: &mut EngineApp) {
        app.register_event_with_policy::<AudioCommandEvent>(
            Some(DEFAULT_AUDIO_COMMAND_EVENT_CAPACITY),
            EventOverflowPolicy::DropOldest,
        );
        app.insert_resource(AudioService::new(self.config.clone()));
        app.add_boxed_system(Stage::Update, 0, Box::new(AudioConsumeSystem));
    }
}

fn hash_bytes(state: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn hash_u8(state: &mut u64, value: u8) {
    hash_bytes(state, &[value]);
}

fn hash_u32(state: &mut u64, value: u32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_i32(state: &mut u64, value: i32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_u64(state: &mut u64, value: u64) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_option_u64(state: &mut u64, value: Option<u64>) {
    match value {
        Some(v) => {
            hash_u8(state, 1);
            hash_u64(state, v);
        }
        None => hash_u8(state, 0),
    }
}

fn hash_f32(state: &mut u64, value: f32) {
    let bits = if !value.is_finite() {
        0x7fc0_0000_u32
    } else if value == 0.0 {
        0_u32
    } else {
        value.to_bits()
    };
    hash_u32(state, bits);
}

fn hash_vec3(state: &mut u64, v: Vec3) {
    hash_f32(state, v.x);
    hash_f32(state, v.y);
    hash_f32(state, v.z);
}

fn hash_listener(state: &mut u64, listener: AudioListenerState) {
    hash_vec3(state, listener.position);
    hash_vec3(state, listener.forward);
    hash_vec3(state, listener.up);
}

fn hash_reverb_params(state: &mut u64, params: ReverbPresetParams) {
    hash_f32(state, params.wet_mix);
    hash_f32(state, params.decay_secs);
    hash_f32(state, params.damping);
    hash_f32(state, params.pre_delay_ms);
    hash_f32(state, params.early_reflections_gain);
    hash_f32(state, params.room_size);
}

fn hash_reverb_shape(state: &mut u64, shape: ReverbZoneShape) {
    match shape {
        ReverbZoneShape::Sphere {
            center,
            inner_radius,
            outer_radius,
        } => {
            hash_u8(state, 1);
            hash_vec3(state, center);
            hash_f32(state, inner_radius);
            hash_f32(state, outer_radius);
        }
        ReverbZoneShape::Box {
            center,
            half_extents,
            fade_distance,
        } => {
            hash_u8(state, 2);
            hash_vec3(state, center);
            hash_vec3(state, half_extents);
            hash_f32(state, fade_distance);
        }
    }
}

fn tm_write_i32(buf: &mut Vec<u8>, value: i32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn tm_write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn tm_write_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn tm_write_option_u64(buf: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            buf.push(1);
            tm_write_u64(buf, v);
        }
        None => buf.push(0),
    }
}

fn tm_write_f32(buf: &mut Vec<u8>, value: f32) {
    let bits = if !value.is_finite() {
        0x7fc0_0000_u32
    } else if value == 0.0 {
        0_u32
    } else {
        value.to_bits()
    };
    tm_write_u32(buf, bits);
}

fn tm_write_str(buf: &mut Vec<u8>, text: &str) {
    tm_write_u32(buf, text.len() as u32);
    buf.extend_from_slice(text.as_bytes());
}

fn tm_write_vec3(buf: &mut Vec<u8>, v: Vec3) {
    tm_write_f32(buf, v.x);
    tm_write_f32(buf, v.y);
    tm_write_f32(buf, v.z);
}

fn tm_write_listener(buf: &mut Vec<u8>, listener: AudioListenerState) {
    tm_write_vec3(buf, listener.position);
    tm_write_vec3(buf, listener.forward);
    tm_write_vec3(buf, listener.up);
}

fn tm_write_reverb_params(buf: &mut Vec<u8>, params: ReverbPresetParams) {
    tm_write_f32(buf, params.wet_mix);
    tm_write_f32(buf, params.decay_secs);
    tm_write_f32(buf, params.damping);
    tm_write_f32(buf, params.pre_delay_ms);
    tm_write_f32(buf, params.early_reflections_gain);
    tm_write_f32(buf, params.room_size);
}

fn tm_write_reverb_shape(buf: &mut Vec<u8>, shape: ReverbZoneShape) {
    match shape {
        ReverbZoneShape::Sphere {
            center,
            inner_radius,
            outer_radius,
        } => {
            buf.push(1);
            tm_write_vec3(buf, center);
            tm_write_f32(buf, inner_radius);
            tm_write_f32(buf, outer_radius);
        }
        ReverbZoneShape::Box {
            center,
            half_extents,
            fade_distance,
        } => {
            buf.push(2);
            tm_write_vec3(buf, center);
            tm_write_vec3(buf, half_extents);
            tm_write_f32(buf, fade_distance);
        }
    }
}

fn tm_read_bytes<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], AudioError> {
    if cursor.len() < N {
        return Err(AudioError::InvalidSnapshot {
            reason: "unexpected end of audio time machine snapshot".to_owned(),
        });
    }
    let mut out = [0_u8; N];
    out.copy_from_slice(&cursor[..N]);
    *cursor = &cursor[N..];
    Ok(out)
}

fn tm_read_u8(cursor: &mut &[u8]) -> Result<u8, AudioError> {
    Ok(tm_read_bytes::<1>(cursor)?[0])
}

fn tm_read_u16(cursor: &mut &[u8]) -> Result<u16, AudioError> {
    Ok(u16::from_le_bytes(tm_read_bytes::<2>(cursor)?))
}

fn tm_read_i32(cursor: &mut &[u8]) -> Result<i32, AudioError> {
    Ok(i32::from_le_bytes(tm_read_bytes::<4>(cursor)?))
}

fn tm_read_u32(cursor: &mut &[u8]) -> Result<u32, AudioError> {
    Ok(u32::from_le_bytes(tm_read_bytes::<4>(cursor)?))
}

fn tm_read_u64(cursor: &mut &[u8]) -> Result<u64, AudioError> {
    Ok(u64::from_le_bytes(tm_read_bytes::<8>(cursor)?))
}

fn tm_read_option_u64(cursor: &mut &[u8]) -> Result<Option<u64>, AudioError> {
    match tm_read_u8(cursor)? {
        0 => Ok(None),
        1 => Ok(Some(tm_read_u64(cursor)?)),
        other => Err(AudioError::InvalidSnapshot {
            reason: format!("invalid option tag {other} in audio time machine snapshot"),
        }),
    }
}

fn tm_read_f32(cursor: &mut &[u8]) -> Result<f32, AudioError> {
    Ok(f32::from_bits(tm_read_u32(cursor)?))
}

fn tm_read_str(cursor: &mut &[u8]) -> Result<String, AudioError> {
    let len = tm_read_u32(cursor)? as usize;
    if len > 65_536 || cursor.len() < len {
        return Err(AudioError::InvalidSnapshot {
            reason: "invalid string length in audio time machine snapshot".to_owned(),
        });
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    String::from_utf8(slice.to_vec()).map_err(|_| AudioError::InvalidSnapshot {
        reason: "invalid utf-8 string in audio time machine snapshot".to_owned(),
    })
}

fn tm_read_vec3(cursor: &mut &[u8]) -> Result<Vec3, AudioError> {
    Ok(Vec3::new(
        tm_read_f32(cursor)?,
        tm_read_f32(cursor)?,
        tm_read_f32(cursor)?,
    ))
}

fn tm_read_listener(cursor: &mut &[u8]) -> Result<AudioListenerState, AudioError> {
    Ok(AudioListenerState {
        position: tm_read_vec3(cursor)?,
        forward: tm_read_vec3(cursor)?,
        up: tm_read_vec3(cursor)?,
    })
}

fn tm_read_reverb_params(cursor: &mut &[u8]) -> Result<ReverbPresetParams, AudioError> {
    Ok(ReverbPresetParams {
        wet_mix: tm_read_f32(cursor)?,
        decay_secs: tm_read_f32(cursor)?,
        damping: tm_read_f32(cursor)?,
        pre_delay_ms: tm_read_f32(cursor)?,
        early_reflections_gain: tm_read_f32(cursor)?,
        room_size: tm_read_f32(cursor)?,
    }
    .sanitized())
}

fn tm_read_reverb_shape(cursor: &mut &[u8]) -> Result<ReverbZoneShape, AudioError> {
    match tm_read_u8(cursor)? {
        1 => Ok(ReverbZoneShape::Sphere {
            center: tm_read_vec3(cursor)?,
            inner_radius: tm_read_f32(cursor)?,
            outer_radius: tm_read_f32(cursor)?,
        }),
        2 => Ok(ReverbZoneShape::Box {
            center: tm_read_vec3(cursor)?,
            half_extents: tm_read_vec3(cursor)?,
            fade_distance: tm_read_f32(cursor)?,
        }),
        other => Err(AudioError::InvalidSnapshot {
            reason: format!("invalid reverb zone shape tag {other}"),
        }),
    }
}

fn tm_wire_to_bus(wire: u8) -> Result<AudioBus, AudioError> {
    match wire {
        0 => Ok(AudioBus::BgmAmbience),
        1 => Ok(AudioBus::WorldSfx),
        2 => Ok(AudioBus::PlayerCritical),
        3 => Ok(AudioBus::Ui),
        other => Err(AudioError::InvalidSnapshot {
            reason: format!("invalid audio bus tag {other}"),
        }),
    }
}

#[cfg(test)]
mod stability_tests {
    use super::*;

    fn make_play_request(cue_id: &str) -> AudioPlayRequest {
        AudioPlayRequest::new(
            cue_id,
            AudioBus::Ui,
            AudioSource::PcmBuffer {
                samples: vec![0.1; 16],
                sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            },
        )
    }

    #[test]
    fn played_records_respects_configured_ring_capacity() {
        let config = AudioServiceConfig::headless().with_max_played_records(3);
        let mut service = AudioService::new(config);
        assert_eq!(service.max_played_records(), 3);

        for i in 0..7_u64 {
            let cue = format!("cue_{i}");
            let outcome = service
                .play(make_play_request(&cue), i)
                .unwrap_or_else(|err| panic!("play failed: {err}"));
            assert!(matches!(outcome, AudioPlayOutcome::Played(_)));
        }

        let records = service.played_records();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].cue_id, "cue_4");
        assert_eq!(records[1].cue_id, "cue_5");
        assert_eq!(records[2].cue_id, "cue_6");

        service.set_max_played_records(2);
        assert_eq!(service.played_records().len(), 2);
        assert_eq!(service.played_records()[0].cue_id, "cue_5");
        assert_eq!(service.played_records()[1].cue_id, "cue_6");

        service.set_max_played_records(0);
        assert!(service.played_records().is_empty());
        let outcome = service
            .play(make_play_request("cue_after_zero"), 8)
            .unwrap_or_else(|err| panic!("play failed: {err}"));
        assert!(matches!(outcome, AudioPlayOutcome::Played(_)));
        assert!(service.played_records().is_empty());
    }

    #[test]
    fn audio_plugin_registers_bounded_command_event_bus() {
        let mut app = EngineApp::new();
        app.add_plugin(AudioPlugin::headless());
        let bus = app
            .events()
            .bus::<AudioCommandEvent>()
            .unwrap_or_else(|| panic!("AudioCommandEvent bus should be registered"));
        assert_eq!(
            bus.max_capacity(),
            Some(DEFAULT_AUDIO_COMMAND_EVENT_CAPACITY)
        );
    }
}
