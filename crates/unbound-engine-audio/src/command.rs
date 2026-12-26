use std::path::{Path, PathBuf};

use unbound_engine_core::Vec3;

use crate::bus::AudioBus;
use crate::ducking::BusDuckingRule;
use crate::occlusion::OcclusionPreset;
use crate::priority_group::PriorityGroupPolicy;
use crate::reverb::ReverbZone;
use crate::snapshot::MixerSnapshotPreset;
use crate::spatial::{
    DEFAULT_ATTENUATION_ROLLOFF, MAX_ATTENUATION_ROLLOFF, MIN_ATTENUATION_ROLLOFF,
    SpatialAttenuationPreset, sanitize_attenuation_rolloff,
};
use crate::synth::SfxPatch;

pub const STATIC_SFX_MAX_SECS: f32 = 5.0;

pub const STREAMING_BGM_MIN_SECS: f32 = 10.0;

pub const DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ: f32 = 20_000.0;

pub const DEFAULT_OCCLUDED_LPF_CUTOFF_HZ: f32 = 800.0;

pub const MIN_LPF_CUTOFF_HZ: f32 = 120.0;

pub const MAX_LPF_CUTOFF_HZ: f32 = 22_050.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioFormat {
    Wav,
    Ogg,
    Mp3,
    Flac,
    Procedural,
    Unknown,
}

impl AudioFormat {
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            return Self::Unknown;
        };
        match ext.to_ascii_lowercase().as_str() {
            "wav" | "wave" => Self::Wav,
            "ogg" | "oga" => Self::Ogg,
            "mp3" => Self::Mp3,
            "flac" => Self::Flac,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn supports_seamless_loop(self) -> bool {
        matches!(self, Self::Wav | Self::Ogg | Self::Procedural)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wav => "wav",
            Self::Ogg => "ogg",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Procedural => "procedural",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioRouting {
    StaticSound,
    StreamingSound,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoopConfig {
    pub enabled: bool,
    pub start_secs: f64,
    pub end_secs: Option<f64>,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self::none()
    }
}

impl LoopConfig {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            enabled: false,
            start_secs: 0.0,
            end_secs: None,
        }
    }

    #[must_use]
    pub const fn full() -> Self {
        Self {
            enabled: true,
            start_secs: 0.0,
            end_secs: None,
        }
    }

    #[must_use]
    pub const fn region(start_secs: f64, end_secs: Option<f64>) -> Self {
        Self {
            enabled: true,
            start_secs,
            end_secs,
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        if !self.enabled {
            return Self::none();
        }
        let start_secs = if self.start_secs.is_finite() && self.start_secs >= 0.0 {
            self.start_secs
        } else {
            0.0
        };
        let end_secs = self
            .end_secs
            .filter(|end| end.is_finite() && *end > start_secs);
        Self {
            enabled: true,
            start_secs,
            end_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttenuationCurve {
    Linear,
    InverseDistance,
    InverseClamped,
    InverseSquare,
    Exponential,
    Logarithmic,
    LogarithmicCutoff,
}

impl AttenuationCurve {
    #[must_use]
    pub fn compute_gain(self, distance: f32, min_distance: f32, max_distance: f32) -> f32 {
        self.compute_gain_with_rolloff(distance, min_distance, max_distance, 1.0)
    }

    #[must_use]
    pub fn compute_gain_with_rolloff(
        self,
        distance: f32,
        min_distance: f32,
        max_distance: f32,
        rolloff: f32,
    ) -> f32 {
        if !distance.is_finite() || !min_distance.is_finite() || !max_distance.is_finite() {
            return 0.0;
        }
        if max_distance <= 0.0 || distance >= max_distance {
            return 0.0;
        }
        let clamped_distance = distance.max(0.0);
        let min_d = if min_distance < 0.0 || min_distance >= max_distance {
            0.0
        } else {
            min_distance
        };
        if clamped_distance <= min_d {
            return 1.0;
        }

        let clean_rolloff = sanitize_attenuation_rolloff(rolloff);
        let span = max_distance - min_d;
        let normalized = ((clamped_distance - min_d) / span).clamp(0.0, 1.0);
        let raw = match self {
            Self::Linear => (1.0 - normalized).powf(clean_rolloff),
            Self::InverseDistance => {
                let ref_d = min_d.max(0.25);
                ref_d / (ref_d + (clamped_distance - min_d))
            }
            Self::InverseClamped => {
                let ref_d = min_d.max(0.25);
                let excess = (clamped_distance - min_d).clamp(0.0, span);
                ref_d / (ref_d + clean_rolloff * excess)
            }
            Self::InverseSquare => {
                let ref_d = min_d.max(0.25);
                let excess = (clamped_distance - min_d).clamp(0.0, span);
                let ratio = ref_d / (ref_d + clean_rolloff * excess);
                ratio * ratio
            }
            Self::Exponential => {
                let ref_d = min_d.max(0.25);
                let ratio = (ref_d + (clamped_distance - min_d)) / ref_d;
                ratio.powf(-clean_rolloff)
            }
            Self::Logarithmic | Self::LogarithmicCutoff => {
                let k = 9.0_f32 * clean_rolloff;
                1.0 - (1.0 + k * normalized).ln() / (1.0 + k).ln()
            }
        };

        let tail_factor = if normalized > 0.9 {
            ((1.0 - normalized) / 0.1).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let gain = raw * tail_factor;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialAudioParams {
    pub position: Vec3,
    pub min_distance: f32,
    pub max_distance: f32,
    pub curve: AttenuationCurve,
    pub rolloff: f32,
}

impl SpatialAudioParams {
    #[must_use]
    pub const fn new(
        position: Vec3,
        min_distance: f32,
        max_distance: f32,
        curve: AttenuationCurve,
    ) -> Self {
        Self {
            position,
            min_distance,
            max_distance,
            curve,
            rolloff: DEFAULT_ATTENUATION_ROLLOFF,
        }
    }

    #[must_use]
    pub const fn with_rolloff(mut self, rolloff: f32) -> Self {
        self.rolloff = rolloff;
        self
    }

    #[must_use]
    pub fn from_preset(position: Vec3, preset: SpatialAttenuationPreset) -> Self {
        preset.to_spatial_params(position)
    }

    #[must_use]
    pub fn distance_to(&self, listener_position: Vec3) -> Option<f32> {
        if !self.position.is_finite() || !listener_position.is_finite() {
            return None;
        }
        let distance = self.position.distance(listener_position);
        distance.is_finite().then_some(distance)
    }

    #[must_use]
    pub fn is_within_range(&self, listener_position: Vec3) -> bool {
        self.evaluate_gain(listener_position).is_some()
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.position.is_finite()
            || !self.min_distance.is_finite()
            || !self.max_distance.is_finite()
            || self.min_distance < 0.0
            || self.max_distance <= 0.0
            || self.min_distance >= self.max_distance
            || !self.rolloff.is_finite()
            || !(MIN_ATTENUATION_ROLLOFF..=MAX_ATTENUATION_ROLLOFF).contains(&self.rolloff)
    }

    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        if !self.position.is_finite() || !self.max_distance.is_finite() || self.max_distance <= 0.0
        {
            return None;
        }
        let min_distance = if !self.min_distance.is_finite()
            || self.min_distance < 0.0
            || self.min_distance >= self.max_distance
        {
            0.0
        } else {
            self.min_distance
        };
        Some(Self {
            position: self.position,
            min_distance,
            max_distance: self.max_distance,
            curve: self.curve,
            rolloff: sanitize_attenuation_rolloff(self.rolloff),
        })
    }

    #[must_use]
    pub fn evaluate_gain(&self, listener_position: Vec3) -> Option<f32> {
        let clean = self.sanitized()?;
        let distance = clean.distance_to(listener_position)?;
        if distance >= clean.max_distance {
            return None;
        }
        let gain = clean.curve.compute_gain_with_rolloff(
            distance,
            clean.min_distance,
            clean.max_distance,
            clean.rolloff,
        );
        if !gain.is_finite() || gain <= 0.0 {
            None
        } else {
            Some(gain)
        }
    }

    #[must_use]
    pub fn evaluate_with_occlusion(
        &self,
        listener_position: Vec3,
        occlusion: Option<AudioOcclusionParams>,
    ) -> Option<SpatialGainEvaluation> {
        evaluate_spatial_gain(self, listener_position, occlusion)
    }
}

fn sanitize_unit_scalar(value: f32, nan_fallback: f32) -> f32 {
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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioOcclusionParams {
    pub occlusion: f32,
    pub min_gain_scale: f32,
    pub unoccluded_lpf_hz: f32,
    pub occluded_lpf_hz: f32,
    pub curve_exponent: f32,
}

impl Default for AudioOcclusionParams {
    fn default() -> Self {
        Self::clear()
    }
}

impl AudioOcclusionParams {
    #[must_use]
    pub const fn clear() -> Self {
        Self {
            occlusion: 0.0,
            min_gain_scale: 0.2,
            unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            occluded_lpf_hz: DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
            curve_exponent: 1.5,
        }
    }

    #[must_use]
    pub const fn with_factor(occlusion: f32) -> Self {
        Self {
            occlusion,
            ..Self::clear()
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.occlusion.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion)
            || !self.min_gain_scale.is_finite()
            || !(0.0..=1.0).contains(&self.min_gain_scale)
            || !self.unoccluded_lpf_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&self.unoccluded_lpf_hz)
            || !self.occluded_lpf_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=self.unoccluded_lpf_hz).contains(&self.occluded_lpf_hz)
            || !self.curve_exponent.is_finite()
            || !(0.25..=4.0).contains(&self.curve_exponent)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let occlusion = sanitize_unit_scalar(self.occlusion, 0.0);
        let min_gain_scale = sanitize_unit_scalar(self.min_gain_scale, 0.2);
        let unoccluded_lpf_hz = if self.unoccluded_lpf_hz.is_finite() {
            self.unoccluded_lpf_hz
                .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
        } else {
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
        };
        let occluded_lpf_hz = if self.occluded_lpf_hz.is_finite() {
            self.occluded_lpf_hz
                .clamp(MIN_LPF_CUTOFF_HZ, unoccluded_lpf_hz)
        } else {
            DEFAULT_OCCLUDED_LPF_CUTOFF_HZ.min(unoccluded_lpf_hz)
        };
        let curve_exponent = if self.curve_exponent.is_finite() && self.curve_exponent > 0.0 {
            self.curve_exponent.clamp(0.25, 4.0)
        } else {
            1.5
        };
        Self {
            occlusion,
            min_gain_scale,
            unoccluded_lpf_hz,
            occluded_lpf_hz,
            curve_exponent,
        }
    }

    #[must_use]
    pub fn smooth_factor(&self) -> f32 {
        let clean = self.sanitized();
        let t = clean.occlusion;
        let smoothstep = (t * t * (3.0 - 2.0 * t)).clamp(0.0, 1.0);
        smoothstep.powf(clean.curve_exponent).clamp(0.0, 1.0)
    }

    #[must_use]
    pub fn evaluate_gain_scale(&self) -> f32 {
        let clean = self.sanitized();
        let shaped = clean.smooth_factor();
        (1.0 - (1.0 - clean.min_gain_scale) * shaped).clamp(0.0, 1.0)
    }

    #[must_use]
    pub fn evaluate_lpf_cutoff_hz(&self) -> f32 {
        let clean = self.sanitized();
        let shaped = clean.smooth_factor();
        let ratio = (clean.occluded_lpf_hz / clean.unoccluded_lpf_hz).clamp(1e-4, 1.0);
        (clean.unoccluded_lpf_hz * ratio.powf(shaped))
            .clamp(clean.occluded_lpf_hz, clean.unoccluded_lpf_hz)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialGainEvaluation {
    pub distance_gain: f32,
    pub occlusion_gain: f32,
    pub combined_gain: f32,
    pub occlusion_factor: f32,
    pub suggested_lpf_cutoff_hz: f32,
}

#[must_use]
pub fn evaluate_spatial_gain(
    spatial: &SpatialAudioParams,
    listener_position: Vec3,
    occlusion: Option<AudioOcclusionParams>,
) -> Option<SpatialGainEvaluation> {
    let distance_gain = spatial.evaluate_gain(listener_position)?;
    let clean_occlusion = occlusion.unwrap_or_default().sanitized();
    let occlusion_gain = clean_occlusion.evaluate_gain_scale();
    let suggested_lpf_cutoff_hz = clean_occlusion.evaluate_lpf_cutoff_hz();
    let combined_gain = (distance_gain * occlusion_gain).clamp(0.0, 1.0);
    if !combined_gain.is_finite() || combined_gain <= 0.0 {
        return None;
    }
    Some(SpatialGainEvaluation {
        distance_gain,
        occlusion_gain,
        combined_gain,
        occlusion_factor: clean_occlusion.occlusion,
        suggested_lpf_cutoff_hz,
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioListenerState {
    pub position: Vec3,
    pub forward: Vec3,
    pub up: Vec3,
}

impl Default for AudioListenerState {
    fn default() -> Self {
        Self {
            position: Vec3::ZERO,
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        }
    }
}

impl AudioListenerState {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.position.is_finite()
            && self.forward.is_finite()
            && self.up.is_finite()
            && self.forward.length_squared() > 1e-8
            && self.up.length_squared() > 1e-8
            && self.forward.cross(self.up).length_squared() > 1e-8
    }

    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        if !self.position.is_finite() {
            return None;
        }
        let forward = if self.forward.is_finite() && self.forward.length_squared() > 1e-8 {
            self.forward.normalize()
        } else {
            Vec3::NEG_Z
        };
        let raw_up = if self.up.is_finite() && self.up.length_squared() > 1e-8 {
            self.up.normalize()
        } else {
            Vec3::Y
        };
        let right = forward.cross(raw_up);
        let up = if right.is_finite() && right.length_squared() > 1e-8 {
            right.normalize().cross(forward).normalize()
        } else {
            let fallback_axis = if forward.y.abs() < 0.9 {
                Vec3::Y
            } else {
                Vec3::X
            };
            forward
                .cross(fallback_axis)
                .normalize()
                .cross(forward)
                .normalize()
        };
        Some(Self {
            position: self.position,
            forward,
            up,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MultiListenerEvaluation {
    pub listener_id: u32,
    pub distance: f32,
    pub evaluation: SpatialGainEvaluation,
}

#[must_use]
pub fn evaluate_multi_listener_spatial_gain(
    spatial: &SpatialAudioParams,
    listeners: &[(u32, AudioListenerState)],
    occlusion: Option<AudioOcclusionParams>,
) -> Option<MultiListenerEvaluation> {
    let clean = spatial.sanitized()?;
    let mut best: Option<(u32, f32)> = None;
    for &(listener_id, state) in listeners {
        let Some(dist) = clean.distance_to(state.position) else {
            continue;
        };
        if dist >= clean.max_distance {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_id, best_dist)) => match dist.total_cmp(&best_dist) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => listener_id < best_id,
            },
        };
        if replace {
            best = Some((listener_id, dist));
        }
    }

    let (listener_id, distance) = best?;
    let listener_pos = listeners
        .iter()
        .find(|&&(id, _)| id == listener_id)?
        .1
        .position;
    let evaluation = evaluate_spatial_gain(&clean, listener_pos, occlusion)?;
    Some(MultiListenerEvaluation {
        listener_id,
        distance,
        evaluation,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum AudioSource {
    Procedural(SfxPatch),
    PcmBuffer {
        samples: Vec<f32>,
        sample_rate_hz: u32,
    },
    File {
        path: PathBuf,
        duration_secs: Option<f32>,
    },
}

impl AudioSource {
    #[must_use]
    pub fn file(path: impl Into<PathBuf>, duration_secs: Option<f32>) -> Self {
        Self::File {
            path: path.into(),
            duration_secs,
        }
    }

    #[must_use]
    pub fn format(&self) -> AudioFormat {
        match self {
            Self::Procedural(_) | Self::PcmBuffer { .. } => AudioFormat::Procedural,
            Self::File { path, .. } => AudioFormat::from_path(path),
        }
    }

    #[must_use]
    pub fn estimated_duration_secs(&self) -> Option<f32> {
        match self {
            Self::Procedural(patch) => Some(patch.total_duration_secs().max(0.01)),
            Self::PcmBuffer {
                samples,
                sample_rate_hz,
            } => {
                let sr = (*sample_rate_hz).max(8_000) as f32;
                Some((samples.len() as f32 / sr).max(0.01))
            }
            Self::File { duration_secs, .. } => duration_secs.filter(|d| d.is_finite() && *d > 0.0),
        }
    }

    #[must_use]
    pub fn resolve_routing(&self, bus: AudioBus) -> AudioRouting {
        match self {
            Self::Procedural(_) | Self::PcmBuffer { .. } => AudioRouting::StaticSound,
            Self::File { duration_secs, .. } => match duration_secs {
                Some(secs) if secs.is_finite() && *secs > STREAMING_BGM_MIN_SECS => {
                    AudioRouting::StreamingSound
                }
                Some(secs) if secs.is_finite() && *secs < STATIC_SFX_MAX_SECS => {
                    AudioRouting::StaticSound
                }
                _ => {
                    if bus == AudioBus::BgmAmbience {
                        AudioRouting::StreamingSound
                    } else {
                        AudioRouting::StaticSound
                    }
                }
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioPlayRequest {
    pub cue_id: String,
    pub bus: AudioBus,
    pub source: AudioSource,
    pub volume: f32,
    pub pitch: f32,
    pub loop_config: LoopConfig,
    pub spatial: Option<SpatialAudioParams>,
    pub occlusion: Option<AudioOcclusionParams>,
    pub apply_pitch_jitter: bool,
    pub duration_override_secs: Option<f32>,
    pub source_velocity: Option<Vec3>,
    pub priority_group: Option<String>,
    pub voice_priority: Option<i32>,
}

impl AudioPlayRequest {
    #[must_use]
    pub fn new(cue_id: impl Into<String>, bus: AudioBus, source: AudioSource) -> Self {
        let apply_pitch_jitter = matches!(bus, AudioBus::WorldSfx | AudioBus::PlayerCritical);
        Self {
            cue_id: cue_id.into(),
            bus,
            source,
            volume: 1.0,
            pitch: 1.0,
            loop_config: LoopConfig::none(),
            spatial: None,
            occlusion: None,
            apply_pitch_jitter,
            duration_override_secs: None,
            source_velocity: None,
            priority_group: None,
            voice_priority: None,
        }
    }

    #[must_use]
    pub fn procedural(cue_id: impl Into<String>, bus: AudioBus, patch: SfxPatch) -> Self {
        Self::new(cue_id, bus, AudioSource::Procedural(patch))
    }

    #[must_use]
    pub fn sfx_file(
        cue_id: impl Into<String>,
        path: impl Into<PathBuf>,
        duration_secs: Option<f32>,
    ) -> Self {
        Self::new(
            cue_id,
            AudioBus::WorldSfx,
            AudioSource::file(path, duration_secs),
        )
    }

    #[must_use]
    pub fn bgm_file(
        cue_id: impl Into<String>,
        path: impl Into<PathBuf>,
        duration_secs: Option<f32>,
    ) -> Self {
        Self::new(
            cue_id,
            AudioBus::BgmAmbience,
            AudioSource::file(path, duration_secs),
        )
        .with_loop(LoopConfig::full())
    }

    #[must_use]
    pub const fn with_volume(mut self, volume: f32) -> Self {
        self.volume = volume;
        self
    }

    #[must_use]
    pub const fn with_pitch(mut self, pitch: f32) -> Self {
        self.pitch = pitch;
        self
    }

    #[must_use]
    pub const fn with_loop(mut self, loop_config: LoopConfig) -> Self {
        self.loop_config = loop_config;
        self
    }

    #[must_use]
    pub const fn with_spatial(mut self, spatial: SpatialAudioParams) -> Self {
        self.spatial = Some(spatial);
        self
    }

    #[must_use]
    pub fn with_attenuation_preset(
        mut self,
        position: Vec3,
        preset: SpatialAttenuationPreset,
    ) -> Self {
        self.spatial = Some(preset.to_spatial_params(position));
        self
    }

    #[must_use]
    pub const fn with_occlusion(mut self, occlusion: AudioOcclusionParams) -> Self {
        self.occlusion = Some(occlusion);
        self
    }

    #[must_use]
    pub const fn with_occlusion_preset(mut self, preset: OcclusionPreset) -> Self {
        self.occlusion = Some(preset.to_occlusion_params());
        self
    }

    #[must_use]
    pub const fn with_pitch_jitter(mut self, enabled: bool) -> Self {
        self.apply_pitch_jitter = enabled;
        self
    }

    #[must_use]
    pub const fn with_duration_secs(mut self, duration_secs: f32) -> Self {
        self.duration_override_secs = Some(duration_secs);
        self
    }

    #[must_use]
    pub const fn with_source_velocity(mut self, velocity: Vec3) -> Self {
        self.source_velocity = Some(velocity);
        self
    }

    #[must_use]
    pub fn with_priority_group(mut self, group: impl Into<String>) -> Self {
        self.priority_group = Some(group.into());
        self
    }

    #[must_use]
    pub const fn with_voice_priority(mut self, priority: i32) -> Self {
        self.voice_priority = Some(priority);
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AudioCommand {
    Play(AudioPlayRequest),
    StopVoice(u64),
    StopBus(AudioBus),
    StopAll,
    SetListener(AudioListenerState),
    SetVoiceOcclusion {
        voice_id: u64,
        occlusion: AudioOcclusionParams,
    },
    SetSecondaryListener {
        listener_id: u32,
        listener: AudioListenerState,
    },
    RemoveSecondaryListener(u32),
    SetBusMuted {
        bus: AudioBus,
        muted: bool,
    },
    UpsertReverbZone(ReverbZone),
    RemoveReverbZone(u64),
    ActivateBusSnapshot {
        name: String,
        transition_secs: f32,
    },
    DeactivateBusSnapshot {
        name: String,
        transition_secs: f32,
    },
    ActivateMixerPreset {
        preset: MixerSnapshotPreset,
        transition_secs: f32,
    },
    DeactivateMixerPreset {
        preset: MixerSnapshotPreset,
        transition_secs: f32,
    },
    RegisterDuckingRule(BusDuckingRule),
    RemoveDuckingRule(String),
    TriggerBusDucking {
        rule_name: String,
        hold_override_secs: Option<f32>,
    },
    RegisterPriorityGroup(PriorityGroupPolicy),
    RemovePriorityGroup(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioCommandEvent {
    pub sim_tick: u64,
    pub event_seq: u32,
    pub command: AudioCommand,
}

impl AudioCommandEvent {
    #[must_use]
    pub const fn play(sim_tick: u64, event_seq: u32, request: AudioPlayRequest) -> Self {
        Self {
            sim_tick,
            event_seq,
            command: AudioCommand::Play(request),
        }
    }

    #[must_use]
    pub const fn stop_all(sim_tick: u64, event_seq: u32) -> Self {
        Self {
            sim_tick,
            event_seq,
            command: AudioCommand::StopAll,
        }
    }
}
