//! Deterministic Doppler pitch-shift and distance-attenuation emitter modulator.
//!
//! This module is the Single Source of Truth (SSOT) within `unbound-engine-audio` for
//! per-emitter Doppler pitch ratio and distance attenuation modulation. It is intentionally
//! decoupled from `spatial`, `occlusion`, and `acoustic_portal`, using `BTreeMap` iteration,
//! zero-panic input sanitization, domain-separated BLAKE3 `state_hash()`, and zero-residue
//! [`PieParticipant`] snapshot/reset/restore semantics.

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec3};

/// Domain separator prefix for BLAKE3 state hashing of [`DopplerEmitterRegistry`].
pub const DOPPLER_EMITTER_HASH_DOMAIN: &[u8] = b"unbound-engine-audio::doppler_emitter::v1";

/// Default speed of sound in dry air at 20 C (m/s).
pub const DEFAULT_DOPPLER_SPEED_OF_SOUND_MPS: f32 = 343.0;
/// Minimum sanitized speed of sound (m/s) to prevent division by zero.
pub const MIN_DOPPLER_SPEED_OF_SOUND_MPS: f32 = 1.0;
/// Maximum sanitized speed of sound (m/s).
pub const MAX_DOPPLER_SPEED_OF_SOUND_MPS: f32 = 10_000.0;

/// Default Doppler effect scale factor (`1.0` = physically accurate).
pub const DEFAULT_DOPPLER_SCALE: f32 = 1.0;
/// Maximum sanitized Doppler scale factor.
pub const MAX_DOPPLER_SCALE: f32 = 10.0;

/// Default lower pitch ratio clamp.
pub const DEFAULT_DOPPLER_MIN_PITCH: f32 = 0.5;
/// Default upper pitch ratio clamp.
pub const DEFAULT_DOPPLER_MAX_PITCH: f32 = 2.0;
/// Absolute minimum allowed pitch ratio (4 octaves down).
pub const MIN_ALLOWED_PITCH_RATIO: f32 = 0.0625;
/// Absolute maximum allowed pitch ratio (4 octaves up).
pub const MAX_ALLOWED_PITCH_RATIO: f32 = 16.0;

/// Default exponential smoothing time constant in seconds.
pub const DEFAULT_DOPPLER_SMOOTHING_SECS: f32 = 0.05;
/// Maximum sanitized smoothing time constant in seconds.
pub const MAX_DOPPLER_SMOOTHING_SECS: f32 = 10.0;

/// Default distance (meters) within which attenuation gain stays at `1.0`.
pub const DEFAULT_DOPPLER_REFERENCE_DISTANCE: f32 = 1.0;
/// Default maximum attenuation distance (meters).
pub const DEFAULT_DOPPLER_MAX_DISTANCE: f32 = 100.0;
/// Minimum sanitized reference/max distance (meters).
pub const MIN_DOPPLER_DISTANCE: f32 = 1e-4;
/// Maximum sanitized reference/max distance (meters).
pub const MAX_DOPPLER_DISTANCE: f32 = 1_000_000.0;

/// Default attenuation rolloff factor.
pub const DEFAULT_DOPPLER_ROLLOFF_FACTOR: f32 = 1.0;
/// Maximum sanitized rolloff factor.
pub const MAX_DOPPLER_ROLLOFF_FACTOR: f32 = 16.0;

/// Relative denominator threshold for supersonic singularity protection.
pub const DOPPLER_SINGULARITY_EPSILON: f32 = 1e-3;
/// Coincident listener/emitter distance threshold (meters).
pub const COINCIDENT_DISTANCE_EPSILON: f32 = 1e-6;

/// Stable deterministic identifier for a Doppler-modulated audio emitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DopplerEmitterId(pub u64);

impl DopplerEmitterId {
    /// Creates a new emitter identifier.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw `u64` value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Supported distance attenuation curves for [`DopplerEmitterRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DopplerAttenuationCurve {
    /// Linear ramp from `1.0` at `reference_distance` down to `0.0` at `max_distance`.
    Linear,
    /// Classic inverse-distance rolloff clamped at `reference_distance` and `max_distance`.
    #[default]
    InverseClamped,
    /// Cubic Hermite smooth-step falloff (`1 - (3t^2 - 2t^3)`), zero slope at both endpoints.
    SmoothStep,
}

impl DopplerAttenuationCurve {
    #[must_use]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Linear => 0,
            Self::InverseClamped => 1,
            Self::SmoothStep => 2,
        }
    }
}

/// Validation and runtime errors returned by fallible [`DopplerEmitterRegistry`] APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DopplerEmitterError {
    /// Delta time was negative or non-finite (`NaN`/`Inf`).
    InvalidDeltaTime,
    /// Speed of sound was non-positive or non-finite.
    InvalidSpeedOfSound,
    /// Doppler scale was negative or non-finite.
    InvalidDopplerScale,
    /// Pitch ratio bounds were non-finite, out of range, or inverted (`min > max`).
    InvalidPitchRange,
    /// Smoothing time constant was negative or non-finite.
    InvalidSmoothingTime,
    /// Reference/max distance parameters were non-finite, non-positive, or inverted.
    InvalidDistanceRange,
    /// Rolloff factor was negative or non-finite.
    InvalidRolloffFactor,
    /// Listener or emitter motion contained non-finite (`NaN`/`Inf`) components.
    NonFiniteMotion,
    /// Referenced emitter was not registered.
    EmitterNotFound(DopplerEmitterId),
}

impl fmt::Display for DopplerEmitterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDeltaTime => write!(f, "delta time must be finite and non-negative"),
            Self::InvalidSpeedOfSound => write!(f, "speed of sound must be finite and positive"),
            Self::InvalidDopplerScale => write!(f, "doppler scale must be finite and non-negative"),
            Self::InvalidPitchRange => {
                write!(f, "pitch range must be finite, positive, and min <= max")
            }
            Self::InvalidSmoothingTime => {
                write!(f, "smoothing time must be finite and non-negative")
            }
            Self::InvalidDistanceRange => {
                write!(
                    f,
                    "distance range must be finite, positive, and reference <= max"
                )
            }
            Self::InvalidRolloffFactor => {
                write!(f, "rolloff factor must be finite and non-negative")
            }
            Self::NonFiniteMotion => write!(f, "motion position and velocity must be finite"),
            Self::EmitterNotFound(id) => write!(f, "doppler emitter {} not found", id.0),
        }
    }
}

impl std::error::Error for DopplerEmitterError {}

/// Global configuration for Doppler pitch shifting and distance attenuation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerConfig {
    /// Speed of sound in meters per second.
    pub speed_of_sound_mps: f32,
    /// Scalar multiplier for Doppler strength (`0.0` disables pitch shift).
    pub doppler_scale: f32,
    /// Minimum pitch ratio clamp.
    pub min_pitch: f32,
    /// Maximum pitch ratio clamp.
    pub max_pitch: f32,
    /// Exponential smoothing time constant in seconds (`0.0` disables smoothing).
    pub smoothing_secs: f32,
    /// Reference distance (meters) inside which gain remains `1.0`.
    pub reference_distance: f32,
    /// Maximum attenuation distance (meters).
    pub max_distance: f32,
    /// Distance rolloff multiplier.
    pub rolloff_factor: f32,
    /// Default distance attenuation curve.
    pub attenuation_curve: DopplerAttenuationCurve,
}

impl Default for DopplerConfig {
    fn default() -> Self {
        Self {
            speed_of_sound_mps: DEFAULT_DOPPLER_SPEED_OF_SOUND_MPS,
            doppler_scale: DEFAULT_DOPPLER_SCALE,
            min_pitch: DEFAULT_DOPPLER_MIN_PITCH,
            max_pitch: DEFAULT_DOPPLER_MAX_PITCH,
            smoothing_secs: DEFAULT_DOPPLER_SMOOTHING_SECS,
            reference_distance: DEFAULT_DOPPLER_REFERENCE_DISTANCE,
            max_distance: DEFAULT_DOPPLER_MAX_DISTANCE,
            rolloff_factor: DEFAULT_DOPPLER_ROLLOFF_FACTOR,
            attenuation_curve: DopplerAttenuationCurve::default(),
        }
    }
}

impl DopplerConfig {
    /// Validates all fields strictly without mutating the configuration.
    pub fn validate(&self) -> Result<(), DopplerEmitterError> {
        if !self.speed_of_sound_mps.is_finite() || self.speed_of_sound_mps <= 0.0 {
            return Err(DopplerEmitterError::InvalidSpeedOfSound);
        }
        if !self.doppler_scale.is_finite() || self.doppler_scale < 0.0 {
            return Err(DopplerEmitterError::InvalidDopplerScale);
        }
        if !self.min_pitch.is_finite()
            || !self.max_pitch.is_finite()
            || self.min_pitch <= 0.0
            || self.max_pitch <= 0.0
            || self.min_pitch > self.max_pitch
        {
            return Err(DopplerEmitterError::InvalidPitchRange);
        }
        if !self.smoothing_secs.is_finite() || self.smoothing_secs < 0.0 {
            return Err(DopplerEmitterError::InvalidSmoothingTime);
        }
        if !self.reference_distance.is_finite()
            || !self.max_distance.is_finite()
            || self.reference_distance <= 0.0
            || self.max_distance <= 0.0
            || self.reference_distance > self.max_distance
        {
            return Err(DopplerEmitterError::InvalidDistanceRange);
        }
        if !self.rolloff_factor.is_finite() || self.rolloff_factor < 0.0 {
            return Err(DopplerEmitterError::InvalidRolloffFactor);
        }
        Ok(())
    }

    /// Returns a sanitized copy with every field clamped to safe finite bounds.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let speed_of_sound_mps = if self.speed_of_sound_mps.is_finite() {
            self.speed_of_sound_mps.clamp(
                MIN_DOPPLER_SPEED_OF_SOUND_MPS,
                MAX_DOPPLER_SPEED_OF_SOUND_MPS,
            )
        } else {
            DEFAULT_DOPPLER_SPEED_OF_SOUND_MPS
        };
        let doppler_scale = if self.doppler_scale.is_finite() {
            self.doppler_scale.clamp(0.0, MAX_DOPPLER_SCALE)
        } else {
            DEFAULT_DOPPLER_SCALE
        };
        let raw_min_pitch = if self.min_pitch.is_finite() {
            self.min_pitch
                .clamp(MIN_ALLOWED_PITCH_RATIO, MAX_ALLOWED_PITCH_RATIO)
        } else {
            DEFAULT_DOPPLER_MIN_PITCH
        };
        let raw_max_pitch = if self.max_pitch.is_finite() {
            self.max_pitch
                .clamp(MIN_ALLOWED_PITCH_RATIO, MAX_ALLOWED_PITCH_RATIO)
        } else {
            DEFAULT_DOPPLER_MAX_PITCH
        };
        let (min_pitch, max_pitch) = if raw_min_pitch <= raw_max_pitch {
            (raw_min_pitch, raw_max_pitch)
        } else {
            (raw_max_pitch, raw_min_pitch)
        };
        let smoothing_secs = if self.smoothing_secs.is_finite() {
            self.smoothing_secs.clamp(0.0, MAX_DOPPLER_SMOOTHING_SECS)
        } else {
            DEFAULT_DOPPLER_SMOOTHING_SECS
        };
        let raw_ref = if self.reference_distance.is_finite() {
            self.reference_distance
                .clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
        } else {
            DEFAULT_DOPPLER_REFERENCE_DISTANCE
        };
        let raw_max = if self.max_distance.is_finite() {
            self.max_distance
                .clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
        } else {
            DEFAULT_DOPPLER_MAX_DISTANCE
        };
        let (reference_distance, max_distance) = if raw_ref <= raw_max {
            (raw_ref, raw_max)
        } else {
            (raw_max, raw_ref)
        };
        let rolloff_factor = if self.rolloff_factor.is_finite() {
            self.rolloff_factor.clamp(0.0, MAX_DOPPLER_ROLLOFF_FACTOR)
        } else {
            DEFAULT_DOPPLER_ROLLOFF_FACTOR
        };

        Self {
            speed_of_sound_mps: normalize_zero(speed_of_sound_mps),
            doppler_scale: normalize_zero(doppler_scale),
            min_pitch: normalize_zero(min_pitch),
            max_pitch: normalize_zero(max_pitch),
            smoothing_secs: normalize_zero(smoothing_secs),
            reference_distance: normalize_zero(reference_distance),
            max_distance: normalize_zero(max_distance),
            rolloff_factor: normalize_zero(rolloff_factor),
            attenuation_curve: self.attenuation_curve,
        }
    }
}

/// Listener kinematic state in world space.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ListenerMotion {
    /// Listener world-space position (meters).
    pub position: Vec3,
    /// Listener world-space linear velocity (m/s).
    pub velocity: Vec3,
}

impl ListenerMotion {
    /// Creates a new listener motion state.
    #[must_use]
    pub const fn new(position: Vec3, velocity: Vec3) -> Self {
        Self { position, velocity }
    }

    /// Returns `true` when all position and velocity components are finite.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        vec3_is_finite(self.position) && vec3_is_finite(self.velocity)
    }

    /// Returns a sanitized copy where any non-finite component is replaced with `0.0`.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            position: sanitize_vec3(self.position),
            velocity: sanitize_vec3(self.velocity),
        }
    }
}

/// Per-emitter kinematic state and optional parameter overrides.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct EmitterMotion {
    /// Emitter world-space position (meters).
    pub position: Vec3,
    /// Emitter world-space linear velocity (m/s).
    pub velocity: Vec3,
    /// Optional per-emitter attenuation curve override.
    pub attenuation_curve_override: Option<DopplerAttenuationCurve>,
    /// Optional per-emitter reference distance override (meters).
    pub reference_distance_override: Option<f32>,
    /// Optional per-emitter maximum distance override (meters).
    pub max_distance_override: Option<f32>,
    /// Optional per-emitter rolloff factor override.
    pub rolloff_override: Option<f32>,
    /// Optional per-emitter Doppler scale override.
    pub doppler_scale_override: Option<f32>,
}

impl EmitterMotion {
    /// Creates a new emitter motion state with no overrides.
    #[must_use]
    pub const fn new(position: Vec3, velocity: Vec3) -> Self {
        Self {
            position,
            velocity,
            attenuation_curve_override: None,
            reference_distance_override: None,
            max_distance_override: None,
            rolloff_override: None,
            doppler_scale_override: None,
        }
    }

    /// Sets a per-emitter attenuation curve override.
    #[must_use]
    pub const fn with_attenuation_curve(mut self, curve: DopplerAttenuationCurve) -> Self {
        self.attenuation_curve_override = Some(curve);
        self
    }

    /// Sets per-emitter reference and maximum distance overrides.
    #[must_use]
    pub const fn with_distance_range(mut self, reference_distance: f32, max_distance: f32) -> Self {
        self.reference_distance_override = Some(reference_distance);
        self.max_distance_override = Some(max_distance);
        self
    }

    /// Sets a per-emitter rolloff override.
    #[must_use]
    pub const fn with_rolloff(mut self, rolloff: f32) -> Self {
        self.rolloff_override = Some(rolloff);
        self
    }

    /// Sets a per-emitter Doppler scale override.
    #[must_use]
    pub const fn with_doppler_scale(mut self, doppler_scale: f32) -> Self {
        self.doppler_scale_override = Some(doppler_scale);
        self
    }

    /// Returns `true` when position, velocity, and all present numeric overrides are finite.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        vec3_is_finite(self.position)
            && vec3_is_finite(self.velocity)
            && self.reference_distance_override.is_none_or(f32::is_finite)
            && self.max_distance_override.is_none_or(f32::is_finite)
            && self.rolloff_override.is_none_or(f32::is_finite)
            && self.doppler_scale_override.is_none_or(f32::is_finite)
    }

    /// Returns a sanitized copy with non-finite components replaced or clamped safely.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let reference_distance_override = self.reference_distance_override.map(|v| {
            let clamped = if v.is_finite() {
                v.clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
            } else {
                DEFAULT_DOPPLER_REFERENCE_DISTANCE
            };
            normalize_zero(clamped)
        });
        let max_distance_override = self.max_distance_override.map(|v| {
            let clamped = if v.is_finite() {
                v.clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
            } else {
                DEFAULT_DOPPLER_MAX_DISTANCE
            };
            normalize_zero(clamped)
        });
        let rolloff_override = self.rolloff_override.map(|v| {
            let clamped = if v.is_finite() {
                v.clamp(0.0, MAX_DOPPLER_ROLLOFF_FACTOR)
            } else {
                DEFAULT_DOPPLER_ROLLOFF_FACTOR
            };
            normalize_zero(clamped)
        });
        let doppler_scale_override = self.doppler_scale_override.map(|v| {
            let clamped = if v.is_finite() {
                v.clamp(0.0, MAX_DOPPLER_SCALE)
            } else {
                DEFAULT_DOPPLER_SCALE
            };
            normalize_zero(clamped)
        });

        Self {
            position: sanitize_vec3(self.position),
            velocity: sanitize_vec3(self.velocity),
            attenuation_curve_override: self.attenuation_curve_override,
            reference_distance_override,
            max_distance_override,
            rolloff_override,
            doppler_scale_override,
        }
    }
}

/// Deterministic modulation output for a single Doppler emitter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerModulation {
    /// Smoothed playback pitch ratio (clamped to `[min_pitch, max_pitch]`).
    pub pitch_ratio: f32,
    /// Instantaneous unsmoothed target pitch ratio for the latest step.
    pub target_pitch_ratio: f32,
    /// Smoothed linear distance attenuation gain in `[0.0, 1.0]`.
    pub gain: f32,
    /// Instantaneous unsmoothed target gain in `[0.0, 1.0]`.
    pub target_gain: f32,
    /// Euclidean distance between listener and emitter (meters, `>= 0.0`).
    pub distance: f32,
    /// Relative radial velocity along listener-to-emitter axis (m/s).
    ///
    /// Negative values indicate the emitter and listener are approaching each other
    /// (pitch shifts up); positive values indicate receding motion (pitch shifts down).
    pub radial_velocity_mps: f32,
    /// Whether supersonic singularity protection clamped the Doppler ratio.
    pub clamped_singularity: bool,
}

impl Default for DopplerModulation {
    fn default() -> Self {
        Self {
            pitch_ratio: 1.0,
            target_pitch_ratio: 1.0,
            gain: 1.0,
            target_gain: 1.0,
            distance: 0.0,
            radial_velocity_mps: 0.0,
            clamped_singularity: false,
        }
    }
}

/// Internal per-emitter runtime state stored in deterministic `BTreeMap` order.
#[derive(Debug, Clone, Copy, PartialEq)]
struct EmitterState {
    motion: EmitterMotion,
    modulation: DopplerModulation,
}

/// Private PIE snapshot payload (never included in `state_hash()`).
#[derive(Debug, Clone)]
struct DopplerEmitterPieSnapshot {
    config: DopplerConfig,
    listener: ListenerMotion,
    emitters: BTreeMap<DopplerEmitterId, EmitterState>,
    step_count: u64,
}

/// Deterministic registry that computes Doppler pitch shift and distance attenuation
/// for all registered emitters in canonical `BTreeMap` order.
#[derive(Debug, Clone)]
pub struct DopplerEmitterRegistry {
    config: DopplerConfig,
    listener: ListenerMotion,
    emitters: BTreeMap<DopplerEmitterId, EmitterState>,
    step_count: u64,
    pie_snapshot: Option<DopplerEmitterPieSnapshot>,
}

impl Default for DopplerEmitterRegistry {
    fn default() -> Self {
        Self::new(DopplerConfig::default())
    }
}

impl DopplerEmitterRegistry {
    /// Creates a new registry with a sanitized [`DopplerConfig`].
    #[must_use]
    pub fn new(config: DopplerConfig) -> Self {
        Self {
            config: config.sanitized(),
            listener: ListenerMotion::default(),
            emitters: BTreeMap::new(),
            step_count: 0,
            pie_snapshot: None,
        }
    }

    /// Creates a new registry after strictly validating `config`.
    pub fn try_new(config: DopplerConfig) -> Result<Self, DopplerEmitterError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Returns the active sanitized [`DopplerConfig`].
    #[must_use]
    pub const fn config(&self) -> DopplerConfig {
        self.config
    }

    /// Replaces the active configuration with a sanitized copy.
    pub fn set_config(&mut self, config: DopplerConfig) {
        self.config = config.sanitized();
    }

    /// Validates and replaces the active configuration.
    pub fn try_set_config(&mut self, config: DopplerConfig) -> Result<(), DopplerEmitterError> {
        config.validate()?;
        self.config = config.sanitized();
        Ok(())
    }

    /// Returns the active [`ListenerMotion`].
    #[must_use]
    pub const fn listener(&self) -> ListenerMotion {
        self.listener
    }

    /// Updates listener motion, safely sanitizing any non-finite components.
    pub fn set_listener(&mut self, listener: ListenerMotion) {
        self.listener = listener.sanitized();
    }

    /// Validates and updates listener motion.
    pub fn try_set_listener(
        &mut self,
        listener: ListenerMotion,
    ) -> Result<(), DopplerEmitterError> {
        if !listener.is_finite() {
            return Err(DopplerEmitterError::NonFiniteMotion);
        }
        self.listener = listener.sanitized();
        Ok(())
    }

    /// Returns the number of registered emitters.
    #[must_use]
    pub fn emitter_count(&self) -> usize {
        self.emitters.len()
    }

    /// Returns `true` if no emitters are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.emitters.is_empty()
    }

    /// Returns the total number of executed simulation steps.
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// Registers or replaces an emitter, initializing its modulation to the instantaneous
    /// evaluation against the current listener so newly spawned emitters start cleanly.
    pub fn register_emitter(
        &mut self,
        id: DopplerEmitterId,
        motion: EmitterMotion,
    ) -> DopplerModulation {
        let sanitized = motion.sanitized();
        let initial = evaluate_instantaneous(&self.config, &self.listener, &sanitized);
        self.emitters.insert(
            id,
            EmitterState {
                motion: sanitized,
                modulation: initial,
            },
        );
        initial
    }

    /// Updates an existing emitter's motion while preserving its smoothed pitch/gain state.
    ///
    /// If `id` is not yet registered, it is registered with an instantaneous initial evaluation.
    pub fn update_emitter_motion(&mut self, id: DopplerEmitterId, motion: EmitterMotion) {
        let sanitized = motion.sanitized();
        if let Some(state) = self.emitters.get_mut(&id) {
            state.motion = sanitized;
        } else {
            let initial = evaluate_instantaneous(&self.config, &self.listener, &sanitized);
            self.emitters.insert(
                id,
                EmitterState {
                    motion: sanitized,
                    modulation: initial,
                },
            );
        }
    }

    /// Strictly validates and updates an existing emitter's motion.
    pub fn try_update_emitter_motion(
        &mut self,
        id: DopplerEmitterId,
        motion: EmitterMotion,
    ) -> Result<(), DopplerEmitterError> {
        if !motion.is_finite() {
            return Err(DopplerEmitterError::NonFiniteMotion);
        }
        let state = self
            .emitters
            .get_mut(&id)
            .ok_or(DopplerEmitterError::EmitterNotFound(id))?;
        state.motion = motion.sanitized();
        Ok(())
    }

    /// Removes an emitter from the registry, returning its last modulation if present.
    pub fn unregister_emitter(&mut self, id: DopplerEmitterId) -> Option<DopplerModulation> {
        self.emitters.remove(&id).map(|state| state.modulation)
    }

    /// Clears all emitters without changing configuration or listener baseline.
    pub fn clear_emitters(&mut self) {
        self.emitters.clear();
    }

    /// Returns the latest computed [`DopplerModulation`] for an emitter.
    #[must_use]
    pub fn modulation(&self, id: DopplerEmitterId) -> Option<DopplerModulation> {
        self.emitters.get(&id).map(|state| state.modulation)
    }

    /// Returns the stored [`EmitterMotion`] for an emitter.
    #[must_use]
    pub fn emitter_motion(&self, id: DopplerEmitterId) -> Option<EmitterMotion> {
        self.emitters.get(&id).map(|state| state.motion)
    }

    /// Iterates over all `(DopplerEmitterId, DopplerModulation)` pairs in ascending ID order.
    pub fn iter_modulations(
        &self,
    ) -> impl Iterator<Item = (DopplerEmitterId, DopplerModulation)> + '_ {
        self.emitters
            .iter()
            .map(|(&id, state)| (id, state.modulation))
    }

    /// Advances all registered emitters by `dt_secs` using deterministic exponential smoothing.
    ///
    /// Negative or non-finite `dt_secs` values are safely ignored (zero-panic defense).
    pub fn step(&mut self, dt_secs: f32) {
        if !dt_secs.is_finite() || dt_secs < 0.0 {
            return;
        }
        self.step_sanitized(dt_secs);
    }

    /// Strictly validates `dt_secs` and advances all registered emitters by one fixed step.
    pub fn try_step(&mut self, dt_secs: f32) -> Result<(), DopplerEmitterError> {
        if !dt_secs.is_finite() || dt_secs < 0.0 {
            return Err(DopplerEmitterError::InvalidDeltaTime);
        }
        self.step_sanitized(dt_secs);
        Ok(())
    }

    fn step_sanitized(&mut self, dt_secs: f32) {
        let alpha = compute_smoothing_alpha(dt_secs, self.config.smoothing_secs);
        let min_pitch = self.config.min_pitch;
        let max_pitch = self.config.max_pitch;

        for state in self.emitters.values_mut() {
            let instant = evaluate_instantaneous(&self.config, &self.listener, &state.motion);
            let prev_pitch = if state.modulation.pitch_ratio.is_finite() {
                state.modulation.pitch_ratio.clamp(min_pitch, max_pitch)
            } else {
                1.0_f32.clamp(min_pitch, max_pitch)
            };
            let prev_gain = if state.modulation.gain.is_finite() {
                state.modulation.gain.clamp(0.0, 1.0)
            } else {
                1.0
            };

            let smoothed_pitch = (prev_pitch + (instant.target_pitch_ratio - prev_pitch) * alpha)
                .clamp(min_pitch, max_pitch);
            let smoothed_gain =
                (prev_gain + (instant.target_gain - prev_gain) * alpha).clamp(0.0, 1.0);

            state.modulation = DopplerModulation {
                pitch_ratio: normalize_zero(smoothed_pitch),
                target_pitch_ratio: instant.target_pitch_ratio,
                gain: normalize_zero(smoothed_gain),
                target_gain: instant.target_gain,
                distance: instant.distance,
                radial_velocity_mps: instant.radial_velocity_mps,
                clamped_singularity: instant.clamped_singularity,
            };
        }

        self.step_count = self.step_count.saturating_add(1);
    }

    /// Computes a domain-separated BLAKE3 digest over the full deterministic state
    /// (global config, listener motion, step count, and every emitter's motion and modulation).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DOPPLER_EMITTER_HASH_DOMAIN);

        // Global configuration
        hasher.write_f32(self.config.speed_of_sound_mps);
        hasher.write_f32(self.config.doppler_scale);
        hasher.write_f32(self.config.min_pitch);
        hasher.write_f32(self.config.max_pitch);
        hasher.write_f32(self.config.smoothing_secs);
        hasher.write_f32(self.config.reference_distance);
        hasher.write_f32(self.config.max_distance);
        hasher.write_f32(self.config.rolloff_factor);
        hasher.write_u32(self.config.attenuation_curve.as_u32());

        // Listener motion
        hasher.write_vec3(self.listener.position);
        hasher.write_vec3(self.listener.velocity);

        // Step counter and emitter table (BTreeMap guarantees ascending DopplerEmitterId order)
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.emitters.len() as u64);

        for (&id, state) in &self.emitters {
            hasher.write_u64(id.0);
            hasher.write_vec3(state.motion.position);
            hasher.write_vec3(state.motion.velocity);
            write_opt_u32(
                &mut hasher,
                state
                    .motion
                    .attenuation_curve_override
                    .map(DopplerAttenuationCurve::as_u32),
            );
            write_opt_f32(&mut hasher, state.motion.reference_distance_override);
            write_opt_f32(&mut hasher, state.motion.max_distance_override);
            write_opt_f32(&mut hasher, state.motion.rolloff_override);
            write_opt_f32(&mut hasher, state.motion.doppler_scale_override);

            hasher.write_f32(state.modulation.pitch_ratio);
            hasher.write_f32(state.modulation.target_pitch_ratio);
            hasher.write_f32(state.modulation.gain);
            hasher.write_f32(state.modulation.target_gain);
            hasher.write_f32(state.modulation.distance);
            hasher.write_f32(state.modulation.radial_velocity_mps);
            hasher.write_bool(state.modulation.clamped_singularity);
        }

        hasher.finalize()
    }
}

impl PieParticipant for DopplerEmitterRegistry {
    fn participant_name(&self) -> &'static str {
        "doppler_emitter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DopplerEmitterPieSnapshot {
            config: self.config,
            listener: self.listener,
            emitters: self.emitters.clone(),
            step_count: self.step_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.emitters.clear();
        self.listener = ListenerMotion::default();
        self.step_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.listener = snapshot.listener;
            self.emitters = snapshot.emitters;
            self.step_count = snapshot.step_count;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Evaluates instantaneous (unsmoothed) Doppler pitch shift and distance attenuation
/// for a single listener/emitter pair.
///
/// All inputs are defensively sanitized so zero speed of sound, coincident positions,
/// supersonic singularities, and `NaN`/`Inf` vectors never panic or produce `NaN`.
#[must_use]
pub fn evaluate_doppler_modulation(
    config: &DopplerConfig,
    listener: &ListenerMotion,
    emitter: &EmitterMotion,
) -> DopplerModulation {
    let clean_config = config.sanitized();
    let clean_listener = listener.sanitized();
    let clean_emitter = emitter.sanitized();
    evaluate_instantaneous(&clean_config, &clean_listener, &clean_emitter)
}

/// Evaluates deterministic distance attenuation gain in `[0.0, 1.0]` for the given curve.
#[must_use]
pub fn evaluate_attenuation_curve(
    curve: DopplerAttenuationCurve,
    distance: f32,
    reference_distance: f32,
    max_distance: f32,
    rolloff_factor: f32,
) -> f32 {
    let d = if distance.is_finite() {
        distance.max(0.0)
    } else {
        return 0.0;
    };
    let d_ref_raw = if reference_distance.is_finite() {
        reference_distance.clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
    } else {
        DEFAULT_DOPPLER_REFERENCE_DISTANCE
    };
    let d_max_raw = if max_distance.is_finite() {
        max_distance.clamp(MIN_DOPPLER_DISTANCE, MAX_DOPPLER_DISTANCE)
    } else {
        DEFAULT_DOPPLER_MAX_DISTANCE
    };
    let (d_ref, d_max) = if d_ref_raw <= d_max_raw {
        (d_ref_raw, d_max_raw)
    } else {
        (d_max_raw, d_ref_raw)
    };
    let rolloff = if rolloff_factor.is_finite() {
        rolloff_factor.clamp(0.0, MAX_DOPPLER_ROLLOFF_FACTOR)
    } else {
        DEFAULT_DOPPLER_ROLLOFF_FACTOR
    };

    if d <= d_ref {
        return 1.0;
    }

    let span = d_max - d_ref;
    if span <= COINCIDENT_DISTANCE_EPSILON {
        return match curve {
            DopplerAttenuationCurve::Linear | DopplerAttenuationCurve::SmoothStep => 0.0,
            DopplerAttenuationCurve::InverseClamped => 1.0,
        };
    }

    let gain = match curve {
        DopplerAttenuationCurve::Linear => {
            if d >= d_max {
                0.0
            } else {
                let t = ((d - d_ref) / span).clamp(0.0, 1.0);
                (1.0 - rolloff * t).clamp(0.0, 1.0)
            }
        }
        DopplerAttenuationCurve::InverseClamped => {
            let clamped_d = d.min(d_max);
            let denom = d_ref + rolloff * (clamped_d - d_ref);
            if denom.is_finite() && denom > COINCIDENT_DISTANCE_EPSILON {
                (d_ref / denom).clamp(0.0, 1.0)
            } else {
                1.0
            }
        }
        DopplerAttenuationCurve::SmoothStep => {
            if d >= d_max {
                0.0
            } else {
                let t = ((d - d_ref) / span).clamp(0.0, 1.0);
                let s = t * t * (3.0 - 2.0 * t);
                (1.0 - (rolloff * s).clamp(0.0, 1.0)).clamp(0.0, 1.0)
            }
        }
    };

    if gain.is_finite() {
        normalize_zero(gain.clamp(0.0, 1.0))
    } else {
        0.0
    }
}

fn evaluate_instantaneous(
    config: &DopplerConfig,
    listener: &ListenerMotion,
    emitter: &EmitterMotion,
) -> DopplerModulation {
    let dx = f64::from(emitter.position.x) - f64::from(listener.position.x);
    let dy = f64::from(emitter.position.y) - f64::from(listener.position.y);
    let dz = f64::from(emitter.position.z) - f64::from(listener.position.z);
    let dist_sq = dx * dx + dy * dy + dz * dz;
    let dist_f64 = if dist_sq.is_finite() && dist_sq > 0.0 {
        dist_sq.sqrt()
    } else {
        0.0
    };
    let distance = if dist_f64.is_finite() {
        normalize_zero((dist_f64 as f32).max(0.0))
    } else {
        0.0
    };

    let curve = emitter
        .attenuation_curve_override
        .unwrap_or(config.attenuation_curve);
    let d_ref = emitter
        .reference_distance_override
        .unwrap_or(config.reference_distance);
    let d_max = emitter.max_distance_override.unwrap_or(config.max_distance);
    let rolloff = emitter.rolloff_override.unwrap_or(config.rolloff_factor);
    let gain = evaluate_attenuation_curve(curve, distance, d_ref, d_max, rolloff);

    let default_pitch = 1.0_f32.clamp(config.min_pitch, config.max_pitch);
    let doppler_scale = emitter
        .doppler_scale_override
        .unwrap_or(config.doppler_scale);

    if dist_f64 <= f64::from(COINCIDENT_DISTANCE_EPSILON) || !dist_f64.is_finite() {
        return DopplerModulation {
            pitch_ratio: normalize_zero(default_pitch),
            target_pitch_ratio: normalize_zero(default_pitch),
            gain,
            target_gain: gain,
            distance: 0.0,
            radial_velocity_mps: 0.0,
            clamped_singularity: false,
        };
    }

    // Unit vector pointing from listener toward emitter.
    let inv_dist = 1.0 / dist_f64;
    let ux = dx * inv_dist;
    let uy = dy * inv_dist;
    let uz = dz * inv_dist;

    // Velocity projections along listener -> emitter axis:
    //   v_l > 0 => listener approaching emitter
    //   v_s > 0 => emitter receding from listener
    let v_l = f64::from(listener.velocity.x) * ux
        + f64::from(listener.velocity.y) * uy
        + f64::from(listener.velocity.z) * uz;
    let v_s = f64::from(emitter.velocity.x) * ux
        + f64::from(emitter.velocity.y) * uy
        + f64::from(emitter.velocity.z) * uz;
    let radial_rel = v_s - v_l;
    let radial_velocity_mps = if radial_rel.is_finite() {
        normalize_zero(radial_rel as f32)
    } else {
        0.0
    };

    if doppler_scale <= 0.0 {
        return DopplerModulation {
            pitch_ratio: normalize_zero(default_pitch),
            target_pitch_ratio: normalize_zero(default_pitch),
            gain,
            target_gain: gain,
            distance,
            radial_velocity_mps,
            clamped_singularity: false,
        };
    }

    let c = f64::from(config.speed_of_sound_mps);
    let scale = f64::from(doppler_scale);
    let singularity_floor = c * f64::from(DOPPLER_SINGULARITY_EPSILON);

    let num = c + scale * v_l;
    let den = c + scale * v_s;

    let (target_pitch, clamped_singularity) = if !num.is_finite()
        || !den.is_finite()
        || (den <= singularity_floor && num <= singularity_floor)
    {
        (default_pitch, true)
    } else if den <= singularity_floor {
        // Emitter approaching at or above speed of sound: clamp to upper pitch bound.
        (config.max_pitch, true)
    } else if num <= singularity_floor {
        // Listener receding at or above speed of sound: clamp to lower pitch bound.
        (config.min_pitch, true)
    } else {
        let ratio = num / den;
        if ratio.is_finite() {
            (
                (ratio as f32).clamp(config.min_pitch, config.max_pitch),
                false,
            )
        } else {
            (default_pitch, true)
        }
    };

    let target_pitch_ratio = normalize_zero(target_pitch);
    DopplerModulation {
        pitch_ratio: target_pitch_ratio,
        target_pitch_ratio,
        gain,
        target_gain: gain,
        distance,
        radial_velocity_mps,
        clamped_singularity,
    }
}

#[must_use]
fn compute_smoothing_alpha(dt_secs: f32, smoothing_secs: f32) -> f32 {
    if smoothing_secs <= 0.0 {
        return 1.0;
    }
    if dt_secs <= 0.0 {
        return 0.0;
    }
    let ratio = f64::from(dt_secs) / f64::from(smoothing_secs);
    let alpha = 1.0 - (-ratio).exp();
    if alpha.is_finite() {
        (alpha as f32).clamp(0.0, 1.0)
    } else {
        1.0
    }
}

#[inline]
fn vec3_is_finite(v: Vec3) -> bool {
    v.x.is_finite() && v.y.is_finite() && v.z.is_finite()
}

#[inline]
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() {
            normalize_zero(v.x)
        } else {
            0.0
        },
        if v.y.is_finite() {
            normalize_zero(v.y)
        } else {
            0.0
        },
        if v.z.is_finite() {
            normalize_zero(v.z)
        } else {
            0.0
        },
    )
}

#[inline]
fn normalize_zero(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u32(v);
        }
        None => hasher.write_bool(false),
    }
}

#[inline]
fn write_opt_f32(hasher: &mut Blake3Hasher, value: Option<f32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_f32(v);
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approaching_shifts_pitch_up_and_receding_shifts_pitch_down() {
        let config = DopplerConfig::default();
        let listener = ListenerMotion::new(Vec3::ZERO, Vec3::ZERO);

        // Emitter at +X moving toward origin (-X) => approaching => pitch > 1.0
        let approaching = EmitterMotion::new(Vec3::new(10.0, 0.0, 0.0), Vec3::new(-34.3, 0.0, 0.0));
        let mod_up = evaluate_doppler_modulation(&config, &listener, &approaching);
        assert!(mod_up.pitch_ratio > 1.0);
        assert!((mod_up.pitch_ratio - (343.0 / (343.0 - 34.3))).abs() < 1e-5);
        assert!(mod_up.radial_velocity_mps < 0.0);
        assert!(!mod_up.clamped_singularity);

        // Emitter at +X moving away (+X) => receding => pitch < 1.0
        let receding = EmitterMotion::new(Vec3::new(10.0, 0.0, 0.0), Vec3::new(34.3, 0.0, 0.0));
        let mod_down = evaluate_doppler_modulation(&config, &listener, &receding);
        assert!(mod_down.pitch_ratio < 1.0);
        assert!((mod_down.pitch_ratio - (343.0 / (343.0 + 34.3))).abs() < 1e-5);
        assert!(mod_down.radial_velocity_mps > 0.0);
        assert!(!mod_down.clamped_singularity);
    }

    #[test]
    fn edge_cases_zero_speed_coincident_supersonic_and_nan_never_panic() {
        let bad_config = DopplerConfig {
            speed_of_sound_mps: 0.0,
            doppler_scale: f32::NAN,
            min_pitch: 2.0,
            max_pitch: 0.5,
            smoothing_secs: -1.0,
            reference_distance: f32::INFINITY,
            max_distance: -5.0,
            rolloff_factor: f32::NEG_INFINITY,
            attenuation_curve: DopplerAttenuationCurve::Linear,
        };
        assert!(bad_config.validate().is_err());

        let mut reg = DopplerEmitterRegistry::new(bad_config);
        reg.set_listener(ListenerMotion::new(
            Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            Vec3::new(f32::NAN, 0.0, 0.0),
        ));

        let id_coincident = DopplerEmitterId::new(1);
        let m_coincident = reg.register_emitter(
            id_coincident,
            EmitterMotion::new(Vec3::ZERO, Vec3::new(100.0, 0.0, 0.0)),
        );
        assert_eq!(m_coincident.distance, 0.0);
        assert_eq!(m_coincident.gain, 1.0);
        assert!(m_coincident.pitch_ratio.is_finite());

        let id_supersonic = DopplerEmitterId::new(2);
        let m_supersonic = reg.register_emitter(
            id_supersonic,
            EmitterMotion::new(Vec3::new(20.0, 0.0, 0.0), Vec3::new(-1000.0, 0.0, 0.0)),
        );
        assert!(m_supersonic.clamped_singularity);
        assert_eq!(m_supersonic.pitch_ratio, reg.config().max_pitch);
        assert!(m_supersonic.pitch_ratio.is_finite());

        // Negative and NaN dt are rejected by try_step and ignored by step.
        assert_eq!(
            reg.try_step(-0.016),
            Err(DopplerEmitterError::InvalidDeltaTime)
        );
        assert_eq!(
            reg.try_step(f32::NAN),
            Err(DopplerEmitterError::InvalidDeltaTime)
        );
        let before = reg.state_hash();
        reg.step(-0.016);
        reg.step(f32::INFINITY);
        assert_eq!(reg.state_hash(), before);
    }

    #[test]
    fn pie_snapshot_reset_and_restore_zero_residue() {
        let mut reg = DopplerEmitterRegistry::default();
        let baseline_hash = reg.state_hash();

        reg.capture_pie_snapshot();
        assert_eq!(reg.state_hash(), baseline_hash);

        reg.set_listener(ListenerMotion::new(
            Vec3::new(1.0, 2.0, 3.0),
            Vec3::new(4.0, 0.0, 0.0),
        ));
        reg.register_emitter(
            DopplerEmitterId::new(42),
            EmitterMotion::new(Vec3::new(10.0, 2.0, 3.0), Vec3::new(-20.0, 0.0, 0.0)),
        );
        reg.step(1.0 / 60.0);
        assert_ne!(reg.state_hash(), baseline_hash);

        reg.reset_pie_state();
        assert_eq!(reg.emitter_count(), 0);
        assert_eq!(reg.listener(), ListenerMotion::default());
        assert_eq!(reg.step_count(), 0);
        assert_eq!(reg.state_hash(), baseline_hash);

        // Mutate again then restore from captured snapshot.
        reg.capture_pie_snapshot();
        reg.register_emitter(
            DopplerEmitterId::new(99),
            EmitterMotion::new(Vec3::new(5.0, 0.0, 0.0), Vec3::new(-50.0, 0.0, 0.0)),
        );
        reg.step(1.0 / 60.0);
        assert_ne!(reg.state_hash(), baseline_hash);

        reg.restore_pie_snapshot();
        assert_eq!(reg.state_hash(), baseline_hash);
    }
}
