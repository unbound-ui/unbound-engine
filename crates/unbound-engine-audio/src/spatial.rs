use unbound_engine_core::Vec3;

use crate::command::{AttenuationCurve, SpatialAudioParams};

pub const DEFAULT_SPEED_OF_SOUND_MPS: f32 = 343.0;

pub const MIN_SPEED_OF_SOUND_MPS: f32 = 1.0;

pub const MAX_SPEED_OF_SOUND_MPS: f32 = 10_000.0;

pub const DEFAULT_DOPPLER_FACTOR: f32 = 1.0;

pub const MAX_DOPPLER_FACTOR: f32 = 10.0;

pub const DEFAULT_MIN_DOPPLER_PITCH: f32 = 0.25;

pub const DEFAULT_MAX_DOPPLER_PITCH: f32 = 4.0;

pub const MIN_ALLOWED_DOPPLER_PITCH: f32 = 0.125;

pub const MAX_ALLOWED_DOPPLER_PITCH: f32 = 8.0;

pub const DEFAULT_ATTENUATION_ROLLOFF: f32 = 1.0;

pub const MIN_ATTENUATION_ROLLOFF: f32 = 0.1;

pub const MAX_ATTENUATION_ROLLOFF: f32 = 16.0;

const DOPPLER_SINGULARITY_EPSILON: f64 = 1e-4;

const MIN_DOPPLER_DISTANCE_M: f64 = 1e-6;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerConfig {
    pub enabled: bool,
    pub speed_of_sound_mps: f32,
    pub doppler_factor: f32,
    pub min_pitch: f32,
    pub max_pitch: f32,
}

impl Default for DopplerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: DEFAULT_DOPPLER_FACTOR,
            min_pitch: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }
}

impl DopplerConfig {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: 0.0,
            min_pitch: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.speed_of_sound_mps.is_finite()
            || !(MIN_SPEED_OF_SOUND_MPS..=MAX_SPEED_OF_SOUND_MPS).contains(&self.speed_of_sound_mps)
            || !self.doppler_factor.is_finite()
            || !(0.0..=MAX_DOPPLER_FACTOR).contains(&self.doppler_factor)
            || !self.min_pitch.is_finite()
            || !(MIN_ALLOWED_DOPPLER_PITCH..=1.0).contains(&self.min_pitch)
            || !self.max_pitch.is_finite()
            || !(1.0..=MAX_ALLOWED_DOPPLER_PITCH).contains(&self.max_pitch)
            || self.min_pitch > self.max_pitch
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

        let doppler_factor = if self.doppler_factor.is_nan() {
            DEFAULT_DOPPLER_FACTOR
        } else if self.doppler_factor == f32::INFINITY {
            MAX_DOPPLER_FACTOR
        } else if self.doppler_factor == f32::NEG_INFINITY || self.doppler_factor < 0.0 {
            0.0
        } else {
            self.doppler_factor.clamp(0.0, MAX_DOPPLER_FACTOR)
        };

        let min_pitch = if self.min_pitch.is_finite() && self.min_pitch > 0.0 {
            self.min_pitch.clamp(MIN_ALLOWED_DOPPLER_PITCH, 1.0)
        } else {
            DEFAULT_MIN_DOPPLER_PITCH
        };

        let max_pitch = if self.max_pitch.is_finite() && self.max_pitch > 0.0 {
            self.max_pitch
                .clamp(min_pitch.max(1.0), MAX_ALLOWED_DOPPLER_PITCH)
        } else {
            DEFAULT_MAX_DOPPLER_PITCH.max(min_pitch)
        };

        Self {
            enabled: self.enabled,
            speed_of_sound_mps,
            doppler_factor,
            min_pitch,
            max_pitch,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerEvaluation {
    pub pitch_scale: f32,
    pub source_radial_speed_mps: f32,
    pub listener_radial_speed_mps: f32,
    pub singularity_clamped: bool,
    pub sanitized: bool,
}

impl DopplerEvaluation {
    #[must_use]
    pub const fn neutral(sanitized: bool) -> Self {
        Self {
            pitch_scale: 1.0,
            source_radial_speed_mps: 0.0,
            listener_radial_speed_mps: 0.0,
            singularity_clamped: false,
            sanitized,
        }
    }
}

#[must_use]
pub fn compute_doppler_pitch(
    source_pos: Vec3,
    source_vel: Vec3,
    listener_pos: Vec3,
    listener_vel: Vec3,
    config: DopplerConfig,
) -> DopplerEvaluation {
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
        return DopplerEvaluation::neutral(sanitized);
    }

    if !source_pos.is_finite() || !listener_pos.is_finite() {
        return DopplerEvaluation::neutral(true);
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
    if !dist_sq.is_finite() || dist_sq <= MIN_DOPPLER_DISTANCE_M * MIN_DOPPLER_DISTANCE_M {
        if !dist_sq.is_finite() {
            sanitized = true;
        }
        return DopplerEvaluation::neutral(sanitized);
    }

    let dist = dist_sq.sqrt();
    let ux = dx / dist;
    let uy = dy / dist;
    let uz = dz / dist;

    let v_source = f64::from(clean_source_vel.x) * ux
        + f64::from(clean_source_vel.y) * uy
        + f64::from(clean_source_vel.z) * uz;
    let v_listener = f64::from(clean_listener_vel.x) * ux
        + f64::from(clean_listener_vel.y) * uy
        + f64::from(clean_listener_vel.z) * uz;

    if !v_source.is_finite() || !v_listener.is_finite() {
        return DopplerEvaluation::neutral(true);
    }

    let c = f64::from(clean_cfg.speed_of_sound_mps);
    let k = f64::from(clean_cfg.doppler_factor);
    let min_term = c * DOPPLER_SINGULARITY_EPSILON;

    let num = c + k * v_listener;
    let den = c + k * v_source;

    let min_pitch = f64::from(clean_cfg.min_pitch);
    let max_pitch = f64::from(clean_cfg.max_pitch);

    let (clamped_ratio, singularity_clamped) = if den <= min_term && num <= min_term {
        let approach = v_listener - v_source;
        let bound = if approach > 0.0 {
            max_pitch
        } else if approach < 0.0 {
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
            let bound = if v_listener >= v_source {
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

    let pitch_scale = (clamped_ratio as f32).clamp(clean_cfg.min_pitch, clean_cfg.max_pitch);
    let source_radial_speed_mps = if (v_source as f32).is_finite() {
        v_source as f32
    } else {
        0.0
    };
    let listener_radial_speed_mps = if (v_listener as f32).is_finite() {
        v_listener as f32
    } else {
        0.0
    };

    DopplerEvaluation {
        pitch_scale: if pitch_scale.is_finite() {
            pitch_scale
        } else {
            1.0
        },
        source_radial_speed_mps,
        listener_radial_speed_mps,
        singularity_clamped,
        sanitized,
    }
}

#[must_use]
pub fn sanitize_attenuation_rolloff(rolloff: f32) -> f32 {
    if rolloff.is_finite() && rolloff > 0.0 {
        rolloff.clamp(MIN_ATTENUATION_ROLLOFF, MAX_ATTENUATION_ROLLOFF)
    } else {
        DEFAULT_ATTENUATION_ROLLOFF
    }
}

#[must_use]
pub fn evaluate_distance_attenuation(
    distance: f32,
    min_distance: f32,
    max_distance: f32,
    curve: AttenuationCurve,
    rolloff: f32,
) -> f32 {
    curve.compute_gain_with_rolloff(distance, min_distance, max_distance, rolloff)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialAttenuationProfile {
    pub min_distance: f32,
    pub max_distance: f32,
    pub curve: AttenuationCurve,
    pub rolloff: f32,
}

impl SpatialAttenuationProfile {
    #[must_use]
    pub const fn new(
        min_distance: f32,
        max_distance: f32,
        curve: AttenuationCurve,
        rolloff: f32,
    ) -> Self {
        Self {
            min_distance,
            max_distance,
            curve,
            rolloff,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.min_distance.is_finite()
            || !self.max_distance.is_finite()
            || self.min_distance < 0.0
            || self.max_distance <= 0.0
            || self.min_distance >= self.max_distance
            || !self.rolloff.is_finite()
            || !(MIN_ATTENUATION_ROLLOFF..=MAX_ATTENUATION_ROLLOFF).contains(&self.rolloff)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_distance = if self.max_distance.is_finite() && self.max_distance > 0.0 {
            self.max_distance
        } else {
            25.0
        };
        let min_distance = if self.min_distance.is_finite()
            && self.min_distance >= 0.0
            && self.min_distance < max_distance
        {
            self.min_distance
        } else {
            0.0
        };
        Self {
            min_distance,
            max_distance,
            curve: self.curve,
            rolloff: sanitize_attenuation_rolloff(self.rolloff),
        }
    }

    #[must_use]
    pub fn evaluate_gain(&self, distance: f32) -> f32 {
        let clean = self.sanitized();
        clean.curve.compute_gain_with_rolloff(
            distance,
            clean.min_distance,
            clean.max_distance,
            clean.rolloff,
        )
    }

    #[must_use]
    pub fn to_spatial_params(&self, position: Vec3) -> SpatialAudioParams {
        let clean = self.sanitized();
        SpatialAudioParams::new(
            position,
            clean.min_distance,
            clean.max_distance,
            clean.curve,
        )
        .with_rolloff(clean.rolloff)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpatialAttenuationPreset {
    LinearClose,
    LinearMedium,
    LogarithmicVoice,
    LogarithmicAmbience,
    InverseCombatSfx,
    ExplosionFar,
    CustomRolloff {
        curve: AttenuationCurve,
        min_distance: f32,
        max_distance: f32,
        rolloff: f32,
    },
}

impl SpatialAttenuationPreset {
    #[must_use]
    pub fn profile(self) -> SpatialAttenuationProfile {
        match self {
            Self::LinearClose => {
                SpatialAttenuationProfile::new(1.0, 12.0, AttenuationCurve::Linear, 1.0)
            }
            Self::LinearMedium => {
                SpatialAttenuationProfile::new(2.0, 30.0, AttenuationCurve::Linear, 1.0)
            }
            Self::LogarithmicVoice => {
                SpatialAttenuationProfile::new(1.5, 25.0, AttenuationCurve::LogarithmicCutoff, 1.0)
            }
            Self::LogarithmicAmbience => {
                SpatialAttenuationProfile::new(4.0, 60.0, AttenuationCurve::LogarithmicCutoff, 1.0)
            }
            Self::InverseCombatSfx => {
                SpatialAttenuationProfile::new(2.0, 45.0, AttenuationCurve::InverseClamped, 1.25)
            }
            Self::ExplosionFar => {
                SpatialAttenuationProfile::new(6.0, 120.0, AttenuationCurve::Exponential, 0.75)
            }
            Self::CustomRolloff {
                curve,
                min_distance,
                max_distance,
                rolloff,
            } => SpatialAttenuationProfile::new(min_distance, max_distance, curve, rolloff)
                .sanitized(),
        }
    }

    #[must_use]
    pub fn evaluate_gain(self, distance: f32) -> f32 {
        self.profile().evaluate_gain(distance)
    }

    #[must_use]
    pub fn to_spatial_params(self, position: Vec3) -> SpatialAudioParams {
        self.profile().to_spatial_params(position)
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec3;

    use crate::command::AttenuationCurve;

    use super::{DopplerConfig, compute_doppler_pitch, evaluate_distance_attenuation};

    #[test]
    fn attenuation_curves_linear_logarithmic_and_inverse_square_guard_boundaries() {
        let curves = [
            AttenuationCurve::Linear,
            AttenuationCurve::Logarithmic,
            AttenuationCurve::InverseSquare,
        ];
        for curve in curves {
            assert_eq!(
                evaluate_distance_attenuation(0.0, 1.0, 20.0, curve, 1.0),
                1.0
            );
            assert_eq!(
                evaluate_distance_attenuation(-5.0, 1.0, 20.0, curve, 1.0),
                1.0
            );
            assert_eq!(
                evaluate_distance_attenuation(20.0, 1.0, 20.0, curve, 1.0),
                0.0
            );
            assert_eq!(
                evaluate_distance_attenuation(1e30, 1.0, 20.0, curve, 1.0),
                0.0
            );
            assert_eq!(
                evaluate_distance_attenuation(f32::NAN, 1.0, 20.0, curve, 1.0),
                0.0
            );
            assert_eq!(
                evaluate_distance_attenuation(5.0, f32::NAN, 20.0, curve, 1.0),
                0.0
            );
            assert_eq!(
                evaluate_distance_attenuation(5.0, 1.0, f32::INFINITY, curve, 1.0),
                0.0
            );
            let mid = evaluate_distance_attenuation(5.0, 1.0, 20.0, curve, f32::NAN);
            assert!(mid.is_finite() && (0.0..=1.0).contains(&mid));
        }

        let inv_sq_mid =
            evaluate_distance_attenuation(3.0, 1.0, 50.0, AttenuationCurve::InverseSquare, 1.0);
        let inv_dist_mid =
            evaluate_distance_attenuation(3.0, 1.0, 50.0, AttenuationCurve::InverseClamped, 1.0);
        assert!(inv_sq_mid < inv_dist_mid);
        assert!((inv_sq_mid - inv_dist_mid * inv_dist_mid).abs() < 1e-6);
    }

    #[test]
    fn doppler_guards_zero_distance_extreme_distance_and_nan_inputs() {
        let cfg = DopplerConfig::default();
        let zero = compute_doppler_pitch(
            Vec3::new(2.0, 3.0, 4.0),
            Vec3::new(10.0, 0.0, 0.0),
            Vec3::new(2.0, 3.0, 4.0),
            Vec3::ZERO,
            cfg,
        );
        assert_eq!(zero.pitch_scale, 1.0);
        assert!(zero.pitch_scale.is_finite());

        let nan_pos = compute_doppler_pitch(
            Vec3::new(f32::NAN, 0.0, 0.0),
            Vec3::new(10.0, 0.0, 0.0),
            Vec3::ZERO,
            Vec3::ZERO,
            cfg,
        );
        assert_eq!(nan_pos.pitch_scale, 1.0);
        assert!(nan_pos.sanitized);

        let far = compute_doppler_pitch(
            Vec3::new(1e30, 0.0, 0.0),
            Vec3::new(-50.0, 0.0, 0.0),
            Vec3::ZERO,
            Vec3::ZERO,
            cfg,
        );
        assert!(far.pitch_scale.is_finite());
        assert!((cfg.min_pitch..=cfg.max_pitch).contains(&far.pitch_scale));
    }
}
