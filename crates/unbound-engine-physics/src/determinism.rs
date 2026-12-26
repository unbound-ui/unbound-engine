use glam::{Quat, Vec3};
use rapier3d::na::{ComplexField, RealField};
use std::fmt;

#[cfg(all(feature = "enhanced-determinism", feature = "simd8"))]
compile_error!(
    "unbound-engine-physics: `enhanced-determinism` and `simd8` cannot be enabled simultaneously"
);

#[cfg(all(feature = "enhanced-determinism", rapier_simd8_enabled))]
compile_error!(
    "unbound-engine-physics: workspace `rapier3d` enables `simd8` alongside `enhanced-determinism`"
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeterminismGuardError {
    ConflictingSimd8AndDeterminism,
    MissingEnhancedDeterminism,
}

impl fmt::Display for DeterminismGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingSimd8AndDeterminism => write!(
                f,
                "rapier3d features `enhanced-determinism` and `simd8` must not be enabled together"
            ),
            Self::MissingEnhancedDeterminism => {
                write!(f, "rapier3d feature `enhanced-determinism` must be enabled")
            }
        }
    }
}

impl std::error::Error for DeterminismGuardError {}

#[must_use]
pub const fn is_enhanced_determinism_enabled() -> bool {
    cfg!(feature = "enhanced-determinism")
}

pub fn verify_feature_combination(features: &[&str]) -> Result<(), DeterminismGuardError> {
    let has_determinism = features.contains(&"enhanced-determinism");
    let has_simd8 = features.contains(&"simd8");

    if has_determinism && has_simd8 {
        return Err(DeterminismGuardError::ConflictingSimd8AndDeterminism);
    }
    if !has_determinism {
        return Err(DeterminismGuardError::MissingEnhancedDeterminism);
    }
    Ok(())
}

#[must_use]
pub fn det_sin(radians: f32) -> f32 {
    ComplexField::sin(radians)
}

#[must_use]
pub fn det_cos(radians: f32) -> f32 {
    ComplexField::cos(radians)
}

#[must_use]
pub fn det_sqrt(value: f32) -> f32 {
    if value <= 0.0 {
        0.0
    } else {
        ComplexField::sqrt(value)
    }
}

#[must_use]
pub fn det_acos(value: f32) -> f32 {
    ComplexField::acos(value.clamp(-1.0, 1.0))
}

#[must_use]
pub fn det_atan2(y: f32, x: f32) -> f32 {
    RealField::atan2(y, x)
}

#[must_use]
pub fn det_quat_from_axis_angle(axis: Vec3, radians: f32) -> Quat {
    let len_sq = axis.length_squared();
    if len_sq <= 1.0e-12 {
        return Quat::IDENTITY;
    }
    let inv_len = 1.0 / det_sqrt(len_sq);
    let unit_axis = axis * inv_len;
    let half = radians * 0.5;
    let s = det_sin(half);
    let c = det_cos(half);
    Quat::from_xyzw(unit_axis.x * s, unit_axis.y * s, unit_axis.z * s, c)
}

#[must_use]
pub fn det_extract_twist_angle(rot: Quat, up: Vec3) -> f32 {
    let axis = Vec3::new(rot.x, rot.y, rot.z);
    let proj_len = axis.dot(up);
    let w = rot.w;
    let twist_norm_sq = proj_len * proj_len + w * w;
    if twist_norm_sq <= 1.0e-12 {
        return 0.0;
    }
    let (sin_half, cos_half) = if w < 0.0 {
        (-proj_len, -w)
    } else {
        (proj_len, w)
    };
    2.0 * det_atan2(sin_half, cos_half)
}
