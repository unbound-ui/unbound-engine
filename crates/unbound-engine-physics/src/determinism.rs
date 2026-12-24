//! 物理子系统确定性护栏与跨平台确定性数学封装。
//!
//! 严禁同时开启 `enhanced-determinism` 与 `simd8`，并通过 `rapier3d::na::ComplexField`
//! 与 `RealField` 执行三角函数与平方根运算，避免不同平台 libm 实现差异破坏逐字节确定性。

use glam::{Quat, Vec3};
use rapier3d::na::{ComplexField, RealField};
use std::fmt;

// 编译期静态断言：严禁同时开启 enhanced-determinism 与 simd8。
#[cfg(all(feature = "enhanced-determinism", feature = "simd8"))]
compile_error!(
    "unbound-engine-physics: `enhanced-determinism` and `simd8` cannot be enabled simultaneously"
);

// 编译期静态断言：若工作区根 Cargo.toml 为 rapier3d 开启了 simd8，直接阻断编译。
#[cfg(all(feature = "enhanced-determinism", rapier_simd8_enabled))]
compile_error!(
    "unbound-engine-physics: workspace `rapier3d` enables `simd8` alongside `enhanced-determinism`"
);

/// 确定性特性护栏校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeterminismGuardError {
    /// 同时启用了互斥的 `enhanced-determinism` 与 `simd8`。
    ConflictingSimd8AndDeterminism,
    /// 未启用必选的 `enhanced-determinism` 特性。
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

/// 返回当前构建是否开启了 `enhanced-determinism` 特性。
#[must_use]
pub const fn is_enhanced_determinism_enabled() -> bool {
    cfg!(feature = "enhanced-determinism")
}

/// 校验给定的 `rapier3d` 特性集合是否满足确定性红线。
///
/// 规则：必须包含 `enhanced-determinism`，且严禁同时包含 `simd8`。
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

/// 跨平台确定性正弦计算（基于 `rapier3d::na::ComplexField` / `libm`）。
#[must_use]
pub fn det_sin(radians: f32) -> f32 {
    ComplexField::sin(radians)
}

/// 跨平台确定性余弦计算（基于 `rapier3d::na::ComplexField` / `libm`）。
#[must_use]
pub fn det_cos(radians: f32) -> f32 {
    ComplexField::cos(radians)
}

/// 跨平台确定性平方根计算（基于 `rapier3d::na::ComplexField` / `libm`）。
#[must_use]
pub fn det_sqrt(value: f32) -> f32 {
    if value <= 0.0 {
        0.0
    } else {
        ComplexField::sqrt(value)
    }
}

/// 跨平台确定性反余弦计算（输入自动钳制到 `[-1.0, 1.0]`）。
#[must_use]
pub fn det_acos(value: f32) -> f32 {
    ComplexField::acos(value.clamp(-1.0, 1.0))
}

/// 跨平台确定性双参数反正切计算（基于 `rapier3d::na::RealField` / `libm`）。
#[must_use]
pub fn det_atan2(y: f32, x: f32) -> f32 {
    RealField::atan2(y, x)
}

/// 跨平台确定性轴角转四元数。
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

/// 从旋转四元数中提取绕指定单位轴 `up` 的有符号扭转/偏航角增量（弧度，范围 `[-PI, PI]`）。
///
/// 采用 Swing-Twist 分解并规避对跖四元数符号翻转，全程仅使用确定性数学原语。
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
