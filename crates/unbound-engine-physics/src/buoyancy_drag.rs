use crate::determinism::det_sqrt;
use glam::{Quat, Vec3};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use unbound_engine_core::{Blake3Hasher, Entity, PieParticipant, hash_to_hex};

/// Fixed-point quantization scale for force/torque telemetry (SSOT).
pub const FORCE_QUANTIZATION_SCALE: f64 = 1_000_000.0;
/// Fixed-point quantization scale for submersion ratios (SSOT).
pub const RATIO_QUANTIZATION_SCALE: f64 = 1_000_000.0;
/// Default vertical gravitational acceleration in m/s^2 (SSOT).
pub const DEFAULT_GRAVITY_Y: f32 = -9.81;
/// Default fresh-water fluid density in kg/m^3 (SSOT).
pub const DEFAULT_WATER_DENSITY: f32 = 1_000.0;
/// Default sea-level air density in kg/m^3 (SSOT).
pub const DEFAULT_AIR_DENSITY: f32 = 1.225;
/// Maximum clamped fluid density in kg/m^3 (SSOT).
pub const MAX_FLUID_DENSITY: f32 = 100_000.0;
/// Maximum clamped linear/quadratic drag and angular damping coefficient (SSOT).
pub const MAX_DAMPING_COEFF: f32 = 10_000.0;
/// Maximum clamped buoyancy scale multiplier (SSOT).
pub const MAX_BUOYANCY_SCALE: f32 = 1_000.0;
/// Maximum clamped wind field strength in Newtons (SSOT).
pub const MAX_WIND_STRENGTH: f32 = 1.0e6;
/// Maximum clamped rigid body linear speed in m/s (SSOT).
pub const MAX_BODY_SPEED: f32 = 10_000.0;
/// Maximum clamped rigid body angular speed in rad/s (SSOT).
pub const MAX_ANGULAR_SPEED: f32 = 1_000.0;
/// Maximum clamped rigid body displaced volume in m^3 (SSOT).
pub const MAX_BODY_VOLUME: f32 = 1.0e6;
/// Maximum clamped rigid body cross-sectional area in m^2 (SSOT).
pub const MAX_CROSS_SECTIONAL_AREA: f32 = 1.0e5;
/// Default maximum clamped net force magnitude in Newtons (SSOT).
pub const MAX_NET_FORCE: f32 = 1.0e7;
/// Default maximum clamped net torque magnitude in N*m (SSOT).
pub const MAX_NET_TORQUE: f32 = 1.0e7;
/// Default submersion ratio threshold for entering fluid (SSOT).
pub const MIN_SUBMERSION_ENTER_THRESHOLD: f32 = 1.0e-4;
/// Default submersion ratio threshold for full submersion (SSOT).
pub const DEFAULT_FULL_SUBMERSION_THRESHOLD: f32 = 0.999;

const SOLVER_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-buoyancy-drag:solver-state:v1";
const STEP_OUTPUT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-physics:e1-buoyancy-drag:step-output:v1";
const CUMULATIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-buoyancy-drag:cumulative-stream:v1";

const DIRECTION_EPSILON_SQ: f32 = 1.0e-12;
const QUAT_EPSILON_SQ: f32 = 1.0e-12;
const MAX_FINITE_COORD: f32 = 1.0e6;
const MAX_FINITE_EXTENT: f32 = 1.0e5;
const MIN_REFERENCE_DISTANCE: f32 = 1.0e-3;
const OCTANT_SIGNS: [(f32, f32, f32); 8] = [
    (-0.5, -0.5, -0.5),
    (0.5, -0.5, -0.5),
    (-0.5, 0.5, -0.5),
    (0.5, 0.5, -0.5),
    (-0.5, -0.5, 0.5),
    (0.5, -0.5, 0.5),
    (-0.5, 0.5, 0.5),
    (0.5, 0.5, 0.5),
];

#[must_use]
fn canonical_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[must_use]
fn sanitize_f32_clamped(value: f32, min: f32, max: f32, fallback: f32) -> (f32, bool) {
    if !value.is_finite() {
        return (canonical_zero_f32(fallback.clamp(min, max)), true);
    }
    if value < min {
        (canonical_zero_f32(min), true)
    } else if value > max {
        (canonical_zero_f32(max), true)
    } else {
        (canonical_zero_f32(value), false)
    }
}

#[must_use]
fn sanitize_vec3_clamped(value: Vec3, max_abs_component: f32) -> (Vec3, bool) {
    let (x, sx) = sanitize_f32_clamped(value.x, -max_abs_component, max_abs_component, 0.0);
    let (y, sy) = sanitize_f32_clamped(value.y, -max_abs_component, max_abs_component, 0.0);
    let (z, sz) = sanitize_f32_clamped(value.z, -max_abs_component, max_abs_component, 0.0);
    (Vec3::new(x, y, z), sx || sy || sz)
}

#[must_use]
fn sanitize_vec3_non_negative(value: Vec3, max_component: f32) -> (Vec3, bool) {
    let (x, sx) = sanitize_f32_clamped(value.x, 0.0, max_component, 0.0);
    let (y, sy) = sanitize_f32_clamped(value.y, 0.0, max_component, 0.0);
    let (z, sz) = sanitize_f32_clamped(value.z, 0.0, max_component, 0.0);
    (Vec3::new(x, y, z), sx || sy || sz)
}

#[must_use]
fn clamp_vec3_magnitude(value: Vec3, max_magnitude: f32) -> (Vec3, bool) {
    let (clean, mut sanitized) = sanitize_vec3_clamped(value, max_magnitude.max(1.0));
    let len_sq = clean.length_squared();
    if !len_sq.is_finite() {
        return (Vec3::ZERO, true);
    }
    let max_mag = max_magnitude.max(0.0);
    if len_sq > max_mag * max_mag {
        let len = det_sqrt(len_sq);
        if len > 0.0 && len.is_finite() {
            let scaled = clean * (max_mag / len);
            sanitized = true;
            return (
                Vec3::new(
                    canonical_zero_f32(scaled.x),
                    canonical_zero_f32(scaled.y),
                    canonical_zero_f32(scaled.z),
                ),
                sanitized,
            );
        }
        return (Vec3::ZERO, true);
    }
    (clean, sanitized)
}

#[must_use]
fn sanitize_unit_vec3(value: Vec3) -> (Vec3, bool) {
    let (clean, had_non_finite) = sanitize_vec3_clamped(value, MAX_FINITE_COORD);
    let len_sq = clean.length_squared();
    if !len_sq.is_finite() || len_sq <= DIRECTION_EPSILON_SQ {
        return (Vec3::ZERO, true);
    }
    let len = det_sqrt(len_sq);
    if len <= 0.0 || !len.is_finite() {
        return (Vec3::ZERO, true);
    }
    let unit = clean / len;
    if !unit.is_finite() {
        return (Vec3::ZERO, true);
    }
    (
        Vec3::new(
            canonical_zero_f32(unit.x),
            canonical_zero_f32(unit.y),
            canonical_zero_f32(unit.z),
        ),
        had_non_finite,
    )
}

#[must_use]
fn sanitize_quat(q: Quat) -> (Quat, bool) {
    if !q.x.is_finite() || !q.y.is_finite() || !q.z.is_finite() || !q.w.is_finite() {
        return (Quat::IDENTITY, true);
    }
    let len_sq = q.length_squared();
    if !len_sq.is_finite() || len_sq <= QUAT_EPSILON_SQ {
        return (Quat::IDENTITY, true);
    }
    let len = det_sqrt(len_sq);
    if len <= 0.0 || !len.is_finite() {
        return (Quat::IDENTITY, true);
    }
    let inv = 1.0 / len;
    let norm = Quat::from_xyzw(
        canonical_zero_f32(q.x * inv),
        canonical_zero_f32(q.y * inv),
        canonical_zero_f32(q.z * inv),
        canonical_zero_f32(q.w * inv),
    );
    if !norm.is_finite() {
        return (Quat::IDENTITY, true);
    }
    (norm, false)
}

#[must_use]
pub fn quantize_force_magnitude(magnitude: f32) -> u64 {
    if !magnitude.is_finite() || magnitude <= 0.0 {
        return 0;
    }
    let scaled = f64::from(magnitude) * FORCE_QUANTIZATION_SCALE;
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled.round() as u64
    }
}

#[must_use]
pub fn quantize_submersion_ratio(ratio: f32) -> u64 {
    if !ratio.is_finite() || ratio <= 0.0 {
        return 0;
    }
    let clamped = ratio.clamp(0.0, 1.0);
    (f64::from(clamped) * RATIO_QUANTIZATION_SCALE).round() as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EnvironmentZoneId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EnvironmentBodyId(pub u64);

impl EnvironmentBodyId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub fn from_entity(entity: Entity) -> Self {
        Self(entity.to_bits().get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ZoneBlendMode {
    Additive,
    Override,
}

impl ZoneBlendMode {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Additive => 0,
            Self::Override => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum VolumeShape {
    Aabb {
        center: Vec3,
        half_extents: Vec3,
    },
    Sphere {
        center: Vec3,
        radius: f32,
    },
    Box {
        center: Vec3,
        half_extents: Vec3,
        rotation: Quat,
    },
}

impl VolumeShape {
    #[must_use]
    pub fn aabb(center: Vec3, half_extents: Vec3) -> Self {
        Self::Aabb {
            center,
            half_extents,
        }
    }

    #[must_use]
    pub fn sphere(center: Vec3, radius: f32) -> Self {
        Self::Sphere { center, radius }
    }

    #[must_use]
    pub fn oriented_box(center: Vec3, half_extents: Vec3, rotation: Quat) -> Self {
        Self::Box {
            center,
            half_extents,
            rotation,
        }
    }

    #[must_use]
    pub fn center(&self) -> Vec3 {
        match *self {
            Self::Aabb { center, .. } | Self::Sphere { center, .. } | Self::Box { center, .. } => {
                center
            }
        }
    }

    #[must_use]
    pub fn sanitized(self) -> (Self, bool) {
        match self {
            Self::Aabb {
                center,
                half_extents,
            } => {
                let (c, sc) = sanitize_vec3_clamped(center, MAX_FINITE_COORD);
                let (h, sh) = sanitize_vec3_non_negative(half_extents, MAX_FINITE_EXTENT);
                (
                    Self::Aabb {
                        center: c,
                        half_extents: h,
                    },
                    sc || sh,
                )
            }
            Self::Sphere { center, radius } => {
                let (c, sc) = sanitize_vec3_clamped(center, MAX_FINITE_COORD);
                let (r, sr) = sanitize_f32_clamped(radius, 0.0, MAX_FINITE_EXTENT, 0.0);
                (
                    Self::Sphere {
                        center: c,
                        radius: r,
                    },
                    sc || sr,
                )
            }
            Self::Box {
                center,
                half_extents,
                rotation,
            } => {
                let (c, sc) = sanitize_vec3_clamped(center, MAX_FINITE_COORD);
                let (h, sh) = sanitize_vec3_non_negative(half_extents, MAX_FINITE_EXTENT);
                let (q, sq) = sanitize_quat(rotation);
                (
                    Self::Box {
                        center: c,
                        half_extents: h,
                        rotation: q,
                    },
                    sc || sh || sq,
                )
            }
        }
    }

    #[must_use]
    pub fn is_degenerate(&self) -> bool {
        match *self {
            Self::Aabb { half_extents, .. } | Self::Box { half_extents, .. } => {
                half_extents.x <= 0.0 || half_extents.y <= 0.0 || half_extents.z <= 0.0
            }
            Self::Sphere { radius, .. } => radius <= 0.0,
        }
    }

    #[must_use]
    pub fn contains_point(&self, point: Vec3) -> bool {
        if !point.is_finite() || self.is_degenerate() {
            return false;
        }
        match *self {
            Self::Aabb {
                center,
                half_extents,
            } => {
                let rel = point - center;
                rel.x.abs() <= half_extents.x
                    && rel.y.abs() <= half_extents.y
                    && rel.z.abs() <= half_extents.z
            }
            Self::Sphere { center, radius } => {
                let rel = point - center;
                rel.length_squared() <= radius * radius
            }
            Self::Box {
                center,
                half_extents,
                rotation,
            } => {
                let local = rotation.inverse() * (point - center);
                local.x.abs() <= half_extents.x
                    && local.y.abs() <= half_extents.y
                    && local.z.abs() <= half_extents.z
            }
        }
    }

    #[must_use]
    fn characteristic_radius(&self) -> f32 {
        match *self {
            Self::Aabb { half_extents, .. } | Self::Box { half_extents, .. } => {
                det_sqrt(half_extents.length_squared())
            }
            Self::Sphere { radius, .. } => radius,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Aabb {
                center,
                half_extents,
            } => {
                hasher.write_bytes(&[0]);
                hasher.write_vec3(center);
                hasher.write_vec3(half_extents);
            }
            Self::Sphere { center, radius } => {
                hasher.write_bytes(&[1]);
                hasher.write_vec3(center);
                hasher.write_f32(radius);
            }
            Self::Box {
                center,
                half_extents,
                rotation,
            } => {
                hasher.write_bytes(&[2]);
                hasher.write_vec3(center);
                hasher.write_vec3(half_extents);
                hasher.write_quat(rotation);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FluidVolume {
    pub zone_id: EnvironmentZoneId,
    pub priority: i32,
    pub enabled: bool,
    pub blend_mode: ZoneBlendMode,
    pub shape: VolumeShape,
    pub surface_y: f32,
    pub density: f32,
    pub linear_drag: f32,
    pub quadratic_drag: f32,
    pub angular_damping: f32,
    pub flow_velocity: Vec3,
    pub buoyancy_scale: f32,
}

impl FluidVolume {
    #[must_use]
    pub fn new(zone_id: EnvironmentZoneId, shape: VolumeShape, surface_y: f32) -> Self {
        Self {
            zone_id,
            priority: 0,
            enabled: true,
            blend_mode: ZoneBlendMode::Additive,
            shape,
            surface_y,
            density: DEFAULT_WATER_DENSITY,
            linear_drag: 1.0,
            quadratic_drag: 0.47,
            angular_damping: 0.5,
            flow_velocity: Vec3::ZERO,
            buoyancy_scale: 1.0,
        }
    }

    #[must_use]
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_blend_mode(mut self, blend_mode: ZoneBlendMode) -> Self {
        self.blend_mode = blend_mode;
        self
    }

    #[must_use]
    pub fn with_density(mut self, density: f32) -> Self {
        self.density = density;
        self
    }

    #[must_use]
    pub fn with_drag(
        mut self,
        linear_drag: f32,
        quadratic_drag: f32,
        angular_damping: f32,
    ) -> Self {
        self.linear_drag = linear_drag;
        self.quadratic_drag = quadratic_drag;
        self.angular_damping = angular_damping;
        self
    }

    #[must_use]
    pub fn with_flow_velocity(mut self, flow_velocity: Vec3) -> Self {
        self.flow_velocity = flow_velocity;
        self
    }

    #[must_use]
    pub fn with_buoyancy_scale(mut self, buoyancy_scale: f32) -> Self {
        self.buoyancy_scale = buoyancy_scale;
        self
    }

    #[must_use]
    fn sanitized(self) -> (Self, bool) {
        let (shape, s_shape) = self.shape.sanitized();
        let (surface_y, s_surf) =
            sanitize_f32_clamped(self.surface_y, -MAX_FINITE_COORD, MAX_FINITE_COORD, 0.0);
        let (density, s_dens) = sanitize_f32_clamped(self.density, 0.0, MAX_FLUID_DENSITY, 0.0);
        let (linear_drag, s_lin) =
            sanitize_f32_clamped(self.linear_drag, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (quadratic_drag, s_quad) =
            sanitize_f32_clamped(self.quadratic_drag, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (angular_damping, s_ang) =
            sanitize_f32_clamped(self.angular_damping, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (flow_velocity, s_flow) = clamp_vec3_magnitude(self.flow_velocity, MAX_BODY_SPEED);
        let (buoyancy_scale, s_scale) =
            sanitize_f32_clamped(self.buoyancy_scale, 0.0, MAX_BUOYANCY_SCALE, 0.0);
        (
            Self {
                zone_id: self.zone_id,
                priority: self.priority,
                enabled: self.enabled,
                blend_mode: self.blend_mode,
                shape,
                surface_y,
                density,
                linear_drag,
                quadratic_drag,
                angular_damping,
                flow_velocity,
                buoyancy_scale,
            },
            s_shape || s_surf || s_dens || s_lin || s_quad || s_ang || s_flow || s_scale,
        )
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.zone_id.0);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.enabled);
        hasher.write_bytes(&[self.blend_mode.discriminant()]);
        self.shape.write_to_hasher(hasher);
        hasher.write_f32(self.surface_y);
        hasher.write_f32(self.density);
        hasher.write_f32(self.linear_drag);
        hasher.write_f32(self.quadratic_drag);
        hasher.write_f32(self.angular_damping);
        hasher.write_vec3(self.flow_velocity);
        hasher.write_f32(self.buoyancy_scale);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum WindFalloff {
    Constant,
    Linear,
    Quadratic,
    InverseSquare { reference_distance: f32 },
}

impl WindFalloff {
    #[must_use]
    fn sanitized(self) -> (Self, bool) {
        match self {
            Self::Constant | Self::Linear | Self::Quadratic => (self, false),
            Self::InverseSquare { reference_distance } => {
                let (d, s) = sanitize_f32_clamped(
                    reference_distance,
                    MIN_REFERENCE_DISTANCE,
                    MAX_FINITE_EXTENT,
                    1.0,
                );
                (
                    Self::InverseSquare {
                        reference_distance: d,
                    },
                    s,
                )
            }
        }
    }

    #[must_use]
    pub fn evaluate(&self, distance: f32, max_radius: f32) -> f32 {
        if !distance.is_finite() || distance < 0.0 || !max_radius.is_finite() || max_radius <= 0.0 {
            return 0.0;
        }
        match *self {
            Self::Constant => 1.0,
            Self::Linear => (1.0 - (distance / max_radius)).clamp(0.0, 1.0),
            Self::Quadratic => {
                let t = (1.0 - (distance / max_radius)).clamp(0.0, 1.0);
                t * t
            }
            Self::InverseSquare { reference_distance } => {
                let d_ref = reference_distance.max(MIN_REFERENCE_DISTANCE);
                let ratio = distance / d_ref;
                let denom = 1.0 + ratio * ratio;
                if denom.is_finite() && denom > 0.0 {
                    (1.0 / denom).clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Constant => hasher.write_bytes(&[0]),
            Self::Linear => hasher.write_bytes(&[1]),
            Self::Quadratic => hasher.write_bytes(&[2]),
            Self::InverseSquare { reference_distance } => {
                hasher.write_bytes(&[3]);
                hasher.write_f32(reference_distance);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum WindFieldKind {
    Directional { direction: Vec3, strength: f32 },
    RadialAttract { strength: f32 },
    RadialRepel { strength: f32 },
}

impl WindFieldKind {
    #[must_use]
    fn sanitized(self) -> (Self, bool) {
        match self {
            Self::Directional {
                direction,
                strength,
            } => {
                let (dir, sd) = sanitize_unit_vec3(direction);
                let (str_clean, ss) = sanitize_f32_clamped(strength, 0.0, MAX_WIND_STRENGTH, 0.0);
                (
                    Self::Directional {
                        direction: dir,
                        strength: str_clean,
                    },
                    sd || ss,
                )
            }
            Self::RadialAttract { strength } => {
                let (str_clean, ss) = sanitize_f32_clamped(strength, 0.0, MAX_WIND_STRENGTH, 0.0);
                (
                    Self::RadialAttract {
                        strength: str_clean,
                    },
                    ss,
                )
            }
            Self::RadialRepel { strength } => {
                let (str_clean, ss) = sanitize_f32_clamped(strength, 0.0, MAX_WIND_STRENGTH, 0.0);
                (
                    Self::RadialRepel {
                        strength: str_clean,
                    },
                    ss,
                )
            }
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Directional {
                direction,
                strength,
            } => {
                hasher.write_bytes(&[0]);
                hasher.write_vec3(direction);
                hasher.write_f32(strength);
            }
            Self::RadialAttract { strength } => {
                hasher.write_bytes(&[1]);
                hasher.write_f32(strength);
            }
            Self::RadialRepel { strength } => {
                hasher.write_bytes(&[2]);
                hasher.write_f32(strength);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindForceField {
    pub zone_id: EnvironmentZoneId,
    pub priority: i32,
    pub enabled: bool,
    pub blend_mode: ZoneBlendMode,
    pub shape: VolumeShape,
    pub kind: WindFieldKind,
    pub falloff: WindFalloff,
    pub linear_drag: f32,
    pub quadratic_drag: f32,
    pub angular_damping: f32,
    pub turbulence_torque: Vec3,
}

impl WindForceField {
    #[must_use]
    pub fn directional(
        zone_id: EnvironmentZoneId,
        shape: VolumeShape,
        direction: Vec3,
        strength: f32,
    ) -> Self {
        Self {
            zone_id,
            priority: 0,
            enabled: true,
            blend_mode: ZoneBlendMode::Additive,
            shape,
            kind: WindFieldKind::Directional {
                direction,
                strength,
            },
            falloff: WindFalloff::Constant,
            linear_drag: 0.0,
            quadratic_drag: 0.0,
            angular_damping: 0.0,
            turbulence_torque: Vec3::ZERO,
        }
    }

    #[must_use]
    pub fn radial_attract(zone_id: EnvironmentZoneId, shape: VolumeShape, strength: f32) -> Self {
        Self {
            zone_id,
            priority: 0,
            enabled: true,
            blend_mode: ZoneBlendMode::Additive,
            shape,
            kind: WindFieldKind::RadialAttract { strength },
            falloff: WindFalloff::Linear,
            linear_drag: 0.0,
            quadratic_drag: 0.0,
            angular_damping: 0.0,
            turbulence_torque: Vec3::ZERO,
        }
    }

    #[must_use]
    pub fn radial_repel(zone_id: EnvironmentZoneId, shape: VolumeShape, strength: f32) -> Self {
        Self {
            zone_id,
            priority: 0,
            enabled: true,
            blend_mode: ZoneBlendMode::Additive,
            shape,
            kind: WindFieldKind::RadialRepel { strength },
            falloff: WindFalloff::Linear,
            linear_drag: 0.0,
            quadratic_drag: 0.0,
            angular_damping: 0.0,
            turbulence_torque: Vec3::ZERO,
        }
    }

    #[must_use]
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_blend_mode(mut self, blend_mode: ZoneBlendMode) -> Self {
        self.blend_mode = blend_mode;
        self
    }

    #[must_use]
    pub fn with_falloff(mut self, falloff: WindFalloff) -> Self {
        self.falloff = falloff;
        self
    }

    #[must_use]
    pub fn with_drag(
        mut self,
        linear_drag: f32,
        quadratic_drag: f32,
        angular_damping: f32,
    ) -> Self {
        self.linear_drag = linear_drag;
        self.quadratic_drag = quadratic_drag;
        self.angular_damping = angular_damping;
        self
    }

    #[must_use]
    pub fn with_turbulence_torque(mut self, torque: Vec3) -> Self {
        self.turbulence_torque = torque;
        self
    }

    #[must_use]
    fn sanitized(self) -> (Self, bool) {
        let (shape, s_shape) = self.shape.sanitized();
        let (kind, s_kind) = self.kind.sanitized();
        let (falloff, s_falloff) = self.falloff.sanitized();
        let (linear_drag, s_lin) =
            sanitize_f32_clamped(self.linear_drag, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (quadratic_drag, s_quad) =
            sanitize_f32_clamped(self.quadratic_drag, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (angular_damping, s_ang) =
            sanitize_f32_clamped(self.angular_damping, 0.0, MAX_DAMPING_COEFF, 0.0);
        let (turbulence_torque, s_torque) =
            clamp_vec3_magnitude(self.turbulence_torque, MAX_NET_TORQUE);
        (
            Self {
                zone_id: self.zone_id,
                priority: self.priority,
                enabled: self.enabled,
                blend_mode: self.blend_mode,
                shape,
                kind,
                falloff,
                linear_drag,
                quadratic_drag,
                angular_damping,
                turbulence_torque,
            },
            s_shape || s_kind || s_falloff || s_lin || s_quad || s_ang || s_torque,
        )
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.zone_id.0);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.enabled);
        hasher.write_bytes(&[self.blend_mode.discriminant()]);
        self.shape.write_to_hasher(hasher);
        self.kind.write_to_hasher(hasher);
        self.falloff.write_to_hasher(hasher);
        hasher.write_f32(self.linear_drag);
        hasher.write_f32(self.quadratic_drag);
        hasher.write_f32(self.angular_damping);
        hasher.write_vec3(self.turbulence_torque);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentBodySample {
    pub body_id: EnvironmentBodyId,
    pub position: Vec3,
    pub rotation: Quat,
    pub half_extents: Vec3,
    pub volume: f32,
    pub cross_sectional_area: f32,
    pub linear_velocity: Vec3,
    pub angular_velocity: Vec3,
    pub local_sample_points: Vec<Vec3>,
}

impl EnvironmentBodySample {
    #[must_use]
    pub fn new(body_id: EnvironmentBodyId, position: Vec3, half_extents: Vec3) -> Self {
        let (clean_ext, _) = sanitize_vec3_non_negative(half_extents, MAX_FINITE_EXTENT);
        let volume = (8.0 * clean_ext.x * clean_ext.y * clean_ext.z).min(MAX_BODY_VOLUME);
        let area = (4.0 * clean_ext.x * clean_ext.z)
            .max(4.0 * clean_ext.x * clean_ext.y)
            .max(4.0 * clean_ext.y * clean_ext.z)
            .min(MAX_CROSS_SECTIONAL_AREA);
        Self {
            body_id,
            position,
            rotation: Quat::IDENTITY,
            half_extents,
            volume,
            cross_sectional_area: area,
            linear_velocity: Vec3::ZERO,
            angular_velocity: Vec3::ZERO,
            local_sample_points: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_rotation(mut self, rotation: Quat) -> Self {
        self.rotation = rotation;
        self
    }

    #[must_use]
    pub fn with_volume(mut self, volume: f32) -> Self {
        self.volume = volume;
        self
    }

    #[must_use]
    pub fn with_cross_sectional_area(mut self, area: f32) -> Self {
        self.cross_sectional_area = area;
        self
    }

    #[must_use]
    pub fn with_linear_velocity(mut self, velocity: Vec3) -> Self {
        self.linear_velocity = velocity;
        self
    }

    #[must_use]
    pub fn with_angular_velocity(mut self, angular_velocity: Vec3) -> Self {
        self.angular_velocity = angular_velocity;
        self
    }

    #[must_use]
    pub fn with_local_sample_points(mut self, points: Vec<Vec3>) -> Self {
        self.local_sample_points = points;
        self
    }

    #[must_use]
    fn sanitized(&self) -> (Self, u32) {
        let mut count = 0_u32;
        let (position, s_pos) = sanitize_vec3_clamped(self.position, MAX_FINITE_COORD);
        count += u32::from(s_pos);
        let (rotation, s_rot) = sanitize_quat(self.rotation);
        count += u32::from(s_rot);
        let (half_extents, s_ext) =
            sanitize_vec3_non_negative(self.half_extents, MAX_FINITE_EXTENT);
        count += u32::from(s_ext);
        let (volume, s_vol) = sanitize_f32_clamped(self.volume, 0.0, MAX_BODY_VOLUME, 0.0);
        count += u32::from(s_vol);
        let (cross_sectional_area, s_area) = sanitize_f32_clamped(
            self.cross_sectional_area,
            0.0,
            MAX_CROSS_SECTIONAL_AREA,
            0.0,
        );
        count += u32::from(s_area);
        let (linear_velocity, s_lin) = clamp_vec3_magnitude(self.linear_velocity, MAX_BODY_SPEED);
        count += u32::from(s_lin);
        let (angular_velocity, s_ang) =
            clamp_vec3_magnitude(self.angular_velocity, MAX_ANGULAR_SPEED);
        count += u32::from(s_ang);

        let mut clean_points = Vec::with_capacity(self.local_sample_points.len());
        for &pt in &self.local_sample_points {
            let (clean_pt, s_pt) = sanitize_vec3_clamped(pt, MAX_FINITE_EXTENT);
            count += u32::from(s_pt);
            clean_points.push(clean_pt);
        }

        (
            Self {
                body_id: self.body_id,
                position,
                rotation,
                half_extents,
                volume,
                cross_sectional_area,
                linear_velocity,
                angular_velocity,
                local_sample_points: clean_points,
            },
            count,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SubmersionState {
    Dry,
    PartiallySubmerged,
    FullySubmerged,
}

impl SubmersionState {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Dry => 0,
            Self::PartiallySubmerged => 1,
            Self::FullySubmerged => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SubmersionEventKind {
    EnteredFluid,
    Submerged,
    ExitedFluid,
}

impl SubmersionEventKind {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::EnteredFluid => 0,
            Self::Submerged => 1,
            Self::ExitedFluid => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SubmersionEvent {
    pub tick: u64,
    pub body_id: EnvironmentBodyId,
    pub zone_id: EnvironmentZoneId,
    pub kind: SubmersionEventKind,
    pub submersion_ratio: f32,
}

impl SubmersionEvent {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_u64(self.body_id.0);
        hasher.write_u64(self.zone_id.0);
        hasher.write_bytes(&[self.kind.discriminant()]);
        hasher.write_f32(self.submersion_ratio);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BodyEnvironmentForce {
    pub body_id: EnvironmentBodyId,
    pub net_force: Vec3,
    pub net_torque: Vec3,
    pub buoyancy_force: Vec3,
    pub drag_force: Vec3,
    pub wind_force: Vec3,
    pub submersion_ratio: f32,
    pub active_fluid_zones: Vec<EnvironmentZoneId>,
    pub active_wind_zones: Vec<EnvironmentZoneId>,
    pub sanitized_inputs: u32,
}

impl BodyEnvironmentForce {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.body_id.0);
        hasher.write_vec3(self.net_force);
        hasher.write_vec3(self.net_torque);
        hasher.write_vec3(self.buoyancy_force);
        hasher.write_vec3(self.drag_force);
        hasher.write_vec3(self.wind_force);
        hasher.write_f32(self.submersion_ratio);
        hasher.write_u64(self.active_fluid_zones.len() as u64);
        for zone_id in &self.active_fluid_zones {
            hasher.write_u64(zone_id.0);
        }
        hasher.write_u64(self.active_wind_zones.len() as u64);
        for zone_id in &self.active_wind_zones {
            hasher.write_u64(zone_id.0);
        }
        hasher.write_u32(self.sanitized_inputs);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentForceStepReport {
    pub tick: u64,
    pub body_forces: Vec<BodyEnvironmentForce>,
    pub events: Vec<SubmersionEvent>,
    pub sanitized_count: u64,
    pub step_hash: [u8; 32],
    pub state_hash: [u8; 32],
}

impl EnvironmentForceStepReport {
    #[must_use]
    pub fn force_for(&self, body_id: EnvironmentBodyId) -> Option<&BodyEnvironmentForce> {
        self.body_forces
            .binary_search_by_key(&body_id, |entry| entry.body_id)
            .ok()
            .map(|idx| &self.body_forces[idx])
    }

    #[must_use]
    pub fn step_hash_hex(&self) -> String {
        hash_to_hex(&self.step_hash)
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentForceConfig {
    pub gravity: Vec3,
    pub submersion_enter_threshold: f32,
    pub full_submersion_threshold: f32,
    pub max_net_force: f32,
    pub max_net_torque: f32,
}

impl Default for EnvironmentForceConfig {
    fn default() -> Self {
        Self {
            gravity: Vec3::new(0.0, DEFAULT_GRAVITY_Y, 0.0),
            submersion_enter_threshold: MIN_SUBMERSION_ENTER_THRESHOLD,
            full_submersion_threshold: DEFAULT_FULL_SUBMERSION_THRESHOLD,
            max_net_force: MAX_NET_FORCE,
            max_net_torque: MAX_NET_TORQUE,
        }
    }
}

impl EnvironmentForceConfig {
    #[must_use]
    fn sanitized(self) -> Self {
        let (gravity, _) = clamp_vec3_magnitude(self.gravity, MAX_BODY_SPEED);
        let (enter, _) = sanitize_f32_clamped(
            self.submersion_enter_threshold,
            1.0e-6,
            0.5,
            MIN_SUBMERSION_ENTER_THRESHOLD,
        );
        let (full, _) = sanitize_f32_clamped(
            self.full_submersion_threshold,
            enter.max(0.5),
            1.0,
            DEFAULT_FULL_SUBMERSION_THRESHOLD,
        );
        let (max_net_force, _) =
            sanitize_f32_clamped(self.max_net_force, 1.0, MAX_NET_FORCE, MAX_NET_FORCE);
        let (max_net_torque, _) =
            sanitize_f32_clamped(self.max_net_torque, 1.0, MAX_NET_TORQUE, MAX_NET_TORQUE);
        Self {
            gravity,
            submersion_enter_threshold: enter,
            full_submersion_threshold: full,
            max_net_force,
            max_net_torque,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_vec3(self.gravity);
        hasher.write_f32(self.submersion_enter_threshold);
        hasher.write_f32(self.full_submersion_threshold);
        hasher.write_f32(self.max_net_force);
        hasher.write_f32(self.max_net_torque);
    }
}

#[derive(Debug, Clone)]
struct EnvironmentSolverPieSnapshot {
    config: EnvironmentForceConfig,
    fluid_volumes: BTreeMap<EnvironmentZoneId, FluidVolume>,
    wind_fields: BTreeMap<EnvironmentZoneId, WindForceField>,
    submersion_states: BTreeMap<(EnvironmentBodyId, EnvironmentZoneId), SubmersionState>,
    current_tick: u64,
    last_step_hash: [u8; 32],
    cumulative_digest: [u8; 32],
    total_steps: u64,
    total_events_emitted: u64,
    total_sanitized_inputs: u64,
    total_accumulated_force_magnitude: f64,
}

#[must_use]
fn initial_cumulative_digest() -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
    hasher.finalize()
}

#[must_use]
pub fn digest_step_outputs(
    tick: u64,
    body_forces: &[BodyEnvironmentForce],
    events: &[SubmersionEvent],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(STEP_OUTPUT_DIGEST_DOMAIN);
    hasher.write_u64(tick);
    hasher.write_u64(body_forces.len() as u64);
    for entry in body_forces {
        entry.write_to_hasher(&mut hasher);
    }
    hasher.write_u64(events.len() as u64);
    for event in events {
        event.write_to_hasher(&mut hasher);
    }
    hasher.finalize()
}

#[must_use]
pub fn digest_step_outputs_hex(
    tick: u64,
    body_forces: &[BodyEnvironmentForce],
    events: &[SubmersionEvent],
) -> String {
    hash_to_hex(&digest_step_outputs(tick, body_forces, events))
}

#[must_use]
fn estimate_submersion(body: &EnvironmentBodySample, fluid: &FluidVolume) -> (f32, Vec3) {
    if fluid.shape.is_degenerate() {
        return (0.0, body.position);
    }

    if !body.local_sample_points.is_empty() {
        let count = body.local_sample_points.len() as f32;
        let mut submerged_count = 0.0_f32;
        let mut weighted_pos = Vec3::ZERO;

        for &local_pt in &body.local_sample_points {
            let world_pt = body.position + body.rotation * local_pt;
            if !world_pt.is_finite() {
                continue;
            }
            if world_pt.y <= fluid.surface_y && fluid.shape.contains_point(world_pt) {
                submerged_count += 1.0;
                weighted_pos += world_pt;
            }
        }

        if submerged_count <= 0.0 {
            return (0.0, body.position);
        }
        let ratio = (submerged_count / count).clamp(0.0, 1.0);
        let center = weighted_pos / submerged_count;
        return (
            canonical_zero_f32(ratio),
            if center.is_finite() {
                center
            } else {
                body.position
            },
        );
    }

    if body.half_extents.x <= 0.0 && body.half_extents.y <= 0.0 && body.half_extents.z <= 0.0 {
        if body.position.y <= fluid.surface_y && fluid.shape.contains_point(body.position) {
            return (1.0, body.position);
        }
        return (0.0, body.position);
    }

    let sub_half_y = (body.half_extents.y * 0.5).max(0.0);
    let mut total_weight = 0.0_f32;
    let mut weighted_pos = Vec3::ZERO;

    for (sx, sy, sz) in OCTANT_SIGNS {
        let local_offset = Vec3::new(
            sx * body.half_extents.x,
            sy * body.half_extents.y,
            sz * body.half_extents.z,
        );
        let world_pt = body.position + body.rotation * local_offset;
        if !world_pt.is_finite() {
            continue;
        }
        let sample_fraction = if sub_half_y > 0.0 {
            let bottom_y = world_pt.y - sub_half_y;
            ((fluid.surface_y - bottom_y) / (2.0 * sub_half_y)).clamp(0.0, 1.0)
        } else if world_pt.y <= fluid.surface_y {
            1.0
        } else {
            0.0
        };

        if sample_fraction <= 0.0 {
            continue;
        }

        let probe_pt = Vec3::new(world_pt.x, world_pt.y.min(fluid.surface_y), world_pt.z);
        if fluid.shape.contains_point(probe_pt) {
            total_weight += sample_fraction;
            weighted_pos += probe_pt * sample_fraction;
        }
    }

    if total_weight <= 0.0 {
        return (0.0, body.position);
    }

    let ratio = (total_weight / 8.0).clamp(0.0, 1.0);
    let center = weighted_pos / total_weight;
    (
        canonical_zero_f32(ratio),
        if center.is_finite() {
            center
        } else {
            body.position
        },
    )
}

#[derive(Debug, Clone)]
pub struct EnvironmentForceSolver {
    config: EnvironmentForceConfig,
    initial_config: EnvironmentForceConfig,
    fluid_volumes: BTreeMap<EnvironmentZoneId, FluidVolume>,
    wind_fields: BTreeMap<EnvironmentZoneId, WindForceField>,
    submersion_states: BTreeMap<(EnvironmentBodyId, EnvironmentZoneId), SubmersionState>,
    current_tick: u64,
    last_step_hash: [u8; 32],
    cumulative_digest: [u8; 32],
    total_steps: u64,
    total_events_emitted: u64,
    total_sanitized_inputs: u64,
    total_accumulated_force_magnitude: f64,
    pie_snapshot: Option<EnvironmentSolverPieSnapshot>,
}

impl Default for EnvironmentForceSolver {
    fn default() -> Self {
        Self::new(EnvironmentForceConfig::default())
    }
}

impl EnvironmentForceSolver {
    #[must_use]
    pub fn new(config: EnvironmentForceConfig) -> Self {
        let clean_config = config.sanitized();
        Self {
            config: clean_config,
            initial_config: clean_config,
            fluid_volumes: BTreeMap::new(),
            wind_fields: BTreeMap::new(),
            submersion_states: BTreeMap::new(),
            current_tick: 0,
            last_step_hash: digest_step_outputs(0, &[], &[]),
            cumulative_digest: initial_cumulative_digest(),
            total_steps: 0,
            total_events_emitted: 0,
            total_sanitized_inputs: 0,
            total_accumulated_force_magnitude: 0.0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> EnvironmentForceConfig {
        self.config
    }

    pub fn set_config(&mut self, config: EnvironmentForceConfig) {
        self.config = config.sanitized();
    }

    pub fn upsert_fluid_volume(&mut self, volume: FluidVolume) -> bool {
        let (clean, sanitized) = volume.sanitized();
        if sanitized {
            self.total_sanitized_inputs = self.total_sanitized_inputs.saturating_add(1);
        }
        self.fluid_volumes.insert(clean.zone_id, clean);
        sanitized
    }

    pub fn remove_fluid_volume(&mut self, zone_id: EnvironmentZoneId) -> Option<FluidVolume> {
        self.fluid_volumes.remove(&zone_id)
    }

    pub fn set_fluid_enabled(&mut self, zone_id: EnvironmentZoneId, enabled: bool) -> bool {
        if let Some(volume) = self.fluid_volumes.get_mut(&zone_id) {
            volume.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn upsert_wind_field(&mut self, field: WindForceField) -> bool {
        let (clean, sanitized) = field.sanitized();
        if sanitized {
            self.total_sanitized_inputs = self.total_sanitized_inputs.saturating_add(1);
        }
        self.wind_fields.insert(clean.zone_id, clean);
        sanitized
    }

    pub fn remove_wind_field(&mut self, zone_id: EnvironmentZoneId) -> Option<WindForceField> {
        self.wind_fields.remove(&zone_id)
    }

    pub fn set_wind_enabled(&mut self, zone_id: EnvironmentZoneId, enabled: bool) -> bool {
        if let Some(field) = self.wind_fields.get_mut(&zone_id) {
            field.enabled = enabled;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub const fn fluid_volumes(&self) -> &BTreeMap<EnvironmentZoneId, FluidVolume> {
        &self.fluid_volumes
    }

    #[must_use]
    pub const fn wind_fields(&self) -> &BTreeMap<EnvironmentZoneId, WindForceField> {
        &self.wind_fields
    }

    #[must_use]
    pub fn submersion_state(
        &self,
        body_id: EnvironmentBodyId,
        zone_id: EnvironmentZoneId,
    ) -> SubmersionState {
        self.submersion_states
            .get(&(body_id, zone_id))
            .copied()
            .unwrap_or(SubmersionState::Dry)
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn total_steps(&self) -> u64 {
        self.total_steps
    }

    #[must_use]
    pub const fn total_events_emitted(&self) -> u64 {
        self.total_events_emitted
    }

    #[must_use]
    pub const fn total_sanitized_inputs(&self) -> u64 {
        self.total_sanitized_inputs
    }

    #[must_use]
    pub const fn total_accumulated_force_magnitude(&self) -> f64 {
        self.total_accumulated_force_magnitude
    }

    #[must_use]
    pub const fn step_hash(&self) -> [u8; 32] {
        self.last_step_hash
    }

    #[must_use]
    pub fn step_hash_hex(&self) -> String {
        hash_to_hex(&self.last_step_hash)
    }

    #[must_use]
    pub const fn cumulative_digest(&self) -> [u8; 32] {
        self.cumulative_digest
    }

    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SOLVER_STATE_DIGEST_DOMAIN);
        self.config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_bytes(&self.last_step_hash);
        hasher.write_bytes(&self.cumulative_digest);
        hasher.write_u64(self.total_steps);
        hasher.write_u64(self.total_events_emitted);
        hasher.write_u64(self.total_sanitized_inputs);
        hasher.write_f64(self.total_accumulated_force_magnitude);

        hasher.write_u64(self.fluid_volumes.len() as u64);
        for volume in self.fluid_volumes.values() {
            volume.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.wind_fields.len() as u64);
        for field in self.wind_fields.values() {
            field.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.submersion_states.len() as u64);
        for (&(body_id, zone_id), &state) in &self.submersion_states {
            hasher.write_u64(body_id.0);
            hasher.write_u64(zone_id.0);
            hasher.write_bytes(&[state.discriminant()]);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.compute_state_hash())
    }

    pub fn step(&mut self, bodies: &[EnvironmentBodySample]) -> EnvironmentForceStepReport {
        self.current_tick = self.current_tick.saturating_add(1);
        self.total_steps = self.total_steps.saturating_add(1);
        let tick = self.current_tick;

        // Deterministic body ordering by body_id regardless of caller order.
        let mut ordered_bodies: BTreeMap<EnvironmentBodyId, (EnvironmentBodySample, u32)> =
            BTreeMap::new();
        for body in bodies {
            let (clean, sanitized_count) = body.sanitized();
            ordered_bodies.insert(clean.body_id, (clean, sanitized_count));
        }

        // Deterministic zone ordering by (priority, zone_id).
        let mut ordered_fluids: Vec<((i32, EnvironmentZoneId), FluidVolume)> = self
            .fluid_volumes
            .values()
            .filter(|v| v.enabled)
            .map(|&v| ((v.priority, v.zone_id), v))
            .collect();
        ordered_fluids.sort_by_key(|(key, _)| *key);

        let mut ordered_winds: Vec<((i32, EnvironmentZoneId), WindForceField)> = self
            .wind_fields
            .values()
            .filter(|w| w.enabled)
            .map(|&w| ((w.priority, w.zone_id), w))
            .collect();
        ordered_winds.sort_by_key(|(key, _)| *key);

        let mut body_forces = Vec::with_capacity(ordered_bodies.len());
        let mut events = Vec::new();
        let mut step_sanitized_count = 0_u64;
        let mut observed_pairs: BTreeSet<(EnvironmentBodyId, EnvironmentZoneId)> = BTreeSet::new();

        for (body_id, (body, body_sanitized)) in &ordered_bodies {
            let mut local_sanitized = *body_sanitized;
            let mut buoyancy_force = Vec3::ZERO;
            let mut drag_force = Vec3::ZERO;
            let mut fluid_torque = Vec3::ZERO;
            let mut max_submersion = 0.0_f32;
            let mut active_fluid_zones: Vec<EnvironmentZoneId> = Vec::new();

            for &(_, fluid) in &ordered_fluids {
                let (ratio, buoyancy_center) = estimate_submersion(body, &fluid);
                let next_state = if ratio >= self.config.full_submersion_threshold {
                    SubmersionState::FullySubmerged
                } else if ratio >= self.config.submersion_enter_threshold {
                    SubmersionState::PartiallySubmerged
                } else {
                    SubmersionState::Dry
                };

                let pair_key = (*body_id, fluid.zone_id);
                let prev_state = self
                    .submersion_states
                    .get(&pair_key)
                    .copied()
                    .unwrap_or(SubmersionState::Dry);

                if next_state != SubmersionState::Dry {
                    observed_pairs.insert(pair_key);
                    self.submersion_states.insert(pair_key, next_state);
                } else if prev_state != SubmersionState::Dry {
                    self.submersion_states.remove(&pair_key);
                }

                Self::record_submersion_transition(
                    tick,
                    *body_id,
                    fluid.zone_id,
                    prev_state,
                    next_state,
                    ratio,
                    &mut events,
                );

                if ratio < self.config.submersion_enter_threshold {
                    continue;
                }

                // Buoyancy force: F_b = -g * rho * V * submersion_ratio * buoyancy_scale
                let displaced_mass = fluid.density * body.volume * ratio * fluid.buoyancy_scale;
                let raw_buoyancy = -self.config.gravity * displaced_mass;
                let (zone_buoyancy, s_buoy) =
                    clamp_vec3_magnitude(raw_buoyancy, self.config.max_net_force);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_buoy));

                let lever_arm = buoyancy_center - body.position;
                let raw_buoy_torque = lever_arm.cross(zone_buoyancy);

                // Nonlinear drag: F_d = -(c_lin * r) * v_rel - (0.5 * rho * c_quad * A * |v_rel| * r) * v_rel
                let v_rel = body.linear_velocity - fluid.flow_velocity;
                let (v_rel_clean, s_vrel) = clamp_vec3_magnitude(v_rel, MAX_BODY_SPEED);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_vrel));
                let speed = det_sqrt(v_rel_clean.length_squared());

                let linear_factor = fluid.linear_drag * ratio;
                let quad_factor = 0.5
                    * fluid.density
                    * fluid.quadratic_drag
                    * body.cross_sectional_area
                    * speed
                    * ratio;
                let raw_drag = -v_rel_clean * (linear_factor + quad_factor);
                let (zone_drag, s_drag) = clamp_vec3_magnitude(raw_drag, self.config.max_net_force);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_drag));

                let raw_ang_damp = -body.angular_velocity * (fluid.angular_damping * ratio);
                let (zone_torque, s_torque) = clamp_vec3_magnitude(
                    raw_buoy_torque + raw_ang_damp,
                    self.config.max_net_torque,
                );
                local_sanitized = local_sanitized.saturating_add(u32::from(s_torque));

                match fluid.blend_mode {
                    ZoneBlendMode::Additive => {
                        buoyancy_force += zone_buoyancy;
                        drag_force += zone_drag;
                        fluid_torque += zone_torque;
                        max_submersion = max_submersion.max(ratio);
                        active_fluid_zones.push(fluid.zone_id);
                    }
                    ZoneBlendMode::Override => {
                        buoyancy_force = zone_buoyancy;
                        drag_force = zone_drag;
                        fluid_torque = zone_torque;
                        max_submersion = ratio;
                        active_fluid_zones.clear();
                        active_fluid_zones.push(fluid.zone_id);
                    }
                }
            }

            let mut wind_force = Vec3::ZERO;
            let mut wind_drag_force = Vec3::ZERO;
            let mut wind_torque = Vec3::ZERO;
            let mut active_wind_zones: Vec<EnvironmentZoneId> = Vec::new();

            for &(_, wind) in &ordered_winds {
                if !wind.shape.contains_point(body.position) {
                    continue;
                }
                let center = wind.shape.center();
                let to_body = body.position - center;
                let dist = det_sqrt(to_body.length_squared());
                let max_radius = wind.shape.characteristic_radius();
                let attenuation = wind.falloff.evaluate(dist, max_radius);
                if attenuation <= 0.0 {
                    continue;
                }

                let raw_wind = match wind.kind {
                    WindFieldKind::Directional {
                        direction,
                        strength,
                    } => direction * (strength * attenuation),
                    WindFieldKind::RadialAttract { strength } => {
                        let to_center = center - body.position;
                        let (dir, _) = sanitize_unit_vec3(to_center);
                        dir * (strength * attenuation)
                    }
                    WindFieldKind::RadialRepel { strength } => {
                        let (dir, _) = sanitize_unit_vec3(to_body);
                        dir * (strength * attenuation)
                    }
                };
                let (zone_wind, s_wind) = clamp_vec3_magnitude(raw_wind, self.config.max_net_force);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_wind));

                let speed = det_sqrt(body.linear_velocity.length_squared());
                let wind_lin = wind.linear_drag * attenuation;
                let wind_quad = 0.5
                    * DEFAULT_AIR_DENSITY
                    * wind.quadratic_drag
                    * body.cross_sectional_area
                    * speed
                    * attenuation;
                let raw_wdrag = -body.linear_velocity * (wind_lin + wind_quad);
                let (zone_wdrag, s_wdrag) =
                    clamp_vec3_magnitude(raw_wdrag, self.config.max_net_force);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_wdrag));

                let raw_wtorque = wind.turbulence_torque * attenuation
                    - body.angular_velocity * (wind.angular_damping * attenuation);
                let (zone_wtorque, s_wtorque) =
                    clamp_vec3_magnitude(raw_wtorque, self.config.max_net_torque);
                local_sanitized = local_sanitized.saturating_add(u32::from(s_wtorque));

                match wind.blend_mode {
                    ZoneBlendMode::Additive => {
                        wind_force += zone_wind;
                        wind_drag_force += zone_wdrag;
                        wind_torque += zone_wtorque;
                        active_wind_zones.push(wind.zone_id);
                    }
                    ZoneBlendMode::Override => {
                        wind_force = zone_wind;
                        wind_drag_force = zone_wdrag;
                        wind_torque = zone_wtorque;
                        active_wind_zones.clear();
                        active_wind_zones.push(wind.zone_id);
                    }
                }
            }

            let (buoyancy_force, s_bf) =
                clamp_vec3_magnitude(buoyancy_force, self.config.max_net_force);
            let (drag_force, s_df) =
                clamp_vec3_magnitude(drag_force + wind_drag_force, self.config.max_net_force);
            let (wind_force, s_wf) = clamp_vec3_magnitude(wind_force, self.config.max_net_force);
            let (net_force, s_nf) = clamp_vec3_magnitude(
                buoyancy_force + drag_force + wind_force,
                self.config.max_net_force,
            );
            let (net_torque, s_nt) =
                clamp_vec3_magnitude(fluid_torque + wind_torque, self.config.max_net_torque);
            local_sanitized = local_sanitized
                .saturating_add(u32::from(s_bf))
                .saturating_add(u32::from(s_df))
                .saturating_add(u32::from(s_wf))
                .saturating_add(u32::from(s_nf))
                .saturating_add(u32::from(s_nt));

            step_sanitized_count = step_sanitized_count.saturating_add(u64::from(local_sanitized));

            let net_mag = f64::from(det_sqrt(net_force.length_squared()));
            if net_mag.is_finite() {
                self.total_accumulated_force_magnitude += net_mag;
            }

            body_forces.push(BodyEnvironmentForce {
                body_id: *body_id,
                net_force,
                net_torque,
                buoyancy_force,
                drag_force,
                wind_force,
                submersion_ratio: canonical_zero_f32(max_submersion.clamp(0.0, 1.0)),
                active_fluid_zones,
                active_wind_zones,
                sanitized_inputs: local_sanitized,
            });
        }

        // Emit ExitedFluid for any tracked pair whose fluid was disabled/removed or body vanished.
        let stale_keys: Vec<(EnvironmentBodyId, EnvironmentZoneId)> = self
            .submersion_states
            .keys()
            .copied()
            .filter(|key| !observed_pairs.contains(key))
            .collect();
        for key in stale_keys {
            if let Some(prev) = self.submersion_states.remove(&key)
                && prev != SubmersionState::Dry
            {
                events.push(SubmersionEvent {
                    tick,
                    body_id: key.0,
                    zone_id: key.1,
                    kind: SubmersionEventKind::ExitedFluid,
                    submersion_ratio: 0.0,
                });
            }
        }

        events.sort_by_key(|ev| (ev.body_id, ev.zone_id, ev.kind));

        self.total_events_emitted = self
            .total_events_emitted
            .saturating_add(events.len() as u64);
        self.total_sanitized_inputs = self
            .total_sanitized_inputs
            .saturating_add(step_sanitized_count);

        let step_hash = digest_step_outputs(tick, &body_forces, &events);
        self.last_step_hash = step_hash;

        let mut cum_hasher = Blake3Hasher::new();
        cum_hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
        cum_hasher.write_bytes(&self.cumulative_digest);
        cum_hasher.write_u64(tick);
        cum_hasher.write_bytes(&step_hash);
        self.cumulative_digest = cum_hasher.finalize();

        let state_hash = self.compute_state_hash();

        EnvironmentForceStepReport {
            tick,
            body_forces,
            events,
            sanitized_count: step_sanitized_count,
            step_hash,
            state_hash,
        }
    }

    fn record_submersion_transition(
        tick: u64,
        body_id: EnvironmentBodyId,
        zone_id: EnvironmentZoneId,
        prev_state: SubmersionState,
        next_state: SubmersionState,
        ratio: f32,
        events: &mut Vec<SubmersionEvent>,
    ) {
        match (prev_state, next_state) {
            (SubmersionState::Dry, SubmersionState::PartiallySubmerged) => {
                events.push(SubmersionEvent {
                    tick,
                    body_id,
                    zone_id,
                    kind: SubmersionEventKind::EnteredFluid,
                    submersion_ratio: ratio,
                });
            }
            (SubmersionState::Dry, SubmersionState::FullySubmerged) => {
                events.push(SubmersionEvent {
                    tick,
                    body_id,
                    zone_id,
                    kind: SubmersionEventKind::EnteredFluid,
                    submersion_ratio: ratio,
                });
                events.push(SubmersionEvent {
                    tick,
                    body_id,
                    zone_id,
                    kind: SubmersionEventKind::Submerged,
                    submersion_ratio: ratio,
                });
            }
            (SubmersionState::PartiallySubmerged, SubmersionState::FullySubmerged) => {
                events.push(SubmersionEvent {
                    tick,
                    body_id,
                    zone_id,
                    kind: SubmersionEventKind::Submerged,
                    submersion_ratio: ratio,
                });
            }
            (
                SubmersionState::PartiallySubmerged | SubmersionState::FullySubmerged,
                SubmersionState::Dry,
            ) => {
                events.push(SubmersionEvent {
                    tick,
                    body_id,
                    zone_id,
                    kind: SubmersionEventKind::ExitedFluid,
                    submersion_ratio: 0.0,
                });
            }
            _ => {}
        }
    }
}

impl PieParticipant for EnvironmentForceSolver {
    fn participant_name(&self) -> &'static str {
        "physics.environment_force_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EnvironmentSolverPieSnapshot {
            config: self.config,
            fluid_volumes: self.fluid_volumes.clone(),
            wind_fields: self.wind_fields.clone(),
            submersion_states: self.submersion_states.clone(),
            current_tick: self.current_tick,
            last_step_hash: self.last_step_hash,
            cumulative_digest: self.cumulative_digest,
            total_steps: self.total_steps,
            total_events_emitted: self.total_events_emitted,
            total_sanitized_inputs: self.total_sanitized_inputs,
            total_accumulated_force_magnitude: self.total_accumulated_force_magnitude,
        });
    }

    fn reset_pie_state(&mut self) {
        self.config = self.initial_config;
        self.submersion_states.clear();
        self.current_tick = 0;
        self.last_step_hash = digest_step_outputs(0, &[], &[]);
        self.cumulative_digest = initial_cumulative_digest();
        self.total_steps = 0;
        self.total_events_emitted = 0;
        self.total_sanitized_inputs = 0;
        self.total_accumulated_force_magnitude = 0.0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.fluid_volumes = snapshot.fluid_volumes;
            self.wind_fields = snapshot.wind_fields;
            self.submersion_states = snapshot.submersion_states;
            self.current_tick = snapshot.current_tick;
            self.last_step_hash = snapshot.last_step_hash;
            self.cumulative_digest = snapshot.cumulative_digest;
            self.total_steps = snapshot.total_steps;
            self.total_events_emitted = snapshot.total_events_emitted;
            self.total_sanitized_inputs = snapshot.total_sanitized_inputs;
            self.total_accumulated_force_magnitude = snapshot.total_accumulated_force_magnitude;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::determinism::det_quat_from_axis_angle;

    #[test]
    fn submersion_ratio_and_buoyancy_scale_linearly_for_aabb_cube() {
        let mut solver = EnvironmentForceSolver::default();
        solver.upsert_fluid_volume(
            FluidVolume::new(
                EnvironmentZoneId(1),
                VolumeShape::aabb(Vec3::new(0.0, -5.0, 0.0), Vec3::new(10.0, 5.0, 10.0)),
                0.0,
            )
            .with_density(1_000.0)
            .with_drag(0.0, 0.0, 0.0),
        );

        let body_half = Vec3::splat(0.5);
        // Half-submerged: center at y = 0.0, volume = 1.0 m^3.
        let half_body = EnvironmentBodySample::new(EnvironmentBodyId(10), Vec3::ZERO, body_half);
        let report_half = solver.step(&[half_body]);
        let force_half = report_half
            .force_for(EnvironmentBodyId(10))
            .expect("body force present");
        assert!((force_half.submersion_ratio - 0.5).abs() < 1.0e-5);
        assert!((force_half.buoyancy_force.y - 4_905.0).abs() < 1.0e-2);
        assert_eq!(report_half.events.len(), 1);
        assert_eq!(
            report_half.events[0].kind,
            SubmersionEventKind::EnteredFluid
        );

        // Fully submerged: center at y = -1.0.
        let full_body =
            EnvironmentBodySample::new(EnvironmentBodyId(10), Vec3::new(0.0, -1.0, 0.0), body_half);
        let report_full = solver.step(&[full_body]);
        let force_full = report_full
            .force_for(EnvironmentBodyId(10))
            .expect("body force present");
        assert!((force_full.submersion_ratio - 1.0).abs() < 1.0e-5);
        assert!((force_full.buoyancy_force.y - 9_810.0).abs() < 1.0e-2);
        assert_eq!(report_full.events.len(), 1);
        assert_eq!(report_full.events[0].kind, SubmersionEventKind::Submerged);

        // Exited: center at y = 2.0.
        let dry_body =
            EnvironmentBodySample::new(EnvironmentBodyId(10), Vec3::new(0.0, 2.0, 0.0), body_half);
        let report_dry = solver.step(&[dry_body]);
        let force_dry = report_dry
            .force_for(EnvironmentBodyId(10))
            .expect("body force present");
        assert_eq!(force_dry.submersion_ratio, 0.0);
        assert_eq!(force_dry.buoyancy_force, Vec3::ZERO);
        assert_eq!(report_dry.events.len(), 1);
        assert_eq!(report_dry.events[0].kind, SubmersionEventKind::ExitedFluid);
    }

    #[test]
    fn wind_priority_additive_and_override_modes_behave_deterministically() {
        let mut solver = EnvironmentForceSolver::default();
        let shape = VolumeShape::sphere(Vec3::ZERO, 20.0);

        solver.upsert_wind_field(
            WindForceField::directional(EnvironmentZoneId(1), shape, Vec3::X, 100.0)
                .with_priority(0)
                .with_blend_mode(ZoneBlendMode::Additive),
        );
        solver.upsert_wind_field(
            WindForceField::directional(EnvironmentZoneId(2), shape, Vec3::Y, 50.0)
                .with_priority(5)
                .with_blend_mode(ZoneBlendMode::Additive),
        );

        let body = EnvironmentBodySample::new(EnvironmentBodyId(1), Vec3::ZERO, Vec3::splat(0.5));
        let r1 = solver.step(std::slice::from_ref(&body));
        let f1 = r1.force_for(EnvironmentBodyId(1)).expect("force");
        assert!((f1.wind_force - Vec3::new(100.0, 50.0, 0.0)).length() < 1.0e-4);

        // Add higher-priority Override wind field that replaces lower priorities.
        solver.upsert_wind_field(
            WindForceField::directional(EnvironmentZoneId(3), shape, Vec3::Z, 75.0)
                .with_priority(10)
                .with_blend_mode(ZoneBlendMode::Override),
        );
        let r2 = solver.step(&[body]);
        let f2 = r2.force_for(EnvironmentBodyId(1)).expect("force");
        assert!((f2.wind_force - Vec3::new(0.0, 0.0, 75.0)).length() < 1.0e-4);
        assert_eq!(f2.active_wind_zones, vec![EnvironmentZoneId(3)]);
    }

    #[test]
    fn non_finite_negative_density_zero_volume_and_extreme_speed_are_sanitized() {
        let mut solver = EnvironmentForceSolver::default();
        let bad_fluid = FluidVolume::new(
            EnvironmentZoneId(1),
            VolumeShape::oriented_box(
                Vec3::new(f32::NAN, 0.0, f32::INFINITY),
                Vec3::new(-5.0, 10.0, 10.0),
                Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
            ),
            f32::INFINITY,
        )
        .with_density(-500.0)
        .with_drag(f32::NAN, f32::INFINITY, -2.0);
        assert!(solver.upsert_fluid_volume(bad_fluid));

        let valid_fluid = FluidVolume::new(
            EnvironmentZoneId(2),
            VolumeShape::aabb(Vec3::ZERO, Vec3::splat(50.0)),
            10.0,
        )
        .with_density(1_000.0)
        .with_drag(5.0, 2.0, 1.5);
        assert!(!solver.upsert_fluid_volume(valid_fluid));

        let extreme_body = EnvironmentBodySample::new(
            EnvironmentBodyId(7),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::splat(0.5),
        )
        .with_volume(0.0)
        .with_linear_velocity(Vec3::new(1.0e20, f32::NAN, f32::NEG_INFINITY))
        .with_angular_velocity(Vec3::new(f32::INFINITY, -1.0e12, 0.0))
        .with_rotation(det_quat_from_axis_angle(Vec3::Z, 0.35));

        let report = solver.step(&[extreme_body]);
        let force = report.force_for(EnvironmentBodyId(7)).expect("force");
        assert!(force.net_force.is_finite());
        assert!(force.net_torque.is_finite());
        assert_eq!(force.buoyancy_force, Vec3::ZERO);
        assert!(force.net_force.length() <= MAX_NET_FORCE + 1.0);
        assert!(force.net_torque.length() <= MAX_NET_TORQUE + 1.0);
        assert!(report.sanitized_count > 0);
    }
}
