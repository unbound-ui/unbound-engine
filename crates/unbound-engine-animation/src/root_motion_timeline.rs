use std::collections::BTreeMap;
use std::f32::consts::TAU;
use std::fmt;

use glam::{Quat, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::clip::AnimationClip;
use crate::event_track::{AnimationEvent, AnimationEventTrack, EventTriggerCursor};
use crate::root_motion::{
    RootMotionConfig, RootMotionDelta, RootMotionKccHandoff, extract_clip_root_motion,
    extract_yaw_radians, wrap_angle_radians,
};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe};

pub const DEFAULT_TIMELINE_HISTORY_TICKS: usize = 128;
pub const MAX_TIMELINE_HISTORY_TICKS: usize = 4096;

const EPSILON: f32 = 1e-6;
const SNAP_RATIO_EPS: f32 = 1e-5;

#[inline]
fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() {
        if v == 0.0 { 0.0 } else { v }
    } else {
        0.0
    }
}

#[inline]
fn sanitize_non_negative_f32(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(sanitize_f32(v.x), sanitize_f32(v.y), sanitize_f32(v.z))
}

#[inline]
fn sanitize_optional_positive_f32(v: Option<f32>) -> Option<f32> {
    v.filter(|&val| val.is_finite() && val > 0.0)
}

#[must_use]
pub fn canonicalize_unit_quat(q: Quat) -> Quat {
    let n = normalize_quat_safe(q);
    let neg = n.w < 0.0
        || (n.w == 0.0 && (n.x < 0.0 || (n.x == 0.0 && (n.y < 0.0 || (n.y == 0.0 && n.z < 0.0)))));
    let signed = if neg { -n } else { n };
    Quat::from_xyzw(
        sanitize_f32(signed.x),
        sanitize_f32(signed.y),
        sanitize_f32(signed.z),
        sanitize_f32(signed.w),
    )
}

#[inline]
fn hash_vec3(hasher: &mut Blake3Hasher, v: Vec3) {
    let clean = sanitize_vec3(v);
    hasher.write_f32(clean.x);
    hasher.write_f32(clean.y);
    hasher.write_f32(clean.z);
}

#[inline]
fn hash_quat(hasher: &mut Blake3Hasher, q: Quat) {
    let clean = canonicalize_unit_quat(q);
    hasher.write_f32(clean.x);
    hasher.write_f32(clean.y);
    hasher.write_f32(clean.z);
    hasher.write_f32(clean.w);
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootMotionRotationMode {
    #[default]
    YawOnly,
    Full3D,
    Disabled,
}

impl RootMotionRotationMode {
    #[inline]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::YawOnly => 1,
            Self::Full3D => 2,
            Self::Disabled => 3,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootMotionBlendMode {
    #[default]
    NormalizedWeighted,
    Additive,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionExtractionPolicy {
    pub config: RootMotionConfig,
    pub rotation_mode: RootMotionRotationMode,
    pub translation_scale: Vec3,
    pub rotation_scale: f32,
    pub max_linear_step: Option<f32>,
    pub max_angular_step_rad: Option<f32>,
}

impl RootMotionExtractionPolicy {
    #[must_use]
    pub const fn new(root_joint_index: usize) -> Self {
        Self::from_config(RootMotionConfig::new(root_joint_index))
    }

    #[must_use]
    pub const fn from_config(config: RootMotionConfig) -> Self {
        Self {
            config,
            rotation_mode: RootMotionRotationMode::YawOnly,
            translation_scale: Vec3::ONE,
            rotation_scale: 1.0,
            max_linear_step: None,
            max_angular_step_rad: None,
        }
    }

    #[must_use]
    pub const fn with_rotation_mode(mut self, mode: RootMotionRotationMode) -> Self {
        self.rotation_mode = mode;
        self
    }

    #[must_use]
    pub fn with_translation_scale(mut self, scale: Vec3) -> Self {
        self.translation_scale = sanitize_vec3(scale);
        self
    }

    #[must_use]
    pub fn with_rotation_scale(mut self, scale: f32) -> Self {
        self.rotation_scale = sanitize_f32(scale);
        self
    }

    #[must_use]
    pub fn with_max_linear_step(mut self, max_step: Option<f32>) -> Self {
        self.max_linear_step = sanitize_optional_positive_f32(max_step);
        self
    }

    #[must_use]
    pub fn with_max_angular_step_rad(mut self, max_step_rad: Option<f32>) -> Self {
        self.max_angular_step_rad = sanitize_optional_positive_f32(max_step_rad);
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            config: self.config,
            rotation_mode: self.rotation_mode,
            translation_scale: sanitize_vec3(self.translation_scale),
            rotation_scale: sanitize_f32(self.rotation_scale),
            max_linear_step: sanitize_optional_positive_f32(self.max_linear_step),
            max_angular_step_rad: sanitize_optional_positive_f32(self.max_angular_step_rad),
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        let clean = self.sanitized();
        hasher.write_u64(clean.config.root_joint_index as u64);
        hasher.write_bool(clean.config.extract_translation_xz);
        hasher.write_bool(clean.config.extract_translation_y);
        hasher.write_bool(clean.config.extract_yaw);
        hasher.write_u32(clean.rotation_mode.hash_tag());
        hash_vec3(hasher, clean.translation_scale);
        hasher.write_f32(clean.rotation_scale);
        hasher.write_bool(clean.max_linear_step.is_some());
        hasher.write_f32(clean.max_linear_step.unwrap_or(0.0));
        hasher.write_bool(clean.max_angular_step_rad.is_some());
        hasher.write_f32(clean.max_angular_step_rad.unwrap_or(0.0));
    }
}

impl Default for RootMotionExtractionPolicy {
    fn default() -> Self {
        Self::new(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionTransformDelta {
    pub delta_translation: Vec3,
    pub delta_yaw: f32,
    pub delta_rotation: Quat,
}

impl RootMotionTransformDelta {
    pub const ZERO: Self = Self {
        delta_translation: Vec3::ZERO,
        delta_yaw: 0.0,
        delta_rotation: Quat::IDENTITY,
    };

    #[must_use]
    pub fn from_yaw(delta_translation: Vec3, delta_yaw: f32) -> Self {
        let t = sanitize_vec3(delta_translation);
        let yaw = sanitize_f32(delta_yaw);
        Self {
            delta_translation: t,
            delta_yaw: yaw,
            delta_rotation: canonicalize_unit_quat(Quat::from_rotation_y(yaw)),
        }
    }

    #[must_use]
    pub fn from_full_3d(delta_translation: Vec3, delta_rotation: Quat) -> Self {
        let t = sanitize_vec3(delta_translation);
        let q = canonicalize_unit_quat(delta_rotation);
        let yaw = extract_yaw_radians(q);
        Self {
            delta_translation: t,
            delta_yaw: sanitize_f32(yaw),
            delta_rotation: q,
        }
    }

    #[must_use]
    pub fn from_root_motion_delta(delta: RootMotionDelta) -> Self {
        let clean = delta.sanitized();
        Self::from_yaw(clean.delta_translation, clean.delta_yaw)
    }

    #[must_use]
    pub fn to_root_motion_delta(&self) -> RootMotionDelta {
        let clean = self.sanitized();
        RootMotionDelta::new(clean.delta_translation, clean.delta_yaw)
    }

    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.delta_translation.is_finite()
            && self.delta_yaw.is_finite()
            && self.delta_rotation.is_finite()
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            delta_translation: sanitize_vec3(self.delta_translation),
            delta_yaw: sanitize_f32(self.delta_yaw),
            delta_rotation: canonicalize_unit_quat(self.delta_rotation),
        }
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        let clean = self.sanitized();
        let angle = clean.delta_rotation.angle_between(Quat::IDENTITY);
        clean.delta_translation.length_squared() <= 1e-12
            && clean.delta_yaw.abs() <= EPSILON
            && angle <= EPSILON
    }

    #[must_use]
    pub fn scaled(self, factor: f32) -> Self {
        let s = sanitize_f32(factor);
        if s == 0.0 {
            return Self::ZERO;
        }
        let clean = self.sanitized();
        let scaled_t = sanitize_vec3(clean.delta_translation * s);
        let scaled_yaw = sanitize_f32(clean.delta_yaw * s);
        let (axis, angle) = clean.delta_rotation.to_axis_angle();
        let scaled_q = if axis.is_finite() && axis.length_squared() > 1e-12 && angle.is_finite() {
            canonicalize_unit_quat(Quat::from_axis_angle(axis.normalize(), angle * s))
        } else {
            canonicalize_unit_quat(Quat::from_rotation_y(scaled_yaw))
        };
        Self {
            delta_translation: scaled_t,
            delta_yaw: scaled_yaw,
            delta_rotation: scaled_q,
        }
    }

    #[must_use]
    pub fn compose(self, next: Self) -> Self {
        let lhs = self.sanitized();
        let rhs = next.sanitized();
        let combined_t =
            sanitize_vec3(lhs.delta_translation + lhs.delta_rotation * rhs.delta_translation);
        let combined_q = canonicalize_unit_quat(lhs.delta_rotation * rhs.delta_rotation);
        let combined_yaw = sanitize_f32(lhs.delta_yaw + rhs.delta_yaw);
        Self {
            delta_translation: combined_t,
            delta_yaw: combined_yaw,
            delta_rotation: combined_q,
        }
    }

    #[must_use]
    pub fn to_kcc_handoff(&self, entity_rotation: Quat) -> RootMotionKccHandoff {
        let clean = self.sanitized();
        let base_rot = canonicalize_unit_quat(entity_rotation);
        let world_translation = sanitize_vec3(base_rot * clean.delta_translation);
        let world_horizontal_translation = Vec3::new(world_translation.x, 0.0, world_translation.z);
        let next_rotation = canonicalize_unit_quat(base_rot * clean.delta_rotation);
        RootMotionKccHandoff {
            world_translation,
            world_horizontal_translation,
            delta_yaw: clean.delta_yaw,
            next_rotation,
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        let clean = self.sanitized();
        hash_vec3(hasher, clean.delta_translation);
        hasher.write_f32(clean.delta_yaw);
        hash_quat(hasher, clean.delta_rotation);
    }
}

impl Default for RootMotionTransformDelta {
    fn default() -> Self {
        Self::ZERO
    }
}

fn scale_quat_angle(q: Quat, scale: f32) -> Quat {
    let s = sanitize_f32(scale);
    if s == 0.0 {
        return Quat::IDENTITY;
    }
    let clean = canonicalize_unit_quat(q);
    let (axis, angle) = clean.to_axis_angle();
    if !axis.is_finite() || axis.length_squared() <= 1e-12 || !angle.is_finite() || angle <= EPSILON
    {
        return Quat::IDENTITY;
    }
    canonicalize_unit_quat(Quat::from_axis_angle(axis.normalize(), angle * s))
}

fn clamp_delta_by_policy(
    raw_translation: Vec3,
    raw_yaw: f32,
    raw_rotation: Quat,
    policy: &RootMotionExtractionPolicy,
) -> RootMotionTransformDelta {
    let clean_policy = policy.sanitized();
    let masked_t = Vec3::new(
        if clean_policy.config.extract_translation_xz {
            sanitize_f32(raw_translation.x) * clean_policy.translation_scale.x
        } else {
            0.0
        },
        if clean_policy.config.extract_translation_y {
            sanitize_f32(raw_translation.y) * clean_policy.translation_scale.y
        } else {
            0.0
        },
        if clean_policy.config.extract_translation_xz {
            sanitize_f32(raw_translation.z) * clean_policy.translation_scale.z
        } else {
            0.0
        },
    );
    let clamped_t = if let Some(max_len) = clean_policy.max_linear_step {
        let len = masked_t.length();
        if len > max_len && len > EPSILON {
            sanitize_vec3(masked_t * (max_len / len))
        } else {
            sanitize_vec3(masked_t)
        }
    } else {
        sanitize_vec3(masked_t)
    };

    match clean_policy.rotation_mode {
        RootMotionRotationMode::Disabled => RootMotionTransformDelta {
            delta_translation: clamped_t,
            delta_yaw: 0.0,
            delta_rotation: Quat::IDENTITY,
        },
        RootMotionRotationMode::YawOnly => {
            if !clean_policy.config.extract_yaw {
                return RootMotionTransformDelta {
                    delta_translation: clamped_t,
                    delta_yaw: 0.0,
                    delta_rotation: Quat::IDENTITY,
                };
            }
            let mut yaw = sanitize_f32(raw_yaw * clean_policy.rotation_scale);
            if let Some(max_ang) = clean_policy.max_angular_step_rad {
                yaw = yaw.clamp(-max_ang, max_ang);
            }
            RootMotionTransformDelta::from_yaw(clamped_t, yaw)
        }
        RootMotionRotationMode::Full3D => {
            let mut q = scale_quat_angle(raw_rotation, clean_policy.rotation_scale);
            if let Some(max_ang) = clean_policy.max_angular_step_rad {
                let (axis, angle) = q.to_axis_angle();
                if axis.is_finite() && axis.length_squared() > 1e-12 && angle > max_ang {
                    q = canonicalize_unit_quat(Quat::from_axis_angle(axis.normalize(), max_ang));
                }
            }
            let yaw = if clean_policy.config.extract_yaw {
                extract_yaw_radians(q)
            } else {
                0.0
            };
            RootMotionTransformDelta {
                delta_translation: clamped_t,
                delta_yaw: sanitize_f32(yaw),
                delta_rotation: q,
            }
        }
    }
}

#[must_use]
pub fn extract_pose_pair_root_motion(
    prev_root: JointTransform,
    next_root: JointTransform,
    policy: &RootMotionExtractionPolicy,
) -> RootMotionTransformDelta {
    let p0 = prev_root.sanitized();
    let p1 = next_root.sanitized();
    let raw_t = p1.translation - p0.translation;
    let q0 = canonicalize_unit_quat(p0.rotation);
    let q1 = canonicalize_unit_quat(p1.rotation);
    let raw_q = canonicalize_unit_quat(q1 * q0.conjugate());
    let raw_yaw = wrap_angle_radians(extract_yaw_radians(q1) - extract_yaw_radians(q0));
    clamp_delta_by_policy(raw_t, raw_yaw, raw_q, policy)
}

fn quat_pow_u32(mut base: Quat, mut exp: u32) -> Quat {
    let mut acc = Quat::IDENTITY;
    base = canonicalize_unit_quat(base);
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = canonicalize_unit_quat(acc * base);
        }
        exp >>= 1;
        if exp > 0 {
            base = canonicalize_unit_quat(base * base);
        }
    }
    acc
}

#[must_use]
pub fn extract_clip_root_motion_with_policy(
    clip: &AnimationClip,
    skeleton: &Skeleton,
    policy: &RootMotionExtractionPolicy,
    prev_time: f32,
    dt: f32,
    speed: f32,
    looping: bool,
) -> RootMotionTransformDelta {
    let clean_policy = policy.sanitized();
    if clean_policy.rotation_mode != RootMotionRotationMode::Full3D {
        let base = extract_clip_root_motion(
            clip,
            skeleton,
            clean_policy.config,
            prev_time,
            dt,
            speed,
            looping,
        );
        return clamp_delta_by_policy(
            base.delta_translation,
            base.delta_yaw,
            base.delta_rotation,
            &clean_policy,
        );
    }

    if !clip.duration.is_finite()
        || clip.duration <= 0.0
        || !dt.is_finite()
        || dt <= 0.0
        || !speed.is_finite()
        || speed == 0.0
        || !prev_time.is_finite()
        || clean_policy.config.root_joint_index >= skeleton.joint_count()
    {
        return RootMotionTransformDelta::ZERO;
    }

    let duration = clip.duration;
    let clamped_prev = prev_time.clamp(0.0, duration);
    let step = dt * speed;
    let raw_next = clamped_prev + step;
    if !step.is_finite() || !raw_next.is_finite() {
        return RootMotionTransformDelta::ZERO;
    }

    let joint_idx = clean_policy.config.root_joint_index;
    let sample = |t: f32| {
        clip.sample_joint_clamped(skeleton, joint_idx, t)
            .sanitized()
    };
    let snap_eps = SNAP_RATIO_EPS * duration.max(1.0);

    if looping && speed > 0.0 && raw_next >= duration {
        let raw_loops = (raw_next / duration).floor().max(1.0);
        if !raw_loops.is_finite() || raw_loops > (u32::MAX as f32) {
            return RootMotionTransformDelta::ZERO;
        }
        let mut full_loops = raw_loops as u32;
        let rem = raw_next.rem_euclid(duration);
        let cur_t = if step > snap_eps * 2.0 && rem <= snap_eps {
            0.0
        } else if step > snap_eps * 2.0 && (duration - rem) <= snap_eps {
            full_loops = full_loops.saturating_add(1);
            0.0
        } else {
            rem
        };

        let p_prev = sample(clamped_prev);
        let p_start = sample(0.0);
        let p_end = sample(duration);
        let p_cur = sample(cur_t);

        let middle_cycles = full_loops.saturating_sub(1);
        let delta_t = (p_end.translation - p_prev.translation)
            + (p_end.translation - p_start.translation) * (middle_cycles as f32)
            + (p_cur.translation - p_start.translation);

        let q_seg1 = canonicalize_unit_quat(p_end.rotation * p_prev.rotation.conjugate());
        let q_cycle = canonicalize_unit_quat(p_end.rotation * p_start.rotation.conjugate());
        let q_mid = quat_pow_u32(q_cycle, middle_cycles);
        let q_seg2 = canonicalize_unit_quat(p_cur.rotation * p_start.rotation.conjugate());
        let delta_q = canonicalize_unit_quat(q_seg2 * q_mid * q_seg1);
        let delta_yaw = extract_yaw_radians(delta_q);
        return clamp_delta_by_policy(delta_t, delta_yaw, delta_q, &clean_policy);
    }

    if looping && speed < 0.0 && raw_next < 0.0 {
        let total_past_zero = -raw_next;
        let abs_step = -step;
        let raw_cycles = (total_past_zero / duration).floor().max(0.0);
        if !raw_cycles.is_finite() || raw_cycles > (u32::MAX as f32) {
            return RootMotionTransformDelta::ZERO;
        }
        let mut full_cycles_past_zero = raw_cycles as u32;
        let rem_past_zero = (total_past_zero - (full_cycles_past_zero as f32) * duration).max(0.0);

        let p_prev = sample(clamped_prev);
        let p_start = sample(0.0);
        let p_end = sample(duration);

        let seg1_t = p_start.translation - p_prev.translation;
        let cycle_t = p_start.translation - p_end.translation;
        let q_seg1 = canonicalize_unit_quat(p_start.rotation * p_prev.rotation.conjugate());
        let q_cycle = canonicalize_unit_quat(p_start.rotation * p_end.rotation.conjugate());

        let (seg2_t, q_seg2) = if rem_past_zero <= snap_eps {
            (Vec3::ZERO, Quat::IDENTITY)
        } else if abs_step > snap_eps * 2.0 && (duration - rem_past_zero) <= snap_eps {
            full_cycles_past_zero = full_cycles_past_zero.saturating_add(1);
            (Vec3::ZERO, Quat::IDENTITY)
        } else {
            let cur_t = (duration - rem_past_zero).clamp(0.0, duration);
            let p_cur = sample(cur_t);
            (
                p_cur.translation - p_end.translation,
                canonicalize_unit_quat(p_cur.rotation * p_end.rotation.conjugate()),
            )
        };

        let delta_t = seg1_t + cycle_t * (full_cycles_past_zero as f32) + seg2_t;
        let q_mid = quat_pow_u32(q_cycle, full_cycles_past_zero);
        let delta_q = canonicalize_unit_quat(q_seg2 * q_mid * q_seg1);
        let delta_yaw = extract_yaw_radians(delta_q);
        return clamp_delta_by_policy(delta_t, delta_yaw, delta_q, &clean_policy);
    }

    let next_t =
        if looping && speed > 0.0 && step > snap_eps * 2.0 && (duration - raw_next) <= snap_eps {
            duration
        } else {
            raw_next.clamp(0.0, duration)
        };
    let p_prev = sample(clamped_prev);
    let p_next = sample(next_t);
    extract_pose_pair_root_motion(p_prev, p_next, &clean_policy)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WeightedRootMotionContribution {
    pub source_id: u64,
    pub weight: f32,
    pub delta: RootMotionTransformDelta,
}

impl WeightedRootMotionContribution {
    #[must_use]
    pub fn new(source_id: u64, weight: f32, delta: RootMotionTransformDelta) -> Self {
        Self {
            source_id,
            weight: sanitize_non_negative_f32(weight),
            delta: delta.sanitized(),
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.source_id);
        hasher.write_f32(sanitize_non_negative_f32(self.weight));
        self.delta.hash_into(hasher);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RootMotionAccumulator {
    world_position: Vec3,
    world_rotation: Quat,
    total_local_translation: Vec3,
    total_yaw: f32,
    total_path_length: f32,
    pending_step_delta: RootMotionTransformDelta,
    step_count: u64,
    pending_contributions: BTreeMap<u64, WeightedRootMotionContribution>,
}

impl Default for RootMotionAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl RootMotionAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::at_world_pose(Vec3::ZERO, Quat::IDENTITY)
    }

    #[must_use]
    pub fn at_world_pose(world_position: Vec3, world_rotation: Quat) -> Self {
        Self {
            world_position: sanitize_vec3(world_position),
            world_rotation: canonicalize_unit_quat(world_rotation),
            total_local_translation: Vec3::ZERO,
            total_yaw: 0.0,
            total_path_length: 0.0,
            pending_step_delta: RootMotionTransformDelta::ZERO,
            step_count: 0,
            pending_contributions: BTreeMap::new(),
        }
    }

    pub fn reset_at(&mut self, world_position: Vec3, world_rotation: Quat) {
        self.world_position = sanitize_vec3(world_position);
        self.world_rotation = canonicalize_unit_quat(world_rotation);
        self.total_local_translation = Vec3::ZERO;
        self.total_yaw = 0.0;
        self.total_path_length = 0.0;
        self.pending_step_delta = RootMotionTransformDelta::ZERO;
        self.step_count = 0;
        self.pending_contributions.clear();
    }

    #[inline]
    #[must_use]
    pub const fn world_position(&self) -> Vec3 {
        self.world_position
    }

    #[inline]
    #[must_use]
    pub const fn world_rotation(&self) -> Quat {
        self.world_rotation
    }

    #[inline]
    #[must_use]
    pub const fn total_local_translation(&self) -> Vec3 {
        self.total_local_translation
    }

    #[inline]
    #[must_use]
    pub const fn total_yaw(&self) -> f32 {
        self.total_yaw
    }

    #[inline]
    #[must_use]
    pub const fn total_path_length(&self) -> f32 {
        self.total_path_length
    }

    #[inline]
    #[must_use]
    pub const fn pending_step_delta(&self) -> RootMotionTransformDelta {
        self.pending_step_delta
    }

    #[inline]
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    #[inline]
    #[must_use]
    pub fn pending_contribution_count(&self) -> usize {
        self.pending_contributions.len()
    }

    pub fn push_contribution(
        &mut self,
        source_id: u64,
        weight: f32,
        delta: RootMotionTransformDelta,
    ) {
        let clean = WeightedRootMotionContribution::new(source_id, weight, delta);
        self.pending_contributions.insert(source_id, clean);
    }

    pub fn clear_contributions(&mut self) {
        self.pending_contributions.clear();
    }

    pub fn resolve_contributions(&mut self, mode: RootMotionBlendMode) -> RootMotionTransformDelta {
        let blended = blend_weighted_root_motion(self.pending_contributions.values(), mode);
        self.pending_contributions.clear();
        self.accumulate_delta(blended);
        blended
    }

    pub fn accumulate_delta(&mut self, delta: RootMotionTransformDelta) -> RootMotionKccHandoff {
        let clean = delta.sanitized();
        let handoff = clean.to_kcc_handoff(self.world_rotation);
        self.world_position = sanitize_vec3(self.world_position + handoff.world_translation);
        self.world_rotation = canonicalize_unit_quat(handoff.next_rotation);
        self.total_local_translation =
            sanitize_vec3(self.total_local_translation + clean.delta_translation);
        self.total_yaw = sanitize_f32(self.total_yaw + clean.delta_yaw);
        self.total_path_length =
            sanitize_non_negative_f32(self.total_path_length + handoff.world_translation.length());
        self.pending_step_delta = self.pending_step_delta.compose(clean);
        self.step_count = self.step_count.saturating_add(1);
        handoff
    }

    pub fn take_pending_step_delta(&mut self) -> RootMotionTransformDelta {
        let out = self.pending_step_delta;
        self.pending_step_delta = RootMotionTransformDelta::ZERO;
        out
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.animation.root_motion_accumulator.v1");
        self.hash_into(&mut hasher);
        hasher.finalize()
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hash_vec3(hasher, self.world_position);
        hash_quat(hasher, self.world_rotation);
        hash_vec3(hasher, self.total_local_translation);
        hasher.write_f32(sanitize_f32(self.total_yaw));
        hasher.write_f32(sanitize_non_negative_f32(self.total_path_length));
        self.pending_step_delta.hash_into(hasher);
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.pending_contributions.len() as u64);
        for item in self.pending_contributions.values() {
            item.hash_into(hasher);
        }
    }
}

#[must_use]
pub fn blend_weighted_root_motion<'a, I>(
    contributions: I,
    mode: RootMotionBlendMode,
) -> RootMotionTransformDelta
where
    I: IntoIterator<Item = &'a WeightedRootMotionContribution>,
{
    let mut ordered: BTreeMap<u64, WeightedRootMotionContribution> = BTreeMap::new();
    for item in contributions {
        ordered.insert(
            item.source_id,
            WeightedRootMotionContribution::new(item.source_id, item.weight, item.delta),
        );
    }

    let mut total_weight = 0.0_f32;
    for item in ordered.values() {
        total_weight += item.weight;
    }
    if !total_weight.is_finite() || total_weight <= EPSILON {
        return RootMotionTransformDelta::ZERO;
    }

    let inv_norm = match mode {
        RootMotionBlendMode::NormalizedWeighted => 1.0 / total_weight,
        RootMotionBlendMode::Additive => 1.0,
    };

    let mut acc_translation = Vec3::ZERO;
    let mut acc_yaw = 0.0_f32;
    let mut acc_rot_vec = Vec3::ZERO;
    let mut has_full_3d_rot = false;

    for item in ordered.values() {
        if item.weight <= EPSILON {
            continue;
        }
        let w = item.weight * inv_norm;
        let clean = item.delta.sanitized();
        acc_translation += clean.delta_translation * w;
        acc_yaw += clean.delta_yaw * w;

        let yaw_only_q = canonicalize_unit_quat(Quat::from_rotation_y(clean.delta_yaw));
        if clean.delta_rotation.angle_between(yaw_only_q) > 1e-4 {
            has_full_3d_rot = true;
        }
        let (axis, angle) = clean.delta_rotation.to_axis_angle();
        if axis.is_finite() && axis.length_squared() > 1e-12 && angle.is_finite() {
            acc_rot_vec += axis.normalize() * (angle * w);
        }
    }

    let final_t = sanitize_vec3(acc_translation);
    let final_yaw = sanitize_f32(acc_yaw);
    if has_full_3d_rot {
        let ang = acc_rot_vec.length();
        let q = if ang.is_finite() && ang > EPSILON {
            canonicalize_unit_quat(Quat::from_axis_angle(acc_rot_vec / ang, ang))
        } else {
            Quat::IDENTITY
        };
        RootMotionTransformDelta {
            delta_translation: final_t,
            delta_yaw: final_yaw,
            delta_rotation: q,
        }
    } else {
        RootMotionTransformDelta::from_yaw(final_t, final_yaw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMotionTimelineError {
    TargetTickInFuture {
        target_tick: u64,
        current_tick: u64,
    },
    TargetTickOutOfHistory {
        target_tick: u64,
        oldest_tick: u64,
        current_tick: u64,
    },
}

impl fmt::Display for RootMotionTimelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetTickInFuture {
                target_tick,
                current_tick,
            } => write!(
                f,
                "cannot rollback to future tick {target_tick} (current tick is {current_tick})"
            ),
            Self::TargetTickOutOfHistory {
                target_tick,
                oldest_tick,
                current_tick,
            } => write!(
                f,
                "cannot rollback to tick {target_tick}: history covers [{oldest_tick}, {current_tick}]"
            ),
        }
    }
}

impl std::error::Error for RootMotionTimelineError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimelineStepInput {
    pub dt: f32,
    pub speed: f32,
}

impl TimelineStepInput {
    #[must_use]
    pub fn new(dt: f32, speed: f32) -> Self {
        Self {
            dt: sanitize_non_negative_f32(dt),
            speed: sanitize_f32(speed),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineEventRecord {
    pub tick: u64,
    pub clip_time_before: f32,
    pub clip_time_after: f32,
    pub event: AnimationEvent,
}

impl TimelineEventRecord {
    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_f32(sanitize_non_negative_f32(self.clip_time_before));
        hasher.write_f32(sanitize_non_negative_f32(self.clip_time_after));
        self.event.hash_into(hasher);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineStepOutput {
    pub tick: u64,
    pub clip_time_before: f32,
    pub clip_time_after: f32,
    pub root_motion: RootMotionTransformDelta,
    pub kcc_handoff: RootMotionKccHandoff,
    pub events: Vec<TimelineEventRecord>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineCheckpoint {
    pub tick: u64,
    pub clip_time: f32,
    pub loop_count: u64,
    pub accumulator: RootMotionAccumulator,
    pub event_cursor: EventTriggerCursor,
    pub emitted_events: Vec<TimelineEventRecord>,
}

impl TimelineCheckpoint {
    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_f32(sanitize_non_negative_f32(self.clip_time));
        hasher.write_u64(self.loop_count);
        self.accumulator.hash_into(hasher);
        hasher.write_bytes(&self.event_cursor.blake3_hash());
        hasher.write_u64(self.emitted_events.len() as u64);
        for rec in &self.emitted_events {
            rec.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RollbackReport {
    pub from_tick: u64,
    pub to_tick: u64,
    pub reverted_ticks: u64,
    pub reverted_event_count: usize,
    pub reverted_events: Vec<TimelineEventRecord>,
    pub reverted_world_translation: Vec3,
    pub reverted_yaw: f32,
    pub restored_state_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionTimelineConfig {
    pub policy: RootMotionExtractionPolicy,
    pub looping: bool,
    pub max_history_ticks: usize,
    pub initial_world_position: Vec3,
    pub initial_world_rotation: Quat,
}

impl RootMotionTimelineConfig {
    #[must_use]
    pub const fn new(root_joint_index: usize) -> Self {
        Self {
            policy: RootMotionExtractionPolicy::new(root_joint_index),
            looping: true,
            max_history_ticks: DEFAULT_TIMELINE_HISTORY_TICKS,
            initial_world_position: Vec3::ZERO,
            initial_world_rotation: Quat::IDENTITY,
        }
    }

    #[must_use]
    pub fn with_policy(mut self, policy: RootMotionExtractionPolicy) -> Self {
        self.policy = policy.sanitized();
        self
    }

    #[must_use]
    pub const fn with_looping(mut self, looping: bool) -> Self {
        self.looping = looping;
        self
    }

    #[must_use]
    pub const fn with_max_history_ticks(mut self, max_history_ticks: usize) -> Self {
        self.max_history_ticks = max_history_ticks;
        self
    }

    #[must_use]
    pub fn with_initial_world_pose(mut self, position: Vec3, rotation: Quat) -> Self {
        self.initial_world_position = sanitize_vec3(position);
        self.initial_world_rotation = canonicalize_unit_quat(rotation);
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            policy: self.policy.sanitized(),
            looping: self.looping,
            max_history_ticks: self.max_history_ticks.clamp(1, MAX_TIMELINE_HISTORY_TICKS),
            initial_world_position: sanitize_vec3(self.initial_world_position),
            initial_world_rotation: canonicalize_unit_quat(self.initial_world_rotation),
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        let clean = self.sanitized();
        clean.policy.hash_into(hasher);
        hasher.write_bool(clean.looping);
        hasher.write_u64(clean.max_history_ticks as u64);
        hash_vec3(hasher, clean.initial_world_position);
        hash_quat(hasher, clean.initial_world_rotation);
    }
}

impl Default for RootMotionTimelineConfig {
    fn default() -> Self {
        Self::new(0)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RootMotionTimelineSnapshot {
    pub config: RootMotionTimelineConfig,
    pub current_tick: u64,
    pub clip_time: f32,
    pub loop_count: u64,
    pub accumulator: RootMotionAccumulator,
    pub event_cursor: EventTriggerCursor,
    pub history: Vec<TimelineCheckpoint>,
}

impl RootMotionTimelineSnapshot {
    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.animation.root_motion_timeline.v1");
        self.config.hash_into(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_f32(sanitize_non_negative_f32(self.clip_time));
        hasher.write_u64(self.loop_count);
        self.accumulator.hash_into(&mut hasher);
        hasher.write_bytes(&self.event_cursor.blake3_hash());
        hasher.write_u64(self.history.len() as u64);
        for checkpoint in &self.history {
            checkpoint.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone)]
pub struct RootMotionTimelineSolver {
    config: RootMotionTimelineConfig,
    current_tick: u64,
    clip_time: f32,
    loop_count: u64,
    accumulator: RootMotionAccumulator,
    event_cursor: EventTriggerCursor,
    history: BTreeMap<u64, TimelineCheckpoint>,
}

impl RootMotionTimelineSolver {
    #[must_use]
    pub fn new(config: RootMotionTimelineConfig) -> Self {
        let clean = config.sanitized();
        let accumulator = RootMotionAccumulator::at_world_pose(
            clean.initial_world_position,
            clean.initial_world_rotation,
        );
        let event_cursor = EventTriggerCursor::new(clean.looping);
        let mut solver = Self {
            config: clean,
            current_tick: 0,
            clip_time: 0.0,
            loop_count: 0,
            accumulator,
            event_cursor,
            history: BTreeMap::new(),
        };
        solver.record_checkpoint(Vec::new());
        solver
    }

    #[inline]
    #[must_use]
    pub const fn config(&self) -> &RootMotionTimelineConfig {
        &self.config
    }

    #[inline]
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[inline]
    #[must_use]
    pub const fn clip_time(&self) -> f32 {
        self.clip_time
    }

    #[inline]
    #[must_use]
    pub const fn loop_count(&self) -> u64 {
        self.loop_count
    }

    #[inline]
    #[must_use]
    pub const fn accumulator(&self) -> &RootMotionAccumulator {
        &self.accumulator
    }

    #[inline]
    #[must_use]
    pub const fn accumulator_mut(&mut self) -> &mut RootMotionAccumulator {
        &mut self.accumulator
    }

    #[inline]
    #[must_use]
    pub const fn event_cursor(&self) -> &EventTriggerCursor {
        &self.event_cursor
    }

    #[inline]
    #[must_use]
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    #[must_use]
    pub fn oldest_history_tick(&self) -> u64 {
        self.history
            .keys()
            .next()
            .copied()
            .unwrap_or(self.current_tick)
    }

    pub fn set_policy(&mut self, policy: RootMotionExtractionPolicy) {
        self.config.policy = policy.sanitized();
    }

    pub fn set_looping(&mut self, looping: bool) {
        self.config.looping = looping;
        self.event_cursor.set_looping(looping);
    }

    pub fn step_clip(
        &mut self,
        clip: &AnimationClip,
        skeleton: &Skeleton,
        track: &AnimationEventTrack,
        dt: f32,
        speed: f32,
    ) -> TimelineStepOutput {
        let safe_dt = sanitize_non_negative_f32(dt);
        let safe_speed = sanitize_f32(speed);
        let prev_time = self.clip_time;

        let rm_delta = extract_clip_root_motion_with_policy(
            clip,
            skeleton,
            &self.config.policy,
            prev_time,
            safe_dt,
            safe_speed,
            self.config.looping,
        );

        let duration = sanitize_non_negative_f32(clip.duration);
        let (next_time, wraps_added) = advance_playhead_time(
            prev_time,
            duration,
            safe_dt * safe_speed,
            self.config.looping,
        );
        self.clip_time = next_time;
        self.loop_count = self.loop_count.saturating_add(wraps_added);

        self.finalize_step(track, rm_delta, prev_time, next_time, safe_dt * safe_speed)
    }

    pub fn step_custom_delta(
        &mut self,
        track: &AnimationEventTrack,
        delta: RootMotionTransformDelta,
        duration: f32,
        dt: f32,
        speed: f32,
    ) -> TimelineStepOutput {
        let safe_dt = sanitize_non_negative_f32(dt);
        let safe_speed = sanitize_f32(speed);
        let prev_time = self.clip_time;
        let safe_duration = sanitize_non_negative_f32(duration);

        let (next_time, wraps_added) = advance_playhead_time(
            prev_time,
            safe_duration,
            safe_dt * safe_speed,
            self.config.looping,
        );
        self.clip_time = next_time;
        self.loop_count = self.loop_count.saturating_add(wraps_added);

        self.finalize_step(
            track,
            delta.sanitized(),
            prev_time,
            next_time,
            safe_dt * safe_speed,
        )
    }

    fn finalize_step(
        &mut self,
        track: &AnimationEventTrack,
        rm_delta: RootMotionTransformDelta,
        clip_time_before: f32,
        clip_time_after: f32,
        signed_delta_seconds: f32,
    ) -> TimelineStepOutput {
        self.current_tick = self.current_tick.saturating_add(1);
        let tick = self.current_tick;

        let handoff = self.accumulator.accumulate_delta(rm_delta);
        let fired = self.event_cursor.advance(track, signed_delta_seconds);
        let records: Vec<TimelineEventRecord> = fired
            .into_iter()
            .map(|event| TimelineEventRecord {
                tick,
                clip_time_before,
                clip_time_after,
                event,
            })
            .collect();

        self.record_checkpoint(records.clone());
        let state_hash = self.blake3_state_hash();

        TimelineStepOutput {
            tick,
            clip_time_before,
            clip_time_after,
            root_motion: rm_delta,
            kcc_handoff: handoff,
            events: records,
            state_hash,
        }
    }

    fn record_checkpoint(&mut self, emitted_events: Vec<TimelineEventRecord>) {
        let checkpoint = TimelineCheckpoint {
            tick: self.current_tick,
            clip_time: self.clip_time,
            loop_count: self.loop_count,
            accumulator: self.accumulator.clone(),
            event_cursor: self.event_cursor.clone(),
            emitted_events,
        };
        self.history.insert(self.current_tick, checkpoint);
        let max_entries = self.config.max_history_ticks.saturating_add(1);
        while self.history.len() > max_entries {
            if let Some(oldest_key) = self.history.keys().next().copied() {
                self.history.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    pub fn rollback_to_tick(
        &mut self,
        target_tick: u64,
    ) -> Result<RollbackReport, RootMotionTimelineError> {
        if target_tick > self.current_tick {
            return Err(RootMotionTimelineError::TargetTickInFuture {
                target_tick,
                current_tick: self.current_tick,
            });
        }

        let Some(target_checkpoint) = self.history.get(&target_tick).cloned() else {
            return Err(RootMotionTimelineError::TargetTickOutOfHistory {
                target_tick,
                oldest_tick: self.oldest_history_tick(),
                current_tick: self.current_tick,
            });
        };

        let from_tick = self.current_tick;
        let pre_rollback_pos = self.accumulator.world_position();
        let pre_rollback_yaw = self.accumulator.total_yaw();

        let mut reverted_events = Vec::new();
        let future_ticks: Vec<u64> = self
            .history
            .range((target_tick.saturating_add(1))..)
            .map(|(k, _)| *k)
            .collect();
        for tick_key in future_ticks {
            if let Some(removed) = self.history.remove(&tick_key) {
                reverted_events.extend(removed.emitted_events);
            }
        }

        self.current_tick = target_checkpoint.tick;
        self.clip_time = target_checkpoint.clip_time;
        self.loop_count = target_checkpoint.loop_count;
        self.accumulator = target_checkpoint.accumulator;
        self.event_cursor = target_checkpoint.event_cursor;

        let reverted_world_translation =
            sanitize_vec3(pre_rollback_pos - self.accumulator.world_position());
        let reverted_yaw = sanitize_f32(pre_rollback_yaw - self.accumulator.total_yaw());
        let restored_state_hash = self.blake3_state_hash();

        Ok(RollbackReport {
            from_tick,
            to_tick: target_tick,
            reverted_ticks: from_tick.saturating_sub(target_tick),
            reverted_event_count: reverted_events.len(),
            reverted_events,
            reverted_world_translation,
            reverted_yaw,
            restored_state_hash,
        })
    }

    pub fn rewind_by_ticks(
        &mut self,
        ticks: u64,
    ) -> Result<RollbackReport, RootMotionTimelineError> {
        let target_tick = self.current_tick.saturating_sub(ticks);
        self.rollback_to_tick(target_tick)
    }

    pub fn rollback_and_resimulate_clip(
        &mut self,
        target_tick: u64,
        clip: &AnimationClip,
        skeleton: &Skeleton,
        track: &AnimationEventTrack,
        inputs: &[TimelineStepInput],
    ) -> Result<(RollbackReport, Vec<TimelineStepOutput>), RootMotionTimelineError> {
        let report = self.rollback_to_tick(target_tick)?;
        let mut outputs = Vec::with_capacity(inputs.len());
        for input in inputs {
            outputs.push(self.step_clip(clip, skeleton, track, input.dt, input.speed));
        }
        Ok((report, outputs))
    }

    #[must_use]
    pub fn query_events_in_tick_range(
        &self,
        start_tick: u64,
        end_tick: u64,
    ) -> Vec<TimelineEventRecord> {
        if start_tick > end_tick {
            return Vec::new();
        }
        let mut result = Vec::new();
        for (_, checkpoint) in self.history.range(start_tick..=end_tick) {
            result.extend(checkpoint.emitted_events.iter().cloned());
        }
        result
    }

    #[must_use]
    pub fn query_events_in_time_window(
        &self,
        min_time: f32,
        max_time: f32,
    ) -> Vec<TimelineEventRecord> {
        let lo = sanitize_non_negative_f32(min_time);
        let hi = sanitize_non_negative_f32(max_time);
        if lo > hi {
            return Vec::new();
        }
        let mut result = Vec::new();
        for checkpoint in self.history.values() {
            for rec in &checkpoint.emitted_events {
                let t = rec.event.time();
                if t >= lo && t <= hi {
                    result.push(rec.clone());
                }
            }
        }
        result
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> RootMotionTimelineSnapshot {
        RootMotionTimelineSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            clip_time: self.clip_time,
            loop_count: self.loop_count,
            accumulator: self.accumulator.clone(),
            event_cursor: self.event_cursor.clone(),
            history: self.history.values().cloned().collect(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &RootMotionTimelineSnapshot) {
        self.config = snapshot.config.sanitized();
        self.current_tick = snapshot.current_tick;
        self.clip_time = sanitize_non_negative_f32(snapshot.clip_time);
        self.loop_count = snapshot.loop_count;
        self.accumulator = snapshot.accumulator.clone();
        self.event_cursor = snapshot.event_cursor.clone();
        self.history.clear();
        for cp in &snapshot.history {
            self.history.insert(cp.tick, cp.clone());
        }
        if !self.history.contains_key(&self.current_tick) {
            self.record_checkpoint(Vec::new());
        }
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        self.capture_snapshot().blake3_hash()
    }
}

fn advance_playhead_time(
    prev_time: f32,
    duration: f32,
    signed_step: f32,
    looping: bool,
) -> (f32, u64) {
    if !duration.is_finite() || duration <= EPSILON {
        return (0.0, 0);
    }
    let clamped_prev = sanitize_non_negative_f32(prev_time).clamp(0.0, duration);
    if !signed_step.is_finite() || signed_step == 0.0 {
        return (clamped_prev, 0);
    }

    let raw_next = clamped_prev + signed_step;
    if !raw_next.is_finite() {
        return (clamped_prev, 0);
    }

    if !looping {
        return (raw_next.clamp(0.0, duration), 0);
    }

    let snap_eps = SNAP_RATIO_EPS * duration.max(1.0);
    if raw_next >= duration {
        let raw_loops = (raw_next / duration).floor().max(1.0);
        let mut loops = if raw_loops.is_finite() && raw_loops <= (u64::MAX as f32) {
            raw_loops as u64
        } else {
            0
        };
        let rem = raw_next.rem_euclid(duration);
        let next = if signed_step > snap_eps * 2.0 && rem <= snap_eps {
            0.0
        } else if signed_step > snap_eps * 2.0 && (duration - rem) <= snap_eps {
            loops = loops.saturating_add(1);
            0.0
        } else {
            rem
        };
        (next, loops)
    } else if raw_next < 0.0 {
        let past_zero = -raw_next;
        let raw_cycles = (past_zero / duration).floor().max(0.0);
        let mut cycles = if raw_cycles.is_finite() && raw_cycles <= (u64::MAX as f32) {
            (raw_cycles as u64).saturating_add(1)
        } else {
            0
        };
        let rem = raw_next.rem_euclid(duration);
        let next = if (-signed_step) > snap_eps * 2.0 && (duration - rem) <= snap_eps {
            0.0
        } else if (-signed_step) > snap_eps * 2.0 && rem <= snap_eps {
            cycles = cycles.saturating_add(1);
            0.0
        } else {
            rem
        };
        (next, cycles)
    } else if signed_step > 0.0 && signed_step > snap_eps * 2.0 && (duration - raw_next) <= snap_eps
    {
        (0.0, 1)
    } else {
        (raw_next.clamp(0.0, duration), 0)
    }
}

#[must_use]
pub fn unwrap_yaw_sequence(yaws: &[f32]) -> Vec<f32> {
    if yaws.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(yaws.len());
    let mut acc = wrap_angle_radians(yaws[0]);
    out.push(acc);
    for pair in yaws.windows(2) {
        let prev = wrap_angle_radians(pair[0]);
        let next = wrap_angle_radians(pair[1]);
        let mut diff = next - prev;
        if diff > std::f32::consts::PI {
            diff -= TAU;
        } else if diff < -std::f32::consts::PI {
            diff += TAU;
        }
        acc += diff;
        out.push(sanitize_f32(acc));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::f32::consts::FRAC_PI_2;

    use glam::{Mat4, Quat, Vec3};

    use crate::clip::{AnimationClip, Interpolation, JointChannel, QuatTrack, Vec3Track};
    use crate::event_track::{AnimEventPayload, AnimationEvent, AnimationEventTrack};
    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{
        RootMotionAccumulator, RootMotionBlendMode, RootMotionExtractionPolicy,
        RootMotionRotationMode, RootMotionTimelineConfig, RootMotionTimelineError,
        RootMotionTimelineSolver, RootMotionTransformDelta, TimelineStepInput,
        WeightedRootMotionContribution, blend_weighted_root_motion, canonicalize_unit_quat,
        extract_clip_root_motion_with_policy, extract_pose_pair_root_motion, unwrap_yaw_sequence,
    };

    fn make_root_skeleton() -> Skeleton {
        let default_root =
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        match Skeleton::new(vec![Joint::new("root", None, default_root, Mat4::IDENTITY)]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid root skeleton: {err}"),
        }
    }

    fn make_walk_clip() -> AnimationClip {
        let t_track = match Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.2, 2.0)],
            Interpolation::Linear,
        ) {
            Ok(t) => t,
            Err(err) => panic!("valid translation track: {err}"),
        };
        let r_track = match QuatTrack::new_linear_or_step(
            vec![0.0, 0.5, 1.0],
            vec![
                Quat::from_rotation_y(0.0),
                Quat::from_rotation_y(0.5),
                Quat::from_rotation_y(1.0),
            ],
            Interpolation::Linear,
        ) {
            Ok(r) => r,
            Err(err) => panic!("valid rotation track: {err}"),
        };
        let mut ch = JointChannel::new(0);
        ch.translation = Some(t_track);
        ch.rotation = Some(r_track);
        let mut channels = BTreeMap::new();
        channels.insert(0, ch);
        match AnimationClip::new("walk_rm_timeline", 1.0, channels) {
            Ok(c) => c,
            Err(err) => panic!("valid clip: {err}"),
        }
    }

    #[test]
    fn canonicalize_unit_quat_enforces_positive_hemisphere_and_sanitizes_nan() {
        let q = Quat::from_rotation_y(0.7);
        let neg_q = -q;
        let c1 = canonicalize_unit_quat(q);
        let c2 = canonicalize_unit_quat(neg_q);
        assert!(c1.w >= 0.0);
        assert!((c1.x - c2.x).abs() < 1e-6);
        assert!((c1.y - c2.y).abs() < 1e-6);
        assert!((c1.z - c2.z).abs() < 1e-6);
        assert!((c1.w - c2.w).abs() < 1e-6);

        let nan_q = canonicalize_unit_quat(Quat::from_xyzw(f32::NAN, 0.0, f32::INFINITY, 0.0));
        assert_eq!(nan_q, Quat::IDENTITY);
    }

    #[test]
    fn pose_pair_and_policy_clamping_work_for_full_3d_and_yaw_only() {
        let p0 = JointTransform::from_trs(Vec3::ZERO, Quat::IDENTITY, Vec3::ONE);
        let p1 = JointTransform::from_trs(
            Vec3::new(3.0, 4.0, 0.0),
            Quat::from_euler(glam::EulerRot::YXZ, 0.8, 0.4, 0.0),
            Vec3::ONE,
        );

        let full_policy = RootMotionExtractionPolicy::new(0)
            .with_rotation_mode(RootMotionRotationMode::Full3D)
            .with_max_linear_step(Some(1.0))
            .with_max_angular_step_rad(Some(0.25));
        let delta = extract_pose_pair_root_motion(p0, p1, &full_policy);
        assert!(delta.is_finite());
        assert!((delta.delta_translation.length() - 1.0).abs() < 1e-5);
        assert!(delta.delta_rotation.angle_between(Quat::IDENTITY) <= 0.25 + 1e-4);

        let disabled_policy =
            RootMotionExtractionPolicy::new(0).with_rotation_mode(RootMotionRotationMode::Disabled);
        let disabled = extract_pose_pair_root_motion(p0, p1, &disabled_policy);
        assert_eq!(disabled.delta_yaw, 0.0);
        assert_eq!(disabled.delta_rotation, Quat::IDENTITY);
    }

    #[test]
    fn full_3d_clip_extraction_seam_free_across_loop_boundary() {
        let skeleton = make_root_skeleton();
        let clip = make_walk_clip();
        let policy =
            RootMotionExtractionPolicy::new(0).with_rotation_mode(RootMotionRotationMode::Full3D);

        let seam =
            extract_clip_root_motion_with_policy(&clip, &skeleton, &policy, 0.9, 0.2, 1.0, true);
        let mid =
            extract_clip_root_motion_with_policy(&clip, &skeleton, &policy, 0.2, 0.2, 1.0, true);
        assert!((seam.delta_translation - mid.delta_translation).length() < 1e-5);
        assert!((seam.delta_yaw - mid.delta_yaw).abs() < 1e-5);
        assert!(seam.delta_rotation.angle_between(mid.delta_rotation) < 1e-5);
    }

    #[test]
    fn weighted_root_motion_blend_is_insertion_order_independent() {
        let c1 = WeightedRootMotionContribution::new(
            10,
            0.25,
            RootMotionTransformDelta::from_yaw(Vec3::new(0.0, 0.0, 2.0), 0.4),
        );
        let c2 = WeightedRootMotionContribution::new(
            20,
            0.75,
            RootMotionTransformDelta::from_yaw(Vec3::new(0.0, 0.0, 6.0), 0.8),
        );

        let a = blend_weighted_root_motion(&[c1, c2], RootMotionBlendMode::NormalizedWeighted);
        let b = blend_weighted_root_motion(&[c2, c1], RootMotionBlendMode::NormalizedWeighted);
        assert_eq!(a, b);
        assert!((a.delta_translation.z - 5.0).abs() < 1e-5);
        assert!((a.delta_yaw - 0.7).abs() < 1e-5);

        let mut acc1 = RootMotionAccumulator::new();
        acc1.push_contribution(10, 0.25, c1.delta);
        acc1.push_contribution(20, 0.75, c2.delta);
        acc1.resolve_contributions(RootMotionBlendMode::NormalizedWeighted);

        let mut acc2 = RootMotionAccumulator::new();
        acc2.push_contribution(20, 0.75, c2.delta);
        acc2.push_contribution(10, 0.25, c1.delta);
        acc2.resolve_contributions(RootMotionBlendMode::NormalizedWeighted);

        assert_eq!(acc1.blake3_hash(), acc2.blake3_hash());
    }

    #[test]
    fn timeline_solver_rollback_and_resimulate_are_bit_exact() {
        let skeleton = make_root_skeleton();
        let clip = make_walk_clip();
        let mut track = AnimationEventTrack::new(1.0);
        track.add_event(
            AnimationEvent::new(0.25, "footstep_l").with_payload(AnimEventPayload::tag("left")),
        );
        track.add_event(
            AnimationEvent::new(0.75, "footstep_r").with_payload(AnimEventPayload::tag("right")),
        );

        let config = RootMotionTimelineConfig::new(0)
            .with_looping(true)
            .with_initial_world_pose(Vec3::ZERO, Quat::from_rotation_y(FRAC_PI_2));
        let mut solver = RootMotionTimelineSolver::new(config);

        let mut tick_hashes = Vec::new();
        for _ in 0..10 {
            let out = solver.step_clip(&clip, &skeleton, &track, 0.1, 1.0);
            tick_hashes.push(out.state_hash);
        }
        let hash_at_5 = tick_hashes[4];
        let hash_at_10 = tick_hashes[9];

        let report = match solver.rollback_to_tick(5) {
            Ok(r) => r,
            Err(err) => panic!("expected valid rollback to tick 5: {err}"),
        };
        assert_eq!(report.from_tick, 10);
        assert_eq!(report.to_tick, 5);
        assert_eq!(report.reverted_ticks, 5);
        assert_eq!(report.reverted_event_count, 1);
        assert_eq!(report.restored_state_hash, hash_at_5);

        let replay_inputs = vec![TimelineStepInput::new(0.1, 1.0); 5];
        let (_, replay_outputs) = match solver.rollback_and_resimulate_clip(
            5,
            &clip,
            &skeleton,
            &track,
            &replay_inputs,
        ) {
            Ok(res) => res,
            Err(err) => panic!("expected valid resimulation: {err}"),
        };
        assert_eq!(replay_outputs.len(), 5);
        assert_eq!(replay_outputs[4].state_hash, hash_at_10);
    }

    #[test]
    fn rollback_error_paths_and_history_eviction_are_safe() {
        let skeleton = make_root_skeleton();
        let clip = make_walk_clip();
        let track = AnimationEventTrack::new(1.0);

        let config = RootMotionTimelineConfig::new(0).with_max_history_ticks(4);
        let mut solver = RootMotionTimelineSolver::new(config);
        for _ in 0..8 {
            solver.step_clip(&clip, &skeleton, &track, 0.1, 1.0);
        }

        assert_eq!(solver.oldest_history_tick(), 4);
        assert_eq!(
            solver.rollback_to_tick(9),
            Err(RootMotionTimelineError::TargetTickInFuture {
                target_tick: 9,
                current_tick: 8,
            })
        );
        assert_eq!(
            solver.rollback_to_tick(2),
            Err(RootMotionTimelineError::TargetTickOutOfHistory {
                target_tick: 2,
                oldest_tick: 4,
                current_tick: 8,
            })
        );
    }

    #[test]
    fn unwrap_yaw_sequence_handles_pi_seam_continuously() {
        let seq = unwrap_yaw_sequence(&[2.9, 3.1, -3.0, -2.8]);
        assert_eq!(seq.len(), 4);
        assert!(seq[1] > seq[0]);
        assert!(seq[2] > seq[1]);
        assert!(seq[3] > seq[2]);
    }
}
