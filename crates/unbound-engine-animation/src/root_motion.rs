use std::f32::consts::{PI, TAU};

use glam::{EulerRot, Quat, Vec3};

use crate::clip::AnimationClip;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe};

#[inline]
fn sanitize_delta_vec3(v: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { 0.0 },
        if v.y.is_finite() { v.y } else { 0.0 },
        if v.z.is_finite() { v.z } else { 0.0 },
    )
}

#[inline]
fn sanitize_scalar(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_unit_weight(weight: f32) -> f32 {
    if weight.is_nan() {
        0.0
    } else {
        weight.clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionKccHandoff {
    pub world_translation: Vec3,
    pub world_horizontal_translation: Vec3,
    pub delta_yaw: f32,
    pub next_rotation: Quat,
}

impl RootMotionKccHandoff {
    pub const ZERO: Self = Self {
        world_translation: Vec3::ZERO,
        world_horizontal_translation: Vec3::ZERO,
        delta_yaw: 0.0,
        next_rotation: Quat::IDENTITY,
    };

    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.world_translation.is_finite()
            && self.world_horizontal_translation.is_finite()
            && self.delta_yaw.is_finite()
            && self.next_rotation.is_finite()
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.world_translation.is_finite()
            && self.delta_yaw.is_finite()
            && self.world_translation.length_squared() <= 1e-12
            && self.delta_yaw.abs() <= 1e-6
    }
}

impl Default for RootMotionKccHandoff {
    fn default() -> Self {
        Self::ZERO
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionDelta {
    pub delta_translation: Vec3,
    pub delta_yaw: f32,
    pub delta_rotation: Quat,
}

impl RootMotionDelta {
    pub const ZERO: Self = Self {
        delta_translation: Vec3::ZERO,
        delta_yaw: 0.0,
        delta_rotation: Quat::IDENTITY,
    };

    #[must_use]
    pub fn new(delta_translation: Vec3, delta_yaw: f32) -> Self {
        let safe_translation = sanitize_delta_vec3(delta_translation);
        let safe_yaw = sanitize_scalar(delta_yaw);
        Self {
            delta_translation: safe_translation,
            delta_yaw: safe_yaw,
            delta_rotation: normalize_quat_safe(Quat::from_rotation_y(safe_yaw)),
        }
    }

    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.delta_translation.is_finite()
            && self.delta_yaw.is_finite()
            && self.delta_rotation.is_finite()
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self::new(self.delta_translation, self.delta_yaw)
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        let clean = self.sanitized();
        clean.delta_translation.length_squared() <= 1e-12 && clean.delta_yaw.abs() <= 1e-6
    }

    #[must_use]
    pub fn scaled(self, weight: f32) -> Self {
        if !weight.is_finite() || weight <= 0.0 {
            return Self::ZERO;
        }
        let clean = self.sanitized();
        Self::new(clean.delta_translation * weight, clean.delta_yaw * weight)
    }

    pub fn accumulate(&mut self, other: Self) {
        let lhs = self.sanitized();
        let rhs = other.sanitized();
        let next_translation = lhs.delta_translation + rhs.delta_translation;
        let next_yaw = lhs.delta_yaw + rhs.delta_yaw;
        *self = Self::new(next_translation, next_yaw);
    }

    #[must_use]
    pub fn lerp(self, other: Self, weight: f32) -> Self {
        let t = sanitize_unit_weight(weight);
        let lhs = self.sanitized();
        let rhs = other.sanitized();
        Self::new(
            lhs.delta_translation.lerp(rhs.delta_translation, t),
            lhs.delta_yaw + (rhs.delta_yaw - lhs.delta_yaw) * t,
        )
    }

    #[must_use]
    pub fn to_world_translation(&self, entity_rotation: Quat) -> Vec3 {
        let clean = self.sanitized();
        let world = normalize_quat_safe(entity_rotation) * clean.delta_translation;
        sanitize_delta_vec3(world)
    }

    #[must_use]
    pub fn to_world_horizontal_translation(&self, entity_rotation: Quat) -> Vec3 {
        let world = self.to_world_translation(entity_rotation);
        Vec3::new(world.x, 0.0, world.z)
    }

    #[must_use]
    pub fn apply_yaw_to_rotation(&self, entity_rotation: Quat) -> Quat {
        let clean = self.sanitized();
        let base_rot = normalize_quat_safe(entity_rotation);
        normalize_quat_safe(base_rot * clean.delta_rotation)
    }

    #[must_use]
    pub fn to_kcc_handoff(&self, entity_rotation: Quat) -> RootMotionKccHandoff {
        let clean = self.sanitized();
        let base_rot = normalize_quat_safe(entity_rotation);
        let world_translation = sanitize_delta_vec3(base_rot * clean.delta_translation);
        let world_horizontal_translation = Vec3::new(world_translation.x, 0.0, world_translation.z);
        let next_rotation = normalize_quat_safe(base_rot * clean.delta_rotation);
        RootMotionKccHandoff {
            world_translation,
            world_horizontal_translation,
            delta_yaw: clean.delta_yaw,
            next_rotation,
        }
    }
}

impl Default for RootMotionDelta {
    fn default() -> Self {
        Self::ZERO
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionConfig {
    pub root_joint_index: usize,
    pub extract_translation_xz: bool,
    pub extract_translation_y: bool,
    pub extract_yaw: bool,
}

impl RootMotionConfig {
    #[must_use]
    pub const fn new(root_joint_index: usize) -> Self {
        Self {
            root_joint_index,
            extract_translation_xz: true,
            extract_translation_y: false,
            extract_yaw: true,
        }
    }

    #[must_use]
    pub const fn with_extract_translation_xz(mut self, enabled: bool) -> Self {
        self.extract_translation_xz = enabled;
        self
    }

    #[must_use]
    pub const fn with_extract_translation_y(mut self, enabled: bool) -> Self {
        self.extract_translation_y = enabled;
        self
    }

    #[must_use]
    pub const fn with_extract_yaw(mut self, enabled: bool) -> Self {
        self.extract_yaw = enabled;
        self
    }
}

#[must_use]
pub fn wrap_angle_radians(angle: f32) -> f32 {
    if !angle.is_finite() {
        return 0.0;
    }
    let mut wrapped = (angle + PI).rem_euclid(TAU) - PI;
    if wrapped <= -PI {
        wrapped += TAU;
    }
    wrapped
}

#[must_use]
pub fn extract_yaw_radians(rotation: Quat) -> f32 {
    let (yaw, _, _) = normalize_quat_safe(rotation).to_euler(EulerRot::YXZ);
    wrap_angle_radians(yaw)
}

fn apply_config_mask(
    delta_translation: Vec3,
    delta_yaw: f32,
    config: RootMotionConfig,
) -> RootMotionDelta {
    let clean_t = sanitize_delta_vec3(delta_translation);
    let filtered_translation = Vec3::new(
        if config.extract_translation_xz {
            clean_t.x
        } else {
            0.0
        },
        if config.extract_translation_y {
            clean_t.y
        } else {
            0.0
        },
        if config.extract_translation_xz {
            clean_t.z
        } else {
            0.0
        },
    );
    let filtered_yaw = if config.extract_yaw {
        sanitize_scalar(delta_yaw)
    } else {
        0.0
    };
    RootMotionDelta::new(filtered_translation, filtered_yaw)
}

#[must_use]
pub fn extract_clip_root_motion(
    clip: &AnimationClip,
    skeleton: &Skeleton,
    config: RootMotionConfig,
    prev_time: f32,
    dt: f32,
    speed: f32,
    looping: bool,
) -> RootMotionDelta {
    if !clip.duration.is_finite()
        || clip.duration <= 0.0
        || !dt.is_finite()
        || dt <= 0.0
        || !speed.is_finite()
        || speed == 0.0
        || !prev_time.is_finite()
        || config.root_joint_index >= skeleton.joint_count()
    {
        return RootMotionDelta::ZERO;
    }

    let duration = clip.duration;
    let clamped_prev = prev_time.clamp(0.0, duration);
    let step = dt * speed;
    let raw_next = clamped_prev + step;
    if !step.is_finite() || !raw_next.is_finite() {
        return RootMotionDelta::ZERO;
    }

    let joint_idx = config.root_joint_index;
    let sample = |t: f32| {
        clip.sample_joint_clamped(skeleton, joint_idx, t)
            .sanitized()
    };
    let snap_eps = 1e-5_f32 * duration.max(1.0);

    if looping && speed > 0.0 && raw_next >= duration {
        let raw_loops = (raw_next / duration).floor().max(1.0);
        if !raw_loops.is_finite() || raw_loops > (u32::MAX as f32) {
            return RootMotionDelta::ZERO;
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

        let middle_cycles = full_loops.saturating_sub(1) as f32;
        let seg1_t = p_end.translation - p_prev.translation;
        let cycle_t = p_end.translation - p_start.translation;
        let seg2_t = p_cur.translation - p_start.translation;
        let delta_t = seg1_t + cycle_t * middle_cycles + seg2_t;

        let yaw_prev = extract_yaw_radians(p_prev.rotation);
        let yaw_start = extract_yaw_radians(p_start.rotation);
        let yaw_end = extract_yaw_radians(p_end.rotation);
        let yaw_cur = extract_yaw_radians(p_cur.rotation);

        let seg1_yaw = wrap_angle_radians(yaw_end - yaw_prev);
        let cycle_yaw = wrap_angle_radians(yaw_end - yaw_start);
        let seg2_yaw = wrap_angle_radians(yaw_cur - yaw_start);
        let delta_yaw = seg1_yaw + cycle_yaw * middle_cycles + seg2_yaw;

        return apply_config_mask(delta_t, delta_yaw, config);
    }

    if looping && speed < 0.0 && raw_next < 0.0 {
        let total_past_zero = -raw_next;
        let abs_step = -step;
        let raw_cycles = (total_past_zero / duration).floor().max(0.0);
        if !raw_cycles.is_finite() || raw_cycles > (u32::MAX as f32) {
            return RootMotionDelta::ZERO;
        }
        let mut full_cycles_past_zero = raw_cycles as u32;
        let rem_past_zero = (total_past_zero - (full_cycles_past_zero as f32) * duration).max(0.0);

        let p_prev = sample(clamped_prev);
        let p_start = sample(0.0);
        let p_end = sample(duration);

        let yaw_prev = extract_yaw_radians(p_prev.rotation);
        let yaw_start = extract_yaw_radians(p_start.rotation);
        let yaw_end = extract_yaw_radians(p_end.rotation);

        let seg1_t = p_start.translation - p_prev.translation;
        let cycle_t = p_start.translation - p_end.translation;
        let seg1_yaw = wrap_angle_radians(yaw_start - yaw_prev);
        let cycle_yaw = wrap_angle_radians(yaw_start - yaw_end);

        let (seg2_t, seg2_yaw) = if rem_past_zero <= snap_eps {
            (Vec3::ZERO, 0.0)
        } else if abs_step > snap_eps * 2.0 && (duration - rem_past_zero) <= snap_eps {
            full_cycles_past_zero = full_cycles_past_zero.saturating_add(1);
            (Vec3::ZERO, 0.0)
        } else {
            let cur_t = (duration - rem_past_zero).clamp(0.0, duration);
            let p_cur = sample(cur_t);
            let yaw_cur = extract_yaw_radians(p_cur.rotation);
            (
                p_cur.translation - p_end.translation,
                wrap_angle_radians(yaw_cur - yaw_end),
            )
        };

        let middle_cycles = full_cycles_past_zero as f32;
        let delta_t = seg1_t + cycle_t * middle_cycles + seg2_t;
        let delta_yaw = seg1_yaw + cycle_yaw * middle_cycles + seg2_yaw;

        return apply_config_mask(delta_t, delta_yaw, config);
    }

    let next_t =
        if looping && speed > 0.0 && step > snap_eps * 2.0 && (duration - raw_next) <= snap_eps {
            duration
        } else {
            raw_next.clamp(0.0, duration)
        };
    let p_prev = sample(clamped_prev);
    let p_next = sample(next_t);
    let delta_t = p_next.translation - p_prev.translation;
    let delta_yaw = wrap_angle_radians(
        extract_yaw_radians(p_next.rotation) - extract_yaw_radians(p_prev.rotation),
    );
    apply_config_mask(delta_t, delta_yaw, config)
}

pub fn strip_root_motion_from_pose(
    local_poses: &mut [JointTransform],
    skeleton: &Skeleton,
    config: RootMotionConfig,
) {
    let Some(root_pose) = local_poses.get_mut(config.root_joint_index) else {
        return;
    };
    *root_pose = root_pose.sanitized();
    let default_local = skeleton
        .joint(config.root_joint_index)
        .map_or(JointTransform::IDENTITY, |joint| {
            joint.default_local.sanitized()
        });

    if config.extract_translation_xz {
        root_pose.translation.x = default_local.translation.x;
        root_pose.translation.z = default_local.translation.z;
    }
    if config.extract_translation_y {
        root_pose.translation.y = default_local.translation.y;
    }
    if config.extract_yaw {
        let cur_yaw = extract_yaw_radians(root_pose.rotation);
        let def_yaw = extract_yaw_radians(default_local.rotation);
        let undo_yaw = Quat::from_rotation_y(def_yaw - cur_yaw);
        root_pose.rotation = normalize_quat_safe(undo_yaw * root_pose.rotation);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use glam::{Mat4, Quat, Vec3};

    use crate::clip::{AnimationClip, Interpolation, JointChannel, QuatTrack, Vec3Track};
    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{
        RootMotionConfig, RootMotionDelta, extract_clip_root_motion, extract_yaw_radians,
        strip_root_motion_from_pose,
    };

    fn build_root_skeleton() -> Skeleton {
        let default_root =
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        match Skeleton::new(vec![Joint::new("root", None, default_root, Mat4::IDENTITY)]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid root skeleton: {err}"),
        }
    }

    #[test]
    fn wrap_around_root_motion_produces_constant_delta_without_seam_jump() {
        let skeleton = build_root_skeleton();
        let t_track = match Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.2, 2.0)],
            Interpolation::Linear,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid translation track: {err}"),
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
            Err(err) => panic!("expected valid rotation track: {err}"),
        };

        let mut ch = JointChannel::new(0);
        ch.translation = Some(t_track);
        ch.rotation = Some(r_track);
        let mut channels = BTreeMap::new();
        channels.insert(0, ch);
        let clip = match AnimationClip::new("walk_rm", 1.0, channels) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };

        let cfg = RootMotionConfig::new(0);
        let seam_delta = extract_clip_root_motion(&clip, &skeleton, cfg, 0.9, 0.2, 1.0, true);
        assert!((seam_delta.delta_translation - Vec3::new(0.0, 0.0, 0.4)).length() < 1e-5);
        assert!((seam_delta.delta_yaw - 0.2).abs() < 1e-5);

        let mid_delta = extract_clip_root_motion(&clip, &skeleton, cfg, 0.2, 0.2, 1.0, true);
        assert!((seam_delta.delta_translation - mid_delta.delta_translation).length() < 1e-5);
        assert!((seam_delta.delta_yaw - mid_delta.delta_yaw).abs() < 1e-5);

        let world_delta = seam_delta
            .to_world_horizontal_translation(Quat::from_rotation_y(std::f32::consts::FRAC_PI_2));
        assert!((world_delta - Vec3::new(0.4, 0.0, 0.0)).length() < 1e-5);
    }

    #[test]
    fn strip_root_motion_zeros_xz_and_yaw_while_preserving_y_bobbing() {
        let skeleton = build_root_skeleton();
        let mut poses = vec![JointTransform::from_trs(
            Vec3::new(1.5, 1.35, 2.2),
            Quat::from_rotation_y(0.8),
            Vec3::ONE,
        )];
        strip_root_motion_from_pose(&mut poses, &skeleton, RootMotionConfig::new(0));
        assert!(poses[0].translation.x.abs() < 1e-6);
        assert!(poses[0].translation.z.abs() < 1e-6);
        assert!((poses[0].translation.y - 1.35).abs() < 1e-6);
        assert!(extract_yaw_radians(poses[0].rotation).abs() < 1e-5);

        let empty_clip = match AnimationClip::new("empty", 1.0, BTreeMap::new()) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };
        let done = extract_clip_root_motion(
            &empty_clip,
            &skeleton,
            RootMotionConfig::new(0),
            1.0,
            0.1,
            1.0,
            false,
        );
        assert_eq!(done, RootMotionDelta::ZERO);
    }
}
