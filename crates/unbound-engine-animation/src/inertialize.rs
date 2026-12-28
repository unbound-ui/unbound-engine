use glam::{Quat, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::skeleton::{JointTransform, normalize_quat_safe};

/// Minimum valid blend duration (seconds) below which transitions snap immediately.
const MIN_BLEND_DURATION: f32 = 1e-6;
/// Small-angle threshold (radians) for axis-angle conversion stability.
const SMALL_ANGLE_EPS: f32 = 1e-6;
/// Multiplier mapping `blend_duration` to critically damped spring damping ratio `y`.
/// At `t = blend_duration`, `exp(-y * t) = exp(-8) ≈ 3.35e-4`, then snaps to exact zero.
const SPRING_DAMPING_FACTOR: f32 = 8.0;

/// Decay curve used by [`Inertializer`] to extinguish captured pose offsets.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InertializeCurve {
    /// Quintic polynomial with `C2` endpoint conditions (`x(T) = v(T) = a(T) = 0`).
    #[default]
    Quintic,
    /// Critically damped spring (Dead-Blending) snapped to exact zero at `t >= blend_duration`.
    CriticallyDampedSpring,
}

/// Linear, angular, and scale velocities associated with a single joint.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct JointVelocity {
    pub linear: Vec3,
    /// Axis-angle angular velocity vector in radians per second.
    pub angular: Vec3,
    pub scale: Vec3,
}

impl JointVelocity {
    pub const ZERO: Self = Self {
        linear: Vec3::ZERO,
        angular: Vec3::ZERO,
        scale: Vec3::ZERO,
    };

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            linear: sanitize_vec3(self.linear, Vec3::ZERO),
            angular: sanitize_vec3(self.angular, Vec3::ZERO),
            scale: sanitize_vec3(self.scale, Vec3::ZERO),
        }
    }
}

/// Per-joint offset and velocity state stored inside [`Inertializer`].
#[derive(Debug, Clone, Copy, PartialEq)]
struct JointInertialState {
    pos_offset: Vec3,
    pos_velocity: Vec3,
    rot_offset: Vec3,
    rot_velocity: Vec3,
    scale_offset: Vec3,
    scale_velocity: Vec3,
    last_target: JointTransform,
    last_target_velocity: JointVelocity,
}

impl Default for JointInertialState {
    fn default() -> Self {
        Self {
            pos_offset: Vec3::ZERO,
            pos_velocity: Vec3::ZERO,
            rot_offset: Vec3::ZERO,
            rot_velocity: Vec3::ZERO,
            scale_offset: Vec3::ZERO,
            scale_velocity: Vec3::ZERO,
            last_target: JointTransform::IDENTITY,
            last_target_velocity: JointVelocity::ZERO,
        }
    }
}

impl JointInertialState {
    fn clear_offsets(&mut self) {
        self.pos_offset = Vec3::ZERO;
        self.pos_velocity = Vec3::ZERO;
        self.rot_offset = Vec3::ZERO;
        self.rot_velocity = Vec3::ZERO;
        self.scale_offset = Vec3::ZERO;
        self.scale_velocity = Vec3::ZERO;
    }

    fn current_offsets(
        &self,
        curve: InertializeCurve,
        elapsed: f32,
        duration: f32,
    ) -> (Vec3, Vec3, Vec3, Vec3, Vec3, Vec3) {
        let (pos_off, pos_vel) =
            decay_vec3(curve, self.pos_offset, self.pos_velocity, elapsed, duration);
        let (rot_off, rot_vel) =
            decay_vec3(curve, self.rot_offset, self.rot_velocity, elapsed, duration);
        let (scale_off, scale_vel) = decay_vec3(
            curve,
            self.scale_offset,
            self.scale_velocity,
            elapsed,
            duration,
        );
        (pos_off, pos_vel, rot_off, rot_vel, scale_off, scale_vel)
    }
}

/// Zero-allocation inertialization (dead-blending) pose transitioner.
///
/// On a state switch, captures the position, shortest-arc axis-angle rotation,
/// scale, and velocity offsets between source and target poses. Subsequent ticks
/// evaluate only the target pose and decay those stored offsets to exact zero at
/// `t >= blend_duration`, eliminating dual-pose evaluation overhead.
#[derive(Debug, Clone)]
pub struct Inertializer {
    curve: InertializeCurve,
    blend_duration: f32,
    elapsed: f32,
    active: bool,
    joints: Vec<JointInertialState>,
}

impl Default for Inertializer {
    fn default() -> Self {
        Self::new(InertializeCurve::Quintic)
    }
}

impl Inertializer {
    /// Creates a new inertializer with the chosen decay curve.
    #[must_use]
    pub fn new(curve: InertializeCurve) -> Self {
        Self {
            curve,
            blend_duration: 0.0,
            elapsed: 0.0,
            active: false,
            joints: Vec::new(),
        }
    }

    /// Creates a new inertializer with pre-allocated storage for `joint_count` joints.
    #[must_use]
    pub fn with_joint_count(curve: InertializeCurve, joint_count: usize) -> Self {
        Self {
            curve,
            blend_duration: 0.0,
            elapsed: 0.0,
            active: false,
            joints: vec![JointInertialState::default(); joint_count],
        }
    }

    /// Returns the active decay curve.
    #[must_use]
    pub fn curve(&self) -> InertializeCurve {
        self.curve
    }

    /// Sets the decay curve used for subsequent evaluations.
    pub fn set_curve(&mut self, curve: InertializeCurve) {
        self.curve = curve;
    }

    /// Returns whether a transition blend is currently active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the elapsed transition time in seconds.
    #[must_use]
    pub fn elapsed(&self) -> f32 {
        self.elapsed
    }

    /// Returns the configured blend duration for the current transition in seconds.
    #[must_use]
    pub fn blend_duration(&self) -> f32 {
        self.blend_duration
    }

    /// Returns the number of tracked joints.
    #[must_use]
    pub fn joint_count(&self) -> usize {
        self.joints.len()
    }

    /// Resizes the reusable internal buffer only if `joint_count` differs from current capacity.
    pub fn ensure_joint_count(&mut self, joint_count: usize) {
        if self.joints.len() != joint_count {
            self.joints
                .resize(joint_count, JointInertialState::default());
        }
    }

    /// Clears all active offsets and deactivates blending without releasing buffer capacity.
    pub fn reset(&mut self) {
        self.blend_duration = 0.0;
        self.elapsed = 0.0;
        self.active = false;
        for joint in &mut self.joints {
            joint.clear_offsets();
        }
    }

    /// Captures offsets for a transition from an explicit source pose/velocity to a target pose/velocity.
    ///
    /// When `self.joints` is already sized to `target_pose.len()`, no heap allocation occurs.
    pub fn begin_transition(
        &mut self,
        source_pose: &[JointTransform],
        source_velocity: &[JointVelocity],
        target_pose: &[JointTransform],
        target_velocity: &[JointVelocity],
        blend_duration: f32,
    ) {
        let count = target_pose.len();
        self.ensure_joint_count(count);
        let duration = sanitize_duration(blend_duration);

        if duration <= MIN_BLEND_DURATION || count == 0 {
            for (idx, dst_joint) in target_pose.iter().copied().enumerate() {
                let state = &mut self.joints[idx];
                state.clear_offsets();
                state.last_target = dst_joint.sanitized();
                state.last_target_velocity = target_velocity
                    .get(idx)
                    .copied()
                    .unwrap_or(JointVelocity::ZERO)
                    .sanitized();
            }
            self.blend_duration = 0.0;
            self.elapsed = 0.0;
            self.active = false;
            return;
        }

        for idx in 0..count {
            let src = source_pose
                .get(idx)
                .copied()
                .unwrap_or(JointTransform::IDENTITY)
                .sanitized();
            let dst = target_pose[idx].sanitized();
            let src_vel = source_velocity
                .get(idx)
                .copied()
                .unwrap_or(JointVelocity::ZERO)
                .sanitized();
            let dst_vel = target_velocity
                .get(idx)
                .copied()
                .unwrap_or(JointVelocity::ZERO)
                .sanitized();

            let state = &mut self.joints[idx];
            state.pos_offset = sanitize_vec3(src.translation - dst.translation, Vec3::ZERO);
            state.pos_velocity = sanitize_vec3(src_vel.linear - dst_vel.linear, Vec3::ZERO);
            state.rot_offset = shortest_arc_axis_angle(src.rotation, dst.rotation);
            state.rot_velocity = sanitize_vec3(src_vel.angular - dst_vel.angular, Vec3::ZERO);
            state.scale_offset = sanitize_vec3(src.scale - dst.scale, Vec3::ZERO);
            state.scale_velocity = sanitize_vec3(src_vel.scale - dst_vel.scale, Vec3::ZERO);
            state.last_target = dst;
            state.last_target_velocity = dst_vel;
        }

        self.blend_duration = duration;
        self.elapsed = 0.0;
        self.active = true;
    }

    /// Convenience wrapper for [`Self::begin_transition`] assuming zero joint velocities.
    pub fn begin_transition_poses(
        &mut self,
        source_pose: &[JointTransform],
        target_pose: &[JointTransform],
        blend_duration: f32,
    ) {
        self.begin_transition(source_pose, &[], target_pose, &[], blend_duration);
    }

    /// Interrupts the current animation state (including any in-progress inertialization blend)
    /// and transitions seamlessly to `target_pose` / `target_velocity`.
    ///
    /// Computes the effective instantaneous pose and velocity before the switch so that
    /// `t = 0` continuity is preserved across arbitrary consecutive interruptions.
    pub fn interrupt_to(
        &mut self,
        target_pose: &[JointTransform],
        target_velocity: &[JointVelocity],
        blend_duration: f32,
    ) {
        let count = target_pose.len();
        self.ensure_joint_count(count);
        let duration = sanitize_duration(blend_duration);

        if duration <= MIN_BLEND_DURATION || count == 0 {
            for (idx, dst_joint) in target_pose.iter().copied().enumerate() {
                let state = &mut self.joints[idx];
                state.clear_offsets();
                state.last_target = dst_joint.sanitized();
                state.last_target_velocity = target_velocity
                    .get(idx)
                    .copied()
                    .unwrap_or(JointVelocity::ZERO)
                    .sanitized();
            }
            self.blend_duration = 0.0;
            self.elapsed = 0.0;
            self.active = false;
            return;
        }

        let curve = self.curve;
        let was_active = self.active;
        let prev_elapsed = self.elapsed;
        let prev_duration = self.blend_duration;

        for idx in 0..count {
            let dst = target_pose[idx].sanitized();
            let dst_vel = target_velocity
                .get(idx)
                .copied()
                .unwrap_or(JointVelocity::ZERO)
                .sanitized();

            let state = &mut self.joints[idx];
            let (cur_pos_off, cur_pos_vel, cur_rot_off, cur_rot_vel, cur_scale_off, cur_scale_vel) =
                if was_active {
                    state.current_offsets(curve, prev_elapsed, prev_duration)
                } else {
                    (
                        Vec3::ZERO,
                        Vec3::ZERO,
                        Vec3::ZERO,
                        Vec3::ZERO,
                        Vec3::ZERO,
                        Vec3::ZERO,
                    )
                };

            let eff_pos = sanitize_vec3(
                state.last_target.translation + cur_pos_off,
                state.last_target.translation,
            );
            let eff_rot = apply_axis_angle_offset(state.last_target.rotation, cur_rot_off);
            let eff_scale = sanitize_vec3(
                state.last_target.scale + cur_scale_off,
                state.last_target.scale,
            );

            let eff_lin_vel =
                sanitize_vec3(state.last_target_velocity.linear + cur_pos_vel, Vec3::ZERO);
            let eff_ang_vel =
                sanitize_vec3(state.last_target_velocity.angular + cur_rot_vel, Vec3::ZERO);
            let eff_scale_vel =
                sanitize_vec3(state.last_target_velocity.scale + cur_scale_vel, Vec3::ZERO);

            state.pos_offset = sanitize_vec3(eff_pos - dst.translation, Vec3::ZERO);
            state.pos_velocity = sanitize_vec3(eff_lin_vel - dst_vel.linear, Vec3::ZERO);
            state.rot_offset = shortest_arc_axis_angle(eff_rot, dst.rotation);
            state.rot_velocity = sanitize_vec3(eff_ang_vel - dst_vel.angular, Vec3::ZERO);
            state.scale_offset = sanitize_vec3(eff_scale - dst.scale, Vec3::ZERO);
            state.scale_velocity = sanitize_vec3(eff_scale_vel - dst_vel.scale, Vec3::ZERO);
            state.last_target = dst;
            state.last_target_velocity = dst_vel;
        }

        self.blend_duration = duration;
        self.elapsed = 0.0;
        self.active = true;
    }

    /// Advances the internal transition clock by a fixed timestep `dt` (in seconds).
    ///
    /// Once `elapsed >= blend_duration`, all offsets are snapped to exact zero and
    /// blending deactivates.
    pub fn advance(&mut self, dt: f32) {
        if !self.active {
            return;
        }
        let step = if dt.is_finite() && dt > 0.0 { dt } else { 0.0 };
        let next = self.elapsed + step;
        if !next.is_finite() || next >= self.blend_duration {
            self.elapsed = self.blend_duration;
            self.active = false;
            for joint in &mut self.joints {
                joint.clear_offsets();
            }
        } else {
            self.elapsed = next;
        }
    }

    /// Applies the currently decayed inertialization offsets to `target_pose`, writing into `out`.
    ///
    /// Zero allocations occur when `out.len() == target_pose.len()` and `self.joints` is pre-sized.
    pub fn apply_into(&mut self, target_pose: &[JointTransform], out: &mut [JointTransform]) {
        let count = target_pose.len().min(out.len());
        self.ensure_joint_count(count);

        if !self.active || self.elapsed >= self.blend_duration {
            for idx in 0..count {
                let dst = sanitize_joint_idempotent(target_pose[idx]);
                self.joints[idx].last_target = dst;
                out[idx] = dst;
            }
            if self.active {
                self.reset();
            }
            return;
        }

        let curve = self.curve;
        let elapsed = self.elapsed;
        let duration = self.blend_duration;

        for idx in 0..count {
            let dst = target_pose[idx].sanitized();
            let state = &mut self.joints[idx];
            state.last_target = dst;
            let (pos_off, _, rot_off, _, scale_off, _) =
                state.current_offsets(curve, elapsed, duration);

            out[idx] = JointTransform {
                translation: sanitize_vec3(dst.translation + pos_off, dst.translation),
                rotation: apply_axis_angle_offset(dst.rotation, rot_off),
                scale: sanitize_vec3(dst.scale + scale_off, dst.scale),
            };
        }
    }

    /// Advances by `dt` and applies offsets to `target_pose` into `out` in a single call.
    pub fn step_and_apply(
        &mut self,
        dt: f32,
        target_pose: &[JointTransform],
        out: &mut [JointTransform],
    ) {
        self.advance(dt);
        self.apply_into(target_pose, out);
    }

    /// Returns a deterministic BLAKE3 hash of the inertializer's internal state.
    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(match self.curve {
            InertializeCurve::Quintic => 0,
            InertializeCurve::CriticallyDampedSpring => 1,
        });
        hasher.write_bool(self.active);
        hasher.write_f32(self.blend_duration);
        hasher.write_f32(self.elapsed);
        hasher.write_u64(self.joints.len() as u64);
        for joint in &self.joints {
            hasher.write_vec3(joint.pos_offset);
            hasher.write_vec3(joint.pos_velocity);
            hasher.write_vec3(joint.rot_offset);
            hasher.write_vec3(joint.rot_velocity);
            hasher.write_vec3(joint.scale_offset);
            hasher.write_vec3(joint.scale_velocity);
            hasher.write_vec3(joint.last_target.translation);
            hasher.write_quat(joint.last_target.rotation);
            hasher.write_vec3(joint.last_target.scale);
            hasher.write_vec3(joint.last_target_velocity.linear);
            hasher.write_vec3(joint.last_target_velocity.angular);
            hasher.write_vec3(joint.last_target_velocity.scale);
        }
        hasher.finalize()
    }
}

/// Computes a deterministic BLAKE3 hash over a slice of joint transforms.
#[must_use]
pub fn blake3_pose_hash(pose: &[JointTransform]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(pose.len() as u64);
    for jt in pose {
        let clean = jt.sanitized();
        hasher.write_vec3(clean.translation);
        hasher.write_quat(clean.rotation);
        hasher.write_vec3(clean.scale);
    }
    hasher.finalize()
}

/// Computes the shortest-arc axis-angle rotation vector `v` such that `exp(v) * dst == src`.
#[inline]
#[must_use]
pub fn shortest_arc_axis_angle(src: Quat, dst: Quat) -> Vec3 {
    let a = normalize_quat_safe(src);
    let b = normalize_quat_safe(dst);
    let mut q_err = normalize_quat_safe(a * b.conjugate());
    if q_err.w < 0.0 {
        q_err = Quat::from_xyzw(-q_err.x, -q_err.y, -q_err.z, -q_err.w);
    }
    let v = Vec3::new(q_err.x, q_err.y, q_err.z);
    let sin_half = v.length();
    let cos_half = q_err.w.clamp(-1.0, 1.0);
    if !sin_half.is_finite() || sin_half <= SMALL_ANGLE_EPS {
        return sanitize_vec3(v * 2.0, Vec3::ZERO);
    }
    let angle = 2.0 * sin_half.atan2(cos_half);
    let scale = angle / sin_half;
    sanitize_vec3(v * scale, Vec3::ZERO)
}

/// Applies an axis-angle offset vector `rot_offset` on top of base rotation `dst`.
#[inline]
#[must_use]
pub fn apply_axis_angle_offset(dst: Quat, rot_offset: Vec3) -> Quat {
    let base = normalize_quat_safe(dst);
    let clean_offset = sanitize_vec3(rot_offset, Vec3::ZERO);
    let angle = clean_offset.length();
    if !angle.is_finite() || angle <= SMALL_ANGLE_EPS {
        return base;
    }
    let axis = clean_offset / angle;
    let delta = Quat::from_axis_angle(axis, angle);
    normalize_quat_safe(delta * base)
}

#[inline]
fn sanitize_joint_idempotent(jt: JointTransform) -> JointTransform {
    let rotation = if jt.rotation.is_finite() {
        let len_sq = jt.rotation.length_squared();
        if len_sq.is_finite() && (len_sq - 1.0).abs() <= 1e-5 {
            jt.rotation
        } else {
            normalize_quat_safe(jt.rotation)
        }
    } else {
        Quat::IDENTITY
    };
    JointTransform {
        translation: sanitize_vec3(jt.translation, Vec3::ZERO),
        rotation,
        scale: sanitize_vec3(jt.scale, Vec3::ONE),
    }
}

#[inline]
fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

#[inline]
fn sanitize_duration(duration: f32) -> f32 {
    if duration.is_finite() && duration > 0.0 {
        duration
    } else {
        0.0
    }
}

#[inline]
fn decay_vec3(
    curve: InertializeCurve,
    x0: Vec3,
    v0: Vec3,
    elapsed: f32,
    duration: f32,
) -> (Vec3, Vec3) {
    if !elapsed.is_finite() || !duration.is_finite() || duration <= MIN_BLEND_DURATION {
        return (Vec3::ZERO, Vec3::ZERO);
    }
    let t = elapsed.max(0.0);
    if t >= duration {
        return (Vec3::ZERO, Vec3::ZERO);
    }
    let (ox, vx) = decay_scalar(curve, x0.x, v0.x, t, duration);
    let (oy, vy) = decay_scalar(curve, x0.y, v0.y, t, duration);
    let (oz, vz) = decay_scalar(curve, x0.z, v0.z, t, duration);
    (
        sanitize_vec3(Vec3::new(ox, oy, oz), Vec3::ZERO),
        sanitize_vec3(Vec3::new(vx, vy, vz), Vec3::ZERO),
    )
}

#[inline]
fn decay_scalar(curve: InertializeCurve, x0: f32, v0: f32, t: f32, duration: f32) -> (f32, f32) {
    let x0 = if x0.is_finite() { x0 } else { 0.0 };
    let v0 = if v0.is_finite() { v0 } else { 0.0 };
    if t >= duration {
        return (0.0, 0.0);
    }
    match curve {
        InertializeCurve::Quintic => {
            // C2 quintic polynomial with a0 = 0, x(T) = 0, v(T) = 0, a(T) = 0.
            let t2 = t * t;
            let t3 = t2 * t;
            let t4 = t3 * t;
            let t5 = t4 * t;
            let d = duration;
            let d2 = d * d;
            let d3 = d2 * d;
            let d4 = d3 * d;
            let d5 = d4 * d;
            let c = -(6.0 * v0 * d + 10.0 * x0) / d3;
            let b = (8.0 * v0 * d + 15.0 * x0) / d4;
            let a = -(3.0 * v0 * d + 6.0 * x0) / d5;
            let x = a * t5 + b * t4 + c * t3 + v0 * t + x0;
            let v = 5.0 * a * t4 + 4.0 * b * t3 + 3.0 * c * t2 + v0;
            (
                if x.is_finite() { x } else { 0.0 },
                if v.is_finite() { v } else { 0.0 },
            )
        }
        InertializeCurve::CriticallyDampedSpring => {
            // Closed-form critically damped spring decaying to near-zero at t = duration.
            let y = SPRING_DAMPING_FACTOR / duration;
            let j0 = x0;
            let j1 = v0 + x0 * y;
            let eydt = (-y * t).exp();
            let x = eydt * (j0 + j1 * t);
            let v = eydt * (j1 - y * (j0 + j1 * t));
            (
                if x.is_finite() { x } else { 0.0 },
                if v.is_finite() { v } else { 0.0 },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::f32::consts::{FRAC_PI_2, FRAC_PI_4};

    use super::*;

    fn joint_translation_err(a: JointTransform, b: JointTransform) -> f32 {
        (a.translation - b.translation).length()
    }

    fn joint_rotation_angle_err(a: JointTransform, b: JointTransform) -> f32 {
        shortest_arc_axis_angle(a.rotation, b.rotation).length()
    }

    fn joint_scale_err(a: JointTransform, b: JointTransform) -> f32 {
        (a.scale - b.scale).length()
    }

    fn make_pose(x: f32, angle_y: f32, scale: f32) -> [JointTransform; 3] {
        [
            JointTransform::from_trs(
                Vec3::new(x, 0.5 * x, -0.25 * x),
                Quat::from_rotation_y(angle_y),
                Vec3::splat(scale),
            ),
            JointTransform::from_trs(
                Vec3::new(-x, 1.0 + x, 0.2),
                Quat::from_rotation_x(angle_y * 0.7),
                Vec3::new(scale, 1.0, scale),
            ),
            JointTransform::from_trs(
                Vec3::new(0.1, x * 2.0, -x),
                Quat::from_rotation_z(angle_y * 0.35),
                Vec3::new(1.0, scale, 1.0),
            ),
        ]
    }

    #[test]
    fn t0_continuity_error_below_1e_5() {
        let source = make_pose(1.25, 0.4, 1.2);
        let target = make_pose(-2.1, -1.7, 0.8);
        let src_vel = [JointVelocity {
            linear: Vec3::new(2.0, -1.0, 0.5),
            angular: Vec3::new(0.2, 1.5, -0.3),
            scale: Vec3::new(0.1, 0.0, -0.1),
        }; 3];
        let dst_vel = [JointVelocity {
            linear: Vec3::new(-1.0, 0.5, 0.0),
            angular: Vec3::new(0.0, -0.8, 0.1),
            scale: Vec3::ZERO,
        }; 3];

        for curve in [
            InertializeCurve::Quintic,
            InertializeCurve::CriticallyDampedSpring,
        ] {
            let mut inert = Inertializer::with_joint_count(curve, source.len());
            let mut out = [JointTransform::IDENTITY; 3];
            inert.begin_transition(&source, &src_vel, &target, &dst_vel, 0.25);
            inert.apply_into(&target, &mut out);

            for i in 0..3 {
                assert!(
                    joint_translation_err(out[i], source[i]) < 1e-5,
                    "curve={curve:?} joint={i} pos err={}",
                    joint_translation_err(out[i], source[i])
                );
                assert!(
                    joint_rotation_angle_err(out[i], source[i]) < 1e-5,
                    "curve={curve:?} joint={i} rot err={}",
                    joint_rotation_angle_err(out[i], source[i])
                );
                assert!(
                    joint_scale_err(out[i], source[i]) < 1e-5,
                    "curve={curve:?} joint={i} scale err={}",
                    joint_scale_err(out[i], source[i])
                );
            }
        }
    }

    #[test]
    fn exact_zero_after_blend_duration() {
        let source = make_pose(2.0, FRAC_PI_2, 1.5);
        let target = make_pose(-1.0, -FRAC_PI_4, 1.0);
        let duration = 0.2;

        for curve in [
            InertializeCurve::Quintic,
            InertializeCurve::CriticallyDampedSpring,
        ] {
            let mut inert = Inertializer::with_joint_count(curve, source.len());
            let mut out = [JointTransform::IDENTITY; 3];
            inert.begin_transition_poses(&source, &target, duration);
            assert!(inert.is_active());

            let steps = 12;
            let dt = duration / steps as f32;
            for _ in 0..steps {
                inert.step_and_apply(dt, &target, &mut out);
            }
            // One extra step guarantees elapsed >= blend_duration despite float accumulation.
            inert.step_and_apply(dt, &target, &mut out);

            assert!(!inert.is_active());
            for i in 0..3 {
                assert_eq!(out[i].translation, target[i].translation);
                assert_eq!(out[i].rotation, target[i].rotation);
                assert_eq!(out[i].scale, target[i].scale);
            }
        }
    }

    #[test]
    fn three_consecutive_interrupts_do_not_diverge() {
        let p0 = make_pose(0.0, 0.0, 1.0);
        let p1 = make_pose(1.5, 0.9, 1.2);
        let p2 = make_pose(-0.8, 2.2, 0.9);
        let p3 = make_pose(0.4, -1.1, 1.1);
        let p4 = make_pose(0.0, 0.2, 1.0);

        for curve in [
            InertializeCurve::Quintic,
            InertializeCurve::CriticallyDampedSpring,
        ] {
            let mut inert = Inertializer::with_joint_count(curve, p0.len());
            let mut before = [JointTransform::IDENTITY; 3];
            let mut after = [JointTransform::IDENTITY; 3];
            let dt = 1.0 / 60.0;

            let mut current_target = p1;
            inert.begin_transition_poses(&p0, &current_target, 0.3);
            for target in [p2, p3, p4] {
                // Advance partway through the current blend before interrupting.
                inert.step_and_apply(dt, &current_target, &mut before);
                for j in &before {
                    assert!(j.is_finite());
                    assert!(j.translation.length() < 10.0);
                }

                // Interrupt using the last evaluated target state.
                inert.interrupt_to(&target, &[], 0.25);
                current_target = target;
                inert.apply_into(&current_target, &mut after);

                for i in 0..3 {
                    assert!(
                        joint_translation_err(before[i], after[i]) < 1e-5,
                        "curve={curve:?} interrupt pos err={}",
                        joint_translation_err(before[i], after[i])
                    );
                    assert!(
                        joint_rotation_angle_err(before[i], after[i]) < 1e-5,
                        "curve={curve:?} interrupt rot err={}",
                        joint_rotation_angle_err(before[i], after[i])
                    );
                    assert!(
                        joint_scale_err(before[i], after[i]) < 1e-5,
                        "curve={curve:?} interrupt scale err={}",
                        joint_scale_err(before[i], after[i])
                    );
                }

                // Let the final state settle slightly.
                inert.step_and_apply(dt, &target, &mut before);
                for j in &before {
                    assert!(j.is_finite());
                }
            }

            // Finish settling to p4 and confirm exact convergence.
            for _ in 0..30 {
                inert.step_and_apply(dt, &p4, &mut after);
            }
            assert!(!inert.is_active());
            for i in 0..3 {
                assert_eq!(after[i].translation, p4[i].translation);
                assert_eq!(after[i].rotation, p4[i].rotation);
                assert_eq!(after[i].scale, p4[i].scale);
            }
        }
    }

    #[test]
    fn double_run_blake3_hash_is_identical() {
        let source = make_pose(1.0, 0.7, 1.1);
        let target = make_pose(-1.5, -0.9, 0.85);
        let dt = 1.0 / 60.0;

        let run_once = || {
            let mut inert = Inertializer::with_joint_count(InertializeCurve::Quintic, source.len());
            let mut out = [JointTransform::IDENTITY; 3];
            inert.begin_transition_poses(&source, &target, 0.25);
            for _ in 0..5 {
                inert.step_and_apply(dt, &target, &mut out);
            }
            (inert.blake3_state_hash(), blake3_pose_hash(&out))
        };

        let (state_a, pose_a) = run_once();
        let (state_b, pose_b) = run_once();
        assert_eq!(state_a, state_b);
        assert_eq!(pose_a, pose_b);
    }

    #[test]
    fn sanitizes_nan_inf_and_negated_quaternion() {
        let bad_src = [JointTransform {
            translation: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            rotation: Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
            scale: Vec3::new(f32::NAN, 1.0, f32::INFINITY),
        }];
        let q = Quat::from_rotation_y(0.5);
        let negated_q = Quat::from_xyzw(-q.x, -q.y, -q.z, -q.w);
        assert!(shortest_arc_axis_angle(q, negated_q).length() < 1e-5);

        let target = [JointTransform::IDENTITY];
        let mut inert = Inertializer::with_joint_count(InertializeCurve::Quintic, 1);
        let mut out = [JointTransform::IDENTITY; 1];
        inert.begin_transition_poses(&bad_src, &target, f32::NAN);
        inert.step_and_apply(f32::INFINITY, &target, &mut out);
        assert!(out[0].is_finite());
        assert!(!inert.is_active());
    }
}
