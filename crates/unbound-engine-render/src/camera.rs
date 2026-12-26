use std::cmp::Reverse;
use std::f32::consts::{FRAC_PI_4, PI, TAU};

use unbound_3d_core::{CameraProjection, CameraState, RenderLayerMask};
use unbound_engine_core::{
    CameraTarget, Entity, GlobalTransform, Parent, PreviousTransform, Transform, Vec3, World,
};

use crate::visibility::RenderLayer;

pub const LOCK_ON_MIN_PITCH_DEG: f32 = -55.0;
pub const LOCK_ON_MAX_PITCH_DEG: f32 = 75.0;
pub const LOCK_ON_MIN_PITCH_RAD: f32 = LOCK_ON_MIN_PITCH_DEG * PI / 180.0;
pub const LOCK_ON_MAX_PITCH_RAD: f32 = LOCK_ON_MAX_PITCH_DEG * PI / 180.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShakePreset {
    LightHit,
    HeavyHit,
    Ultimate,
}

impl ShakePreset {
    #[must_use]
    pub const fn intensity(self) -> f32 {
        match self {
            Self::LightHit => 0.35,
            Self::HeavyHit => 0.85,
            Self::Ultimate => 1.65,
        }
    }
}

#[must_use]
pub fn apply_camera_deadzone(
    current_focus: Vec3,
    target_focus: Vec3,
    deadzone_xz: f32,
    deadzone_y: f32,
) -> Vec3 {
    let cur = sanitize_vec3(current_focus, Vec3::ZERO);
    let target = sanitize_vec3(target_focus, cur);
    let dz_xz = sanitize_non_negative(deadzone_xz);
    let dz_y = sanitize_non_negative(deadzone_y);

    let delta = target - cur;
    let horiz_dist = delta.x.hypot(delta.z);
    let (next_x, next_z) = if horiz_dist <= dz_xz || horiz_dist <= 1e-8 {
        (cur.x, cur.z)
    } else {
        let ratio = (horiz_dist - dz_xz) / horiz_dist;
        (cur.x + delta.x * ratio, cur.z + delta.z * ratio)
    };

    let abs_dy = delta.y.abs();
    let next_y = if abs_dy <= dz_y {
        cur.y
    } else {
        cur.y + delta.y.signum() * (abs_dy - dz_y)
    };

    Vec3::new(next_x, next_y, next_z)
}

#[inline]
#[must_use]
pub fn clamp_lock_on_pitch(pitch_rad: f32) -> f32 {
    if pitch_rad.is_finite() {
        pitch_rad.clamp(LOCK_ON_MIN_PITCH_RAD, LOCK_ON_MAX_PITCH_RAD)
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraConfig {
    pub default_offset: Vec3,
    pub smoothing_speed: f32,
    pub deadzone_xz: f32,
    pub deadzone_y: f32,
    pub shake_decay: f32,
    pub max_shake: f32,
    pub shake_frequency: f32,
    pub vertical_shake_ratio: f32,
    pub fov_y_rad: f32,
    pub near: f32,
    pub far: f32,
}

impl Default for FollowCameraConfig {
    fn default() -> Self {
        Self {
            default_offset: Vec3::new(0.0, 18.0, 14.0),
            smoothing_speed: 10.0,
            deadzone_xz: 0.0,
            deadzone_y: 0.0,
            shake_decay: 4.5,
            max_shake: 3.0,
            shake_frequency: 42.0,
            vertical_shake_ratio: 0.35,
            fov_y_rad: FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
    }
}

impl FollowCameraConfig {
    #[must_use]
    pub const fn with_deadzone(mut self, deadzone_xz: f32, deadzone_y: f32) -> Self {
        self.deadzone_xz = deadzone_xz;
        self.deadzone_y = deadzone_y;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraRig {
    focus: Vec3,
    offset: Vec3,
    shake_intensity: f32,
    shake_phase: f32,
    config: FollowCameraConfig,
}

impl Default for FollowCameraRig {
    fn default() -> Self {
        Self::with_config(FollowCameraConfig::default())
    }
}

impl FollowCameraRig {
    #[must_use]
    pub const fn with_config(config: FollowCameraConfig) -> Self {
        Self {
            focus: Vec3::ZERO,
            offset: config.default_offset,
            shake_intensity: 0.0,
            shake_phase: 0.0,
            config,
        }
    }

    #[must_use]
    pub const fn config(&self) -> FollowCameraConfig {
        self.config
    }

    #[must_use]
    pub const fn focus(&self) -> Vec3 {
        self.focus
    }

    #[must_use]
    pub const fn offset(&self) -> Vec3 {
        self.offset
    }

    pub fn snap_to(&mut self, target: CameraTarget) {
        self.focus = sanitize_vec3(target.focus, self.focus);
        self.offset = sanitize_vec3(target.offset, self.config.default_offset);
        self.shake_intensity = sanitize_shake(target.shake_intensity, self.config.max_shake);
    }

    pub fn add_shake(&mut self, intensity: f32) {
        if intensity.is_finite() && intensity > 0.0 {
            let max_shake = sanitize_positive(self.config.max_shake, 3.0);
            self.shake_intensity = self.shake_intensity.max(intensity).min(max_shake);
        }
    }

    pub fn trigger_shake_preset(&mut self, preset: ShakePreset) {
        self.add_shake(preset.intensity());
    }

    #[must_use]
    pub const fn shake_intensity(&self) -> f32 {
        self.shake_intensity
    }

    pub fn clear_shake(&mut self) {
        self.shake_intensity = 0.0;
    }

    pub fn reset_for_pie(&mut self) {
        self.focus = Vec3::ZERO;
        self.offset = self.config.default_offset;
        self.shake_intensity = 0.0;
        self.shake_phase = 0.0;
    }

    pub fn update(&mut self, target: CameraTarget, delta_seconds: f32) {
        let dt = sanitize_dt(delta_seconds);
        let speed = sanitize_positive(self.config.smoothing_speed, 10.0);
        let blend = (1.0 - (-speed * dt).exp()).clamp(0.0, 1.0);

        let safe_focus = sanitize_vec3(target.focus, self.focus);
        let deadzoned_focus = apply_camera_deadzone(
            self.focus,
            safe_focus,
            self.config.deadzone_xz,
            self.config.deadzone_y,
        );
        let safe_offset = sanitize_vec3(target.offset, self.offset);
        self.focus = self.focus.lerp(deadzoned_focus, blend);
        self.offset = self.offset.lerp(safe_offset, blend);

        let max_shake = sanitize_positive(self.config.max_shake, 3.0);
        let incoming_shake = sanitize_shake(target.shake_intensity, max_shake);
        self.shake_intensity = self.shake_intensity.max(incoming_shake);

        if self.shake_intensity > 1e-4 {
            let freq = sanitize_positive(self.config.shake_frequency, 42.0);
            let decay = sanitize_positive(self.config.shake_decay, 4.5);
            self.shake_phase += dt * freq;
            if self.shake_phase > TAU * 64.0 {
                self.shake_phase -= TAU * 64.0;
            }
            self.shake_intensity = (self.shake_intensity - decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }
    }

    #[must_use]
    pub fn camera_state(&self) -> CameraState {
        let shake = compute_harmonic_shake(
            self.shake_intensity,
            self.shake_phase,
            self.config.vertical_shake_ratio,
        );
        let focus = self.focus + shake;
        let position = focus + self.offset;

        CameraState {
            position: position.to_array(),
            target: focus.to_array(),
            up: [0.0, 1.0, 0.0],
            near: sanitize_positive(self.config.near, 0.1),
            far: sanitize_positive(self.config.far, 200.0),
            projection: CameraProjection::Perspective {
                fov_y_rad: sanitize_positive(self.config.fov_y_rad, FRAC_PI_4),
            },
        }
    }
}

pub trait CameraObstacleQuery {
    fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoObstacleQuery;

impl CameraObstacleQuery for NoObstacleQuery {
    fn sphere_cast(
        &self,
        _origin: Vec3,
        _direction: Vec3,
        _max_distance: f32,
        _probe_radius: f32,
    ) -> Option<f32> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmConfig {
    pub desired_arm_len: f32,
    pub min_arm_len: f32,
    pub return_speed: f32,
    pub probe_radius: f32,
}

impl Default for SpringArmConfig {
    fn default() -> Self {
        Self {
            desired_arm_len: 5.0,
            min_arm_len: 0.6,
            return_speed: 6.0,
            probe_radius: 0.2,
        }
    }
}

impl SpringArmConfig {
    #[inline]
    #[must_use]
    pub fn probe_radius_for_near(near: f32) -> f32 {
        (sanitize_positive(near, 0.1) * 1.5).max(0.20)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmState {
    current_arm_len: f32,
    config: SpringArmConfig,
}

impl Default for SpringArmState {
    fn default() -> Self {
        Self::new(SpringArmConfig::default())
    }
}

impl SpringArmState {
    #[must_use]
    pub fn new(config: SpringArmConfig) -> Self {
        let desired = sanitize_positive(config.desired_arm_len, 5.0);
        let min_len = sanitize_positive(config.min_arm_len, 0.6).min(desired);
        Self {
            current_arm_len: desired.max(min_len),
            config: SpringArmConfig {
                desired_arm_len: desired,
                min_arm_len: min_len,
                return_speed: sanitize_positive(config.return_speed, 6.0),
                probe_radius: sanitize_positive(config.probe_radius, 0.2),
            },
        }
    }

    #[inline]
    #[must_use]
    pub const fn config(&self) -> SpringArmConfig {
        self.config
    }

    #[inline]
    #[must_use]
    pub const fn current_arm_len(&self) -> f32 {
        self.current_arm_len
    }

    #[inline]
    #[must_use]
    pub fn arm_ratio(&self) -> f32 {
        (self.current_arm_len / self.config.desired_arm_len).clamp(0.0, 1.0)
    }

    #[inline]
    #[must_use]
    pub fn scaled_shoulder_offset(&self, desired_shoulder_offset: Vec3) -> Vec3 {
        sanitize_vec3(desired_shoulder_offset, Vec3::ZERO) * self.arm_ratio()
    }

    pub fn snap_to_desired(&mut self) {
        self.current_arm_len = self.config.desired_arm_len;
    }

    pub fn reset_for_pie(&mut self) {
        self.snap_to_desired();
    }

    pub fn resolve(
        &mut self,
        anchor: Vec3,
        arm_direction: Vec3,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> Vec3 {
        let safe_anchor = sanitize_vec3(anchor, Vec3::ZERO);
        let dir = if arm_direction.is_finite() && arm_direction.length_squared() > 1e-8 {
            arm_direction.normalize()
        } else {
            Vec3::new(0.0, 0.4, 0.916_515_1).normalize()
        };
        let dt = sanitize_dt(delta_seconds);

        let target_len = query
            .sphere_cast(
                safe_anchor,
                dir,
                self.config.desired_arm_len,
                self.config.probe_radius,
            )
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(self.config.desired_arm_len, |hit| {
                hit.clamp(self.config.min_arm_len, self.config.desired_arm_len)
            });

        if target_len < self.current_arm_len {
            self.current_arm_len = target_len;
        } else {
            let blend = (1.0 - (-self.config.return_speed * dt).exp()).clamp(0.0, 1.0);
            self.current_arm_len += (target_len - self.current_arm_len) * blend;
        }
        self.current_arm_len = self
            .current_arm_len
            .clamp(self.config.min_arm_len, self.config.desired_arm_len);

        safe_anchor + dir * self.current_arm_len
    }

    pub fn resolve_with_shoulder(
        &mut self,
        anchor: Vec3,
        arm_direction: Vec3,
        camera_right: Vec3,
        shoulder_offset: f32,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> (Vec3, Vec3) {
        let arm_tip = self.resolve(anchor, arm_direction, delta_seconds, query);
        let safe_shoulder = if shoulder_offset.is_finite() {
            shoulder_offset
        } else {
            0.0
        };
        let scaled_lateral = safe_shoulder * self.arm_ratio();
        if scaled_lateral.abs() <= 1e-6
            || !camera_right.is_finite()
            || camera_right.length_squared() <= 1e-8
        {
            return (arm_tip, Vec3::ZERO);
        }

        let lat_dir = if scaled_lateral >= 0.0 {
            camera_right.normalize()
        } else {
            -camera_right.normalize()
        };
        let desired_lat_dist = scaled_lateral.abs();
        let actual_lat_dist = query
            .sphere_cast(arm_tip, lat_dir, desired_lat_dist, self.config.probe_radius)
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(desired_lat_dist, |hit| hit.clamp(0.0, desired_lat_dist));
        let applied_offset = lat_dir * actual_lat_dist;
        (arm_tip + applied_offset, applied_offset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetLockConfig {
    pub min_pitch_rad: f32,
    pub max_pitch_rad: f32,
    pub max_yaw_speed_rad: f32,
    pub max_pitch_speed_rad: f32,
    pub shoulder_offset: f32,
    pub deadzone_xz: f32,
    pub deadzone_y: f32,
    pub focus_smoothing_speed: f32,
    pub shake_decay: f32,
    pub max_shake: f32,
    pub shake_frequency: f32,
    pub vertical_shake_ratio: f32,
    pub fov_y_rad: f32,
    pub near: f32,
    pub far: f32,
}

impl Default for TargetLockConfig {
    fn default() -> Self {
        Self {
            min_pitch_rad: LOCK_ON_MIN_PITCH_RAD,
            max_pitch_rad: LOCK_ON_MAX_PITCH_RAD,
            max_yaw_speed_rad: 6.0,
            max_pitch_speed_rad: 5.0,
            shoulder_offset: 0.45,
            deadzone_xz: 0.0,
            deadzone_y: 0.0,
            focus_smoothing_speed: 12.0,
            shake_decay: 4.5,
            max_shake: 3.0,
            shake_frequency: 42.0,
            vertical_shake_ratio: 0.35,
            fov_y_rad: FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetLockCameraRig {
    focus: Vec3,
    yaw_rad: f32,
    pitch_rad: f32,
    initial_yaw_rad: f32,
    initial_pitch_rad: f32,
    locked_target: Option<Vec3>,
    spring_arm: SpringArmState,
    shake_intensity: f32,
    shake_phase: f32,
    last_applied_shoulder: Vec3,
    config: TargetLockConfig,
}

impl Default for TargetLockCameraRig {
    fn default() -> Self {
        Self::new(SpringArmConfig::default(), TargetLockConfig::default())
    }
}

impl TargetLockCameraRig {
    #[must_use]
    pub fn new(arm_config: SpringArmConfig, mut config: TargetLockConfig) -> Self {
        let min_p = clamp_lock_on_pitch(config.min_pitch_rad);
        let max_p = clamp_lock_on_pitch(config.max_pitch_rad);
        config.min_pitch_rad = min_p.min(max_p);
        config.max_pitch_rad = min_p.max(max_p);
        let initial_pitch =
            (15.0_f32 * PI / 180.0).clamp(config.min_pitch_rad, config.max_pitch_rad);
        Self {
            focus: Vec3::ZERO,
            yaw_rad: 0.0,
            pitch_rad: initial_pitch,
            initial_yaw_rad: 0.0,
            initial_pitch_rad: initial_pitch,
            locked_target: None,
            spring_arm: SpringArmState::new(arm_config),
            shake_intensity: 0.0,
            shake_phase: 0.0,
            last_applied_shoulder: Vec3::ZERO,
            config,
        }
    }

    #[inline]
    #[must_use]
    pub const fn focus(&self) -> Vec3 {
        self.focus
    }

    #[inline]
    #[must_use]
    pub const fn yaw_rad(&self) -> f32 {
        self.yaw_rad
    }

    #[inline]
    #[must_use]
    pub const fn pitch_rad(&self) -> f32 {
        self.pitch_rad
    }

    #[inline]
    #[must_use]
    pub const fn locked_target(&self) -> Option<Vec3> {
        self.locked_target
    }

    #[inline]
    #[must_use]
    pub const fn spring_arm(&self) -> &SpringArmState {
        &self.spring_arm
    }

    #[inline]
    #[must_use]
    pub fn arm_ratio(&self) -> f32 {
        self.spring_arm.arm_ratio()
    }

    #[inline]
    #[must_use]
    pub const fn last_applied_shoulder(&self) -> Vec3 {
        self.last_applied_shoulder
    }

    #[inline]
    #[must_use]
    pub const fn shake_intensity(&self) -> f32 {
        self.shake_intensity
    }

    #[inline]
    #[must_use]
    pub const fn config(&self) -> TargetLockConfig {
        self.config
    }

    pub fn set_angles(&mut self, yaw_rad: f32, pitch_rad: f32) {
        if yaw_rad.is_finite() {
            self.yaw_rad = wrap_angle_pi(yaw_rad);
        }
        if pitch_rad.is_finite() {
            self.pitch_rad = self.clamp_pitch(pitch_rad);
        }
    }

    pub fn apply_look_delta(&mut self, delta_yaw_rad: f32, delta_pitch_rad: f32) {
        if delta_yaw_rad.is_finite() {
            self.yaw_rad = wrap_angle_pi(self.yaw_rad + delta_yaw_rad);
        }
        if delta_pitch_rad.is_finite() {
            self.pitch_rad = self.clamp_pitch(self.pitch_rad + delta_pitch_rad);
        }
    }

    pub fn set_locked_target(&mut self, target: Option<Vec3>) {
        self.locked_target = target.filter(|v| v.is_finite());
    }

    pub fn clear_lock(&mut self) {
        self.locked_target = None;
    }

    pub fn add_shake(&mut self, intensity: f32) {
        if intensity.is_finite() && intensity > 0.0 {
            let max_shake = sanitize_positive(self.config.max_shake, 3.0);
            self.shake_intensity = self.shake_intensity.max(intensity).min(max_shake);
        }
    }

    pub fn clear_shake(&mut self) {
        self.shake_intensity = 0.0;
    }

    pub fn snap_to(&mut self, focus: Vec3, yaw_rad: f32, pitch_rad: f32) {
        self.focus = sanitize_vec3(focus, self.focus);
        self.set_angles(yaw_rad, pitch_rad);
        self.spring_arm.snap_to_desired();
        self.clear_shake();
        self.last_applied_shoulder = Vec3::ZERO;
    }

    pub fn reset_for_pie(&mut self) {
        self.focus = Vec3::ZERO;
        self.yaw_rad = self.initial_yaw_rad;
        self.pitch_rad = self.initial_pitch_rad;
        self.locked_target = None;
        self.spring_arm.reset_for_pie();
        self.shake_intensity = 0.0;
        self.shake_phase = 0.0;
        self.last_applied_shoulder = Vec3::ZERO;
    }

    pub fn update(
        &mut self,
        anchor_target: Vec3,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> CameraState {
        let dt = sanitize_dt(delta_seconds);
        let speed = sanitize_positive(self.config.focus_smoothing_speed, 12.0);
        let blend = (1.0 - (-speed * dt).exp()).clamp(0.0, 1.0);

        let safe_anchor = sanitize_vec3(anchor_target, self.focus);
        let deadzoned = apply_camera_deadzone(
            self.focus,
            safe_anchor,
            self.config.deadzone_xz,
            self.config.deadzone_y,
        );
        self.focus = self.focus.lerp(deadzoned, blend);

        if let Some(lock_pos) = self.locked_target {
            let to_target = lock_pos - self.focus;
            if to_target.is_finite() && to_target.length_squared() > 1e-8 {
                let desired_arm = -to_target.normalize();
                let horiz = desired_arm.x.hypot(desired_arm.z);
                if horiz > 1e-5 {
                    let desired_yaw = desired_arm.x.atan2(desired_arm.z);
                    let yaw_diff = wrap_angle_pi(desired_yaw - self.yaw_rad);
                    let max_yaw_step = sanitize_positive(self.config.max_yaw_speed_rad, 6.0) * dt;
                    self.yaw_rad =
                        wrap_angle_pi(self.yaw_rad + yaw_diff.clamp(-max_yaw_step, max_yaw_step));
                }

                let desired_pitch = self.clamp_pitch(desired_arm.y.clamp(-1.0, 1.0).asin());
                let pitch_diff = desired_pitch - self.pitch_rad;
                let max_pitch_step = sanitize_positive(self.config.max_pitch_speed_rad, 5.0) * dt;
                let next_pitch = self.pitch_rad + pitch_diff.clamp(-max_pitch_step, max_pitch_step);
                self.pitch_rad = self.clamp_pitch(next_pitch);
            }
        }

        let (sin_y, cos_y) = self.yaw_rad.sin_cos();
        let (sin_p, cos_p) = self.pitch_rad.sin_cos();
        let arm_dir = Vec3::new(sin_y * cos_p, sin_p, cos_y * cos_p);
        let camera_right = Vec3::new(cos_y, 0.0, -sin_y);

        let (cam_pos, applied_shoulder) = self.spring_arm.resolve_with_shoulder(
            self.focus,
            arm_dir,
            camera_right,
            self.config.shoulder_offset,
            dt,
            query,
        );
        self.last_applied_shoulder = applied_shoulder;

        if self.shake_intensity > 1e-4 {
            let freq = sanitize_positive(self.config.shake_frequency, 42.0);
            let decay = sanitize_positive(self.config.shake_decay, 4.5);
            self.shake_phase += dt * freq;
            if self.shake_phase > TAU * 64.0 {
                self.shake_phase -= TAU * 64.0;
            }
            self.shake_intensity = (self.shake_intensity - decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }

        let shake = compute_harmonic_shake(
            self.shake_intensity,
            self.shake_phase,
            self.config.vertical_shake_ratio,
        );
        let final_pos = cam_pos + shake;
        let final_target = self.focus + applied_shoulder + shake;
        let near = sanitize_positive(self.config.near, 0.1);
        let far = sanitize_positive(self.config.far, 200.0).max(near + 0.1);

        CameraState {
            position: final_pos.to_array(),
            target: final_target.to_array(),
            up: [0.0, 1.0, 0.0],
            near,
            far,
            projection: CameraProjection::Perspective {
                fov_y_rad: sanitize_positive(self.config.fov_y_rad, FRAC_PI_4),
            },
        }
    }

    #[inline]
    fn clamp_pitch(&self, pitch_rad: f32) -> f32 {
        clamp_lock_on_pitch(pitch_rad).clamp(self.config.min_pitch_rad, self.config.max_pitch_rad)
    }
}

#[must_use]
pub fn interpolate_camera_target(
    prev_focus: Vec3,
    cur_focus: Vec3,
    offset: Vec3,
    shake_intensity: f32,
    alpha: f32,
) -> CameraTarget {
    let t = if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let a = sanitize_vec3(prev_focus, Vec3::ZERO);
    let b = sanitize_vec3(cur_focus, a);
    CameraTarget {
        focus: a.lerp(b, t),
        offset: sanitize_vec3(offset, FollowCameraConfig::default().default_offset),
        shake_intensity: if shake_intensity.is_finite() && shake_intensity > 0.0 {
            shake_intensity
        } else {
            0.0
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CameraRole {
    #[default]
    Primary,
    Secondary,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderCamera {
    pub role: CameraRole,
    pub active: bool,
    pub priority: i32,
    pub render_layers: RenderLayer,
    pub layer_mask: RenderLayerMask,
    pub projection: CameraProjection,
    pub near: f32,
    pub far: f32,
    pub local_look_offset: Vec3,
    pub look_at: Option<Vec3>,
    pub up: Vec3,
}

impl Default for RenderCamera {
    fn default() -> Self {
        Self::primary()
    }
}

impl RenderCamera {
    #[must_use]
    pub fn primary() -> Self {
        Self {
            role: CameraRole::Primary,
            active: true,
            priority: 0,
            render_layers: RenderLayer::ALL,
            layer_mask: RenderLayerMask::ALL,
            projection: CameraProjection::default(),
            near: 0.1,
            far: 200.0,
            local_look_offset: Vec3::NEG_Z,
            look_at: None,
            up: Vec3::Y,
        }
    }

    #[must_use]
    pub fn secondary(priority: i32) -> Self {
        Self {
            role: CameraRole::Secondary,
            priority,
            ..Self::primary()
        }
    }

    #[must_use]
    pub const fn with_look_at(mut self, target: Vec3) -> Self {
        self.look_at = Some(target);
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub const fn with_render_layers(mut self, layers: RenderLayer) -> Self {
        self.render_layers = layers;
        self.layer_mask = RenderLayerMask::from_raw(layers.bits() as u64);
        self
    }

    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.layer_mask = layer_mask;
        self.render_layers = RenderLayer::from_bits(layer_mask.raw() as u32);
        self
    }

    #[inline]
    #[must_use]
    pub const fn effective_layer_mask(&self) -> RenderLayerMask {
        if self.layer_mask.raw() != RenderLayerMask::ALL.raw() {
            self.layer_mask
        } else if self.render_layers.bits() != RenderLayer::ALL.bits() {
            RenderLayerMask::from_raw(self.render_layers.bits() as u64)
        } else {
            RenderLayerMask::ALL
        }
    }

    #[must_use]
    pub const fn with_projection(mut self, projection: CameraProjection) -> Self {
        self.projection = projection;
        self
    }

    #[must_use]
    pub const fn with_clip_planes(mut self, near: f32, far: f32) -> Self {
        self.near = near;
        self.far = far;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExtractedCamera {
    pub entity: Option<Entity>,
    pub role: CameraRole,
    pub priority: i32,
    pub render_layers: RenderLayer,
    pub layer_mask: RenderLayerMask,
    pub state: CameraState,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtractedCameras {
    pub primary: Option<ExtractedCamera>,
    pub secondary: Vec<ExtractedCamera>,
}

impl ExtractedCameras {
    #[inline]
    #[must_use]
    pub fn primary_state(&self) -> Option<CameraState> {
        self.primary.map(|c| c.state)
    }

    #[inline]
    #[must_use]
    pub fn primary_layer_mask(&self) -> Option<RenderLayerMask> {
        self.primary.map(|c| c.layer_mask)
    }

    #[inline]
    #[must_use]
    pub fn total_count(&self) -> usize {
        usize::from(self.primary.is_some()) + self.secondary.len()
    }

    pub fn reset_for_pie(&mut self) {
        self.primary = None;
        self.secondary.clear();
    }
}

#[must_use]
pub fn extract_cameras(world: &World, alpha: f32) -> ExtractedCameras {
    let safe_alpha = if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        1.0
    };

    let entities = world.query_entities_sorted::<&RenderCamera>();
    let mut primaries: Vec<ExtractedCamera> = Vec::new();
    let mut secondaries: Vec<ExtractedCamera> = Vec::new();

    for entity in entities {
        let Ok(cam_ref) = world.get::<RenderCamera>(entity) else {
            continue;
        };
        if !cam_ref.active {
            continue;
        }
        let cam = *cam_ref;
        drop(cam_ref);

        let transform = resolve_camera_transform(world, entity, safe_alpha);
        let position = sanitize_vec3(transform.translation, Vec3::new(0.0, 1.5, 4.0));
        let target = if let Some(explicit) = cam.look_at {
            sanitize_vec3(explicit, Vec3::ZERO)
        } else {
            let local_off = if cam.local_look_offset.is_finite()
                && cam.local_look_offset.length_squared() > 1e-8
            {
                cam.local_look_offset
            } else {
                Vec3::NEG_Z
            };
            position + transform.rotation * local_off
        };
        let up = if cam.up.is_finite() && cam.up.length_squared() > 1e-8 {
            cam.up.normalize()
        } else {
            Vec3::Y
        };
        let near = sanitize_positive(cam.near, 0.1);
        let far = sanitize_positive(cam.far, 200.0).max(near + 0.1);

        let effective_mask = cam.effective_layer_mask();
        let extracted = ExtractedCamera {
            entity: Some(entity),
            role: cam.role,
            priority: cam.priority,
            render_layers: cam.render_layers,
            layer_mask: effective_mask,
            state: CameraState {
                position: position.to_array(),
                target: target.to_array(),
                up: up.to_array(),
                near,
                far,
                projection: cam.projection,
            },
        };

        match cam.role {
            CameraRole::Primary => primaries.push(extracted),
            CameraRole::Secondary => secondaries.push(extracted),
        }
    }

    primaries.sort_by_key(|c| {
        (
            Reverse(c.priority),
            c.entity.map_or(u64::MAX, |e| e.to_bits().get()),
        )
    });
    secondaries.sort_by_key(|c| {
        (
            Reverse(c.priority),
            c.entity.map_or(u64::MAX, |e| e.to_bits().get()),
        )
    });

    ExtractedCameras {
        primary: primaries.into_iter().next(),
        secondary: secondaries,
    }
}

fn resolve_camera_transform(world: &World, entity: Entity, alpha: f32) -> Transform {
    let has_parent = world.get::<Parent>(entity).is_ok();
    let global = world.get::<GlobalTransform>(entity).ok().map(|g| *g);
    let local = world.get::<Transform>(entity).ok().map(|t| *t);
    let prev = world.get::<PreviousTransform>(entity).ok().map(|p| p.0);

    if !has_parent
        && let Some(prev_t) = prev
        && let Some(cur_t) = local.or_else(|| global.map(|g| g.to_transform()))
    {
        return prev_t.lerp(cur_t, alpha);
    }

    if let Some(g) = global {
        return g.to_transform();
    }
    local.unwrap_or(Transform::IDENTITY)
}

fn compute_harmonic_shake(intensity: f32, phase: f32, vertical_shake_ratio: f32) -> Vec3 {
    let s = intensity.max(0.0);
    let amp = s * (0.4 + 0.6 * s.min(1.0));
    let shake_x = (phase.sin() + 0.35 * (phase * 2.13).sin()) * amp;
    let shake_z = ((phase * 1.37).cos() + 0.30 * (phase * 2.71).sin()) * amp;
    let vertical_ratio = vertical_shake_ratio.clamp(0.0, 1.0);
    let shake_y = (phase * 1.91).sin() * amp * vertical_ratio;
    Vec3::new(shake_x, shake_y, shake_z)
}

fn wrap_angle_pi(angle_rad: f32) -> f32 {
    if !angle_rad.is_finite() {
        return 0.0;
    }
    let mut a = (angle_rad + PI).rem_euclid(TAU) - PI;
    if a <= -PI {
        a += TAU;
    }
    a
}

fn sanitize_dt(delta_seconds: f32) -> f32 {
    if delta_seconds.is_finite() && delta_seconds > 0.0 {
        delta_seconds.min(0.25)
    } else {
        0.0
    }
}

fn sanitize_positive(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        fallback
    }
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_shake(value: f32, max_shake: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value.min(max_shake)
    } else {
        0.0
    }
}

fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}
