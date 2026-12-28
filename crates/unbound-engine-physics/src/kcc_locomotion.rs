use crate::determinism::{det_acos, det_cos, det_sin, det_sqrt};
use glam::Vec3;
use serde::{Deserialize, Serialize};

const NORM_EPSILON_SQ: f32 = 1.0e-12;
const DEFAULT_MAX_STEP_HEIGHT: f32 = 0.35;
const DEFAULT_STEP_UP_SMOOTH_FACTOR: f32 = 0.5;
const DEFAULT_STEP_DOWN_SNAP: f32 = 0.35;
const DEFAULT_STEP_DOWN_SMOOTH_FACTOR: f32 = 0.75;
const DEFAULT_MAX_SLOPE_DEG: f32 = 45.0;
const DEFAULT_SLIDE_GRAVITY: f32 = 20.0;
const DEFAULT_SLIDE_FRICTION: f32 = 0.15;
const DEFAULT_MAX_SLIDE_SPEED: f32 = 18.0;
const DEFAULT_JUMP_SPEED: f32 = 9.5;
const DEFAULT_MAX_CARRIED_SPEED: f32 = 40.0;

#[must_use]
fn sanitize_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() { value } else { fallback }
}

#[must_use]
fn sanitize_non_negative(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        fallback
    }
}

#[must_use]
fn sanitize_vec3(value: Vec3) -> Vec3 {
    Vec3::new(
        sanitize_f32(value.x, 0.0),
        sanitize_f32(value.y, 0.0),
        sanitize_f32(value.z, 0.0),
    )
}

#[must_use]
fn det_normalize(value: Vec3) -> Option<Vec3> {
    if !value.is_finite() {
        return None;
    }
    let len_sq = value.length_squared();
    if !len_sq.is_finite() || len_sq <= NORM_EPSILON_SQ {
        return None;
    }
    let inv_len = 1.0 / det_sqrt(len_sq);
    let unit = value * inv_len;
    unit.is_finite().then_some(unit)
}

#[must_use]
fn det_length(value: Vec3) -> f32 {
    let clean = sanitize_vec3(value);
    let len_sq = clean.length_squared();
    if !len_sq.is_finite() || len_sq <= 0.0 {
        0.0
    } else {
        det_sqrt(len_sq)
    }
}

#[must_use]
fn clamp_vec3_length(value: Vec3, max_length: f32) -> Vec3 {
    let clean = sanitize_vec3(value);
    let limit = sanitize_non_negative(max_length, 0.0);
    if limit <= 0.0 {
        return Vec3::ZERO;
    }
    let len = det_length(clean);
    if len > limit && len > 0.0 {
        clean * (limit / len)
    } else {
        clean
    }
}

#[must_use]
fn rotate_around_unit_axis(vector: Vec3, unit_axis: Vec3, radians: f32) -> Vec3 {
    let clean_v = sanitize_vec3(vector);
    let clean_rad = sanitize_f32(radians, 0.0);
    if clean_rad == 0.0 {
        return clean_v;
    }
    let cos_a = det_cos(clean_rad);
    let sin_a = det_sin(clean_rad);
    let parallel = unit_axis * clean_v.dot(unit_axis);
    let perp = clean_v - parallel;
    let rotated = parallel + perp * cos_a + unit_axis.cross(perp) * sin_a;
    sanitize_vec3(rotated)
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KccLocomotionConfig {
    pub up: Vec3,
    pub max_step_height: f32,
    pub step_up_smooth_factor: f32,
    pub step_down_snap: f32,
    pub step_down_smooth_factor: f32,
    pub max_slope_angle_rad: f32,
    pub slide_gravity: f32,
    pub slide_friction: f32,
    pub max_slide_speed: f32,
    pub coyote_ticks: u8,
    pub jump_buffer_ticks: u8,
    pub suppress_snap_on_jump_ticks: u8,
    pub jump_speed: f32,
    pub inherit_platform_velocity_on_leave: bool,
    pub max_carried_speed: f32,
}

impl Default for KccLocomotionConfig {
    fn default() -> Self {
        Self {
            up: Vec3::Y,
            max_step_height: DEFAULT_MAX_STEP_HEIGHT,
            step_up_smooth_factor: DEFAULT_STEP_UP_SMOOTH_FACTOR,
            step_down_snap: DEFAULT_STEP_DOWN_SNAP,
            step_down_smooth_factor: DEFAULT_STEP_DOWN_SMOOTH_FACTOR,
            max_slope_angle_rad: DEFAULT_MAX_SLOPE_DEG.to_radians(),
            slide_gravity: DEFAULT_SLIDE_GRAVITY,
            slide_friction: DEFAULT_SLIDE_FRICTION,
            max_slide_speed: DEFAULT_MAX_SLIDE_SPEED,
            coyote_ticks: 6,
            jump_buffer_ticks: 8,
            suppress_snap_on_jump_ticks: 2,
            jump_speed: DEFAULT_JUMP_SPEED,
            inherit_platform_velocity_on_leave: true,
            max_carried_speed: DEFAULT_MAX_CARRIED_SPEED,
        }
    }
}

impl KccLocomotionConfig {
    #[must_use]
    pub const fn with_step_heights(mut self, max_step_height: f32, step_down_snap: f32) -> Self {
        self.max_step_height = max_step_height;
        self.step_down_snap = step_down_snap;
        self
    }

    #[must_use]
    pub const fn with_step_smoothing(
        mut self,
        step_up_smooth_factor: f32,
        step_down_smooth_factor: f32,
    ) -> Self {
        self.step_up_smooth_factor = step_up_smooth_factor;
        self.step_down_smooth_factor = step_down_smooth_factor;
        self
    }

    #[must_use]
    pub const fn with_max_slope_angle_rad(mut self, max_slope_angle_rad: f32) -> Self {
        self.max_slope_angle_rad = max_slope_angle_rad;
        self
    }

    #[must_use]
    pub const fn with_coyote_ticks(mut self, coyote_ticks: u8) -> Self {
        self.coyote_ticks = coyote_ticks;
        self
    }

    #[must_use]
    pub const fn with_jump_buffer_ticks(mut self, jump_buffer_ticks: u8) -> Self {
        self.jump_buffer_ticks = jump_buffer_ticks;
        self
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let up = det_normalize(self.up).unwrap_or(Vec3::Y);
        let max_step_height = sanitize_non_negative(self.max_step_height, DEFAULT_MAX_STEP_HEIGHT);
        let step_up_smooth_factor =
            sanitize_f32(self.step_up_smooth_factor, DEFAULT_STEP_UP_SMOOTH_FACTOR)
                .clamp(0.05, 1.0);
        let step_down_snap = sanitize_non_negative(self.step_down_snap, DEFAULT_STEP_DOWN_SNAP);
        let step_down_smooth_factor = sanitize_f32(
            self.step_down_smooth_factor,
            DEFAULT_STEP_DOWN_SMOOTH_FACTOR,
        )
        .clamp(0.05, 1.0);
        let max_slope_angle_rad =
            sanitize_f32(self.max_slope_angle_rad, DEFAULT_MAX_SLOPE_DEG.to_radians())
                .clamp(0.0, std::f32::consts::FRAC_PI_2);
        let slide_gravity = sanitize_non_negative(self.slide_gravity, DEFAULT_SLIDE_GRAVITY);
        let slide_friction =
            sanitize_f32(self.slide_friction, DEFAULT_SLIDE_FRICTION).clamp(0.0, 1.0);
        let max_slide_speed = sanitize_non_negative(self.max_slide_speed, DEFAULT_MAX_SLIDE_SPEED);
        let jump_speed = sanitize_non_negative(self.jump_speed, DEFAULT_JUMP_SPEED);
        let max_carried_speed =
            sanitize_non_negative(self.max_carried_speed, DEFAULT_MAX_CARRIED_SPEED);

        Self {
            up,
            max_step_height,
            step_up_smooth_factor,
            step_down_snap,
            step_down_smooth_factor,
            max_slope_angle_rad,
            slide_gravity,
            slide_friction,
            max_slide_speed,
            coyote_ticks: self.coyote_ticks,
            jump_buffer_ticks: self.jump_buffer_ticks,
            suppress_snap_on_jump_ticks: self.suppress_snap_on_jump_ticks,
            jump_speed,
            inherit_platform_velocity_on_leave: self.inherit_platform_velocity_on_leave,
            max_carried_speed,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MovingPlatformCarry {
    pub platform_id: u64,
    pub pivot: Vec3,
    pub linear_delta: Vec3,
    pub yaw_delta_rad: f32,
}

impl MovingPlatformCarry {
    #[must_use]
    pub const fn new(
        platform_id: u64,
        pivot: Vec3,
        linear_delta: Vec3,
        yaw_delta_rad: f32,
    ) -> Self {
        Self {
            platform_id,
            pivot,
            linear_delta,
            yaw_delta_rad,
        }
    }

    #[must_use]
    pub fn compute_displacement(
        &self,
        character_position: Vec3,
        up: Vec3,
        dt: f32,
        max_carried_speed: f32,
    ) -> MovingPlatformCarryOutcome {
        let unit_up = det_normalize(up).unwrap_or(Vec3::Y);
        let clean_pos = sanitize_vec3(character_position);
        let clean_pivot = sanitize_vec3(self.pivot);
        let translation_delta = sanitize_vec3(self.linear_delta);
        let yaw_delta_rad = sanitize_f32(self.yaw_delta_rad, 0.0);
        let offset = clean_pos - clean_pivot;
        let rotated_offset = rotate_around_unit_axis(offset, unit_up, yaw_delta_rad);
        let rotational_delta = sanitize_vec3(rotated_offset - offset);
        let total_delta = sanitize_vec3(translation_delta + rotational_delta);
        let clean_dt = sanitize_non_negative(dt, 0.0);
        let raw_velocity = if clean_dt > 1.0e-6 {
            sanitize_vec3(total_delta / clean_dt)
        } else {
            Vec3::ZERO
        };
        let inherited_velocity = clamp_vec3_length(raw_velocity, max_carried_speed);

        MovingPlatformCarryOutcome {
            translation_delta,
            rotational_delta,
            total_delta,
            yaw_delta_rad,
            inherited_velocity,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MovingPlatformCarryOutcome {
    pub translation_delta: Vec3,
    pub rotational_delta: Vec3,
    pub total_delta: Vec3,
    pub yaw_delta_rad: f32,
    pub inherited_velocity: Vec3,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StepProbe {
    pub ground_normal: Option<Vec3>,
    pub ground_distance: Option<f32>,
    pub step_up_height: Option<f32>,
    pub step_up_clearance_ok: bool,
    pub step_up_surface_normal: Option<Vec3>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlopeClassification {
    #[default]
    Airborne,
    Walkable,
    TooSteep,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KccLocomotionInput {
    pub position: Vec3,
    pub desired_horizontal_velocity: Vec3,
    pub vertical_velocity: f32,
    pub jump_pressed: bool,
    pub dt: f32,
    pub probe: StepProbe,
    pub moving_platform: Option<MovingPlatformCarry>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KccLocomotionStepResult {
    pub next_position: Vec3,
    pub effective_displacement: Vec3,
    pub horizontal_velocity: Vec3,
    pub vertical_velocity: f32,
    pub yaw_delta_rad: f32,
    pub grounded: bool,
    pub jumped: bool,
    pub stepped_up: bool,
    pub step_up_delta: f32,
    pub snapped_down: bool,
    pub step_down_delta: f32,
    pub slope_classification: SlopeClassification,
    pub slope_angle_rad: f32,
    pub is_sliding_down_slope: bool,
    pub platform_carry: MovingPlatformCarryOutcome,
    pub coyote_ticks_remaining: u8,
    pub jump_buffer_ticks_remaining: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KccLocomotionSolver {
    config: KccLocomotionConfig,
    grounded: bool,
    coyote_ticks_remaining: u8,
    jump_buffer_ticks_remaining: u8,
    suppress_snap_ticks: u8,
    slide_velocity: Vec3,
    last_platform_id: Option<u64>,
    last_platform_velocity: Vec3,
    active_carried_velocity: Vec3,
    tick_counter: u64,
}

impl Default for KccLocomotionSolver {
    fn default() -> Self {
        Self::new(KccLocomotionConfig::default())
    }
}

impl KccLocomotionSolver {
    #[must_use]
    pub fn new(config: KccLocomotionConfig) -> Self {
        Self {
            config: config.sanitized(),
            grounded: false,
            coyote_ticks_remaining: 0,
            jump_buffer_ticks_remaining: 0,
            suppress_snap_ticks: 0,
            slide_velocity: Vec3::ZERO,
            last_platform_id: None,
            last_platform_velocity: Vec3::ZERO,
            active_carried_velocity: Vec3::ZERO,
            tick_counter: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &KccLocomotionConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: KccLocomotionConfig) {
        self.config = config.sanitized();
    }

    pub fn reset(&mut self) {
        self.grounded = false;
        self.coyote_ticks_remaining = 0;
        self.jump_buffer_ticks_remaining = 0;
        self.suppress_snap_ticks = 0;
        self.slide_velocity = Vec3::ZERO;
        self.last_platform_id = None;
        self.last_platform_velocity = Vec3::ZERO;
        self.active_carried_velocity = Vec3::ZERO;
        self.tick_counter = 0;
    }

    #[must_use]
    pub const fn is_grounded(&self) -> bool {
        self.grounded
    }

    #[must_use]
    pub const fn coyote_ticks_remaining(&self) -> u8 {
        self.coyote_ticks_remaining
    }

    #[must_use]
    pub const fn jump_buffer_ticks_remaining(&self) -> u8 {
        self.jump_buffer_ticks_remaining
    }

    #[must_use]
    pub const fn tick_counter(&self) -> u64 {
        self.tick_counter
    }

    #[must_use]
    pub const fn slide_velocity(&self) -> Vec3 {
        self.slide_velocity
    }

    #[must_use]
    pub const fn active_carried_velocity(&self) -> Vec3 {
        self.active_carried_velocity
    }

    #[must_use]
    pub fn classify_slope(&self, normal: Vec3) -> (SlopeClassification, f32) {
        let Some(unit_normal) = det_normalize(normal) else {
            return (SlopeClassification::Airborne, 0.0);
        };
        let up = self.config.up;
        let alignment = unit_normal.dot(up).clamp(-1.0, 1.0);
        let angle = det_acos(alignment);
        if alignment <= 0.0 {
            return (SlopeClassification::TooSteep, angle);
        }
        if angle <= self.config.max_slope_angle_rad {
            (SlopeClassification::Walkable, angle)
        } else {
            (SlopeClassification::TooSteep, angle)
        }
    }

    #[must_use]
    pub fn project_onto_slope(&self, vector: Vec3, normal: Vec3) -> Vec3 {
        let clean_v = sanitize_vec3(vector);
        let Some(unit_normal) = det_normalize(normal) else {
            return clean_v;
        };
        sanitize_vec3(clean_v - unit_normal * clean_v.dot(unit_normal))
    }

    #[must_use]
    pub fn compute_steep_slope_downhill_dir(&self, normal: Vec3) -> Vec3 {
        let Some(unit_normal) = det_normalize(normal) else {
            return Vec3::ZERO;
        };
        let gravity_dir = -self.config.up;
        let downhill = gravity_dir - unit_normal * gravity_dir.dot(unit_normal);
        det_normalize(downhill).unwrap_or(Vec3::ZERO)
    }

    #[must_use]
    pub fn evaluate_platform_carry(
        &self,
        carry: &MovingPlatformCarry,
        character_position: Vec3,
        dt: f32,
    ) -> MovingPlatformCarryOutcome {
        carry.compute_displacement(
            character_position,
            self.config.up,
            dt,
            self.config.max_carried_speed,
        )
    }

    pub fn step(&mut self, input: &KccLocomotionInput) -> KccLocomotionStepResult {
        let up = self.config.up;
        let position = sanitize_vec3(input.position);
        let dt = sanitize_non_negative(input.dt, 0.0);
        let desired_raw = sanitize_vec3(input.desired_horizontal_velocity);
        let desired_horizontal = sanitize_vec3(desired_raw - up * desired_raw.dot(up));
        let mut vertical_velocity = sanitize_f32(input.vertical_velocity, 0.0);

        let was_grounded = self.grounded;
        let unit_ground_normal = input.probe.ground_normal.and_then(det_normalize);
        let (mut slope_classification, slope_angle_rad) = match unit_ground_normal {
            Some(normal) => self.classify_slope(normal),
            None => (SlopeClassification::Airborne, 0.0),
        };

        let mut grounded = slope_classification == SlopeClassification::Walkable;
        let mut snapped_down = false;
        let mut step_down_delta = 0.0_f32;

        if !grounded
            && slope_classification == SlopeClassification::Airborne
            && was_grounded
            && self.suppress_snap_ticks == 0
            && !input.jump_pressed
            && vertical_velocity <= 0.0
            && let Some(raw_dist) = input.probe.ground_distance
            && raw_dist.is_finite()
            && raw_dist > 0.0
            && raw_dist <= self.config.step_down_snap
        {
            step_down_delta = raw_dist * self.config.step_down_smooth_factor;
            snapped_down = true;
            grounded = true;
            slope_classification = SlopeClassification::Walkable;
        }

        let mut platform_carry = MovingPlatformCarryOutcome::default();
        if grounded {
            if let Some(carry) = input.moving_platform {
                platform_carry = self.evaluate_platform_carry(&carry, position, dt);
                self.last_platform_id = Some(carry.platform_id);
                self.last_platform_velocity = platform_carry.inherited_velocity;
                self.active_carried_velocity = Vec3::ZERO;
            } else {
                self.last_platform_id = None;
                self.last_platform_velocity = Vec3::ZERO;
                self.active_carried_velocity = Vec3::ZERO;
            }
        } else if self.last_platform_id.is_some() {
            if self.config.inherit_platform_velocity_on_leave {
                self.active_carried_velocity = self.last_platform_velocity;
            } else {
                self.active_carried_velocity = Vec3::ZERO;
            }
            self.last_platform_id = None;
            self.last_platform_velocity = Vec3::ZERO;
        }

        if grounded {
            self.coyote_ticks_remaining = self.config.coyote_ticks;
        }
        if input.jump_pressed {
            self.jump_buffer_ticks_remaining = self.config.jump_buffer_ticks;
        }

        let mut jumped = false;
        if self.coyote_ticks_remaining > 0 && self.jump_buffer_ticks_remaining > 0 {
            jumped = true;
            self.coyote_ticks_remaining = 0;
            self.jump_buffer_ticks_remaining = 0;
            self.suppress_snap_ticks = self.config.suppress_snap_on_jump_ticks;
            grounded = false;
            if snapped_down {
                snapped_down = false;
                step_down_delta = 0.0;
            }
            if self.config.inherit_platform_velocity_on_leave && self.last_platform_id.is_some() {
                self.active_carried_velocity = self.last_platform_velocity;
                self.last_platform_id = None;
                self.last_platform_velocity = Vec3::ZERO;
            }
            vertical_velocity = vertical_velocity.max(self.config.jump_speed);
        } else {
            if !grounded {
                self.coyote_ticks_remaining = self.coyote_ticks_remaining.saturating_sub(1);
            }
            self.jump_buffer_ticks_remaining = self.jump_buffer_ticks_remaining.saturating_sub(1);
        }

        let mut stepped_up = false;
        let mut step_up_delta = 0.0_f32;
        if !jumped
            && input.probe.step_up_clearance_ok
            && let Some(raw_step_h) = input.probe.step_up_height
            && raw_step_h.is_finite()
            && raw_step_h > 0.0
            && raw_step_h <= self.config.max_step_height
        {
            let top_walkable = match input.probe.step_up_surface_normal {
                Some(top_normal) => {
                    self.classify_slope(top_normal).0 == SlopeClassification::Walkable
                }
                None => true,
            };
            if top_walkable {
                step_up_delta = raw_step_h * self.config.step_up_smooth_factor;
                stepped_up = true;
                grounded = true;
                if snapped_down {
                    snapped_down = false;
                    step_down_delta = 0.0;
                }
            }
        }

        let mut is_sliding_down_slope = false;
        let horizontal_velocity: Vec3;
        let motion_displacement: Vec3;

        if jumped {
            self.slide_velocity = Vec3::ZERO;
            let combined_horizontal =
                sanitize_vec3(desired_horizontal + self.active_carried_velocity);
            horizontal_velocity =
                sanitize_vec3(combined_horizontal - up * combined_horizontal.dot(up));
            let carried_vertical = self.active_carried_velocity.dot(up);
            vertical_velocity = sanitize_f32(vertical_velocity + carried_vertical.max(0.0), 0.0);
            motion_displacement =
                sanitize_vec3((horizontal_velocity + up * vertical_velocity) * dt);
        } else if slope_classification == SlopeClassification::TooSteep
            && let Some(normal) = unit_ground_normal
        {
            is_sliding_down_slope = true;
            let downhill_dir = self.compute_steep_slope_downhill_dir(normal);
            let sin_slope = det_sin(slope_angle_rad).clamp(0.0, 1.0);
            let damp = (1.0 - self.config.slide_friction * dt).clamp(0.0, 1.0);
            let accel = downhill_dir * (self.config.slide_gravity * sin_slope * dt);
            self.slide_velocity = clamp_vec3_length(
                self.slide_velocity * damp + accel,
                self.config.max_slide_speed,
            );

            let projected_input = self.project_onto_slope(desired_horizontal, normal);
            let uphill_component = projected_input.dot(up);
            let clamped_input = if uphill_component > 0.0 {
                let lateral = projected_input - downhill_dir * projected_input.dot(downhill_dir);
                sanitize_vec3(lateral - up * lateral.dot(up))
            } else {
                projected_input
            };

            let total_slope_vel = sanitize_vec3(self.slide_velocity + clamped_input);
            horizontal_velocity = sanitize_vec3(total_slope_vel - up * total_slope_vel.dot(up));
            vertical_velocity = sanitize_f32(total_slope_vel.dot(up), 0.0);
            motion_displacement = sanitize_vec3(total_slope_vel * dt);
        } else if grounded {
            self.slide_velocity = Vec3::ZERO;
            if let Some(normal) = unit_ground_normal {
                let projected = self.project_onto_slope(desired_horizontal, normal);
                let desired_speed = det_length(desired_horizontal);
                let slope_vel = match det_normalize(projected) {
                    Some(dir) if desired_speed > 0.0 => dir * desired_speed,
                    _ => Vec3::ZERO,
                };
                horizontal_velocity = sanitize_vec3(slope_vel - up * slope_vel.dot(up));
                vertical_velocity = sanitize_f32(slope_vel.dot(up), 0.0);
                motion_displacement = sanitize_vec3(slope_vel * dt);
            } else {
                horizontal_velocity = desired_horizontal;
                vertical_velocity = 0.0;
                motion_displacement = sanitize_vec3(desired_horizontal * dt);
            }
        } else {
            self.slide_velocity = Vec3::ZERO;
            let combined_horizontal =
                sanitize_vec3(desired_horizontal + self.active_carried_velocity);
            horizontal_velocity =
                sanitize_vec3(combined_horizontal - up * combined_horizontal.dot(up));
            motion_displacement =
                sanitize_vec3((horizontal_velocity + up * vertical_velocity) * dt);
        }

        let step_vertical_delta = up * (step_up_delta - step_down_delta);
        let effective_displacement =
            sanitize_vec3(motion_displacement + step_vertical_delta + platform_carry.total_delta);
        let next_position = sanitize_vec3(position + effective_displacement);

        self.grounded = grounded;
        if !jumped {
            self.suppress_snap_ticks = self.suppress_snap_ticks.saturating_sub(1);
        }
        self.tick_counter = self.tick_counter.wrapping_add(1);

        KccLocomotionStepResult {
            next_position,
            effective_displacement,
            horizontal_velocity,
            vertical_velocity,
            yaw_delta_rad: platform_carry.yaw_delta_rad,
            grounded,
            jumped,
            stepped_up,
            step_up_delta,
            snapped_down,
            step_down_delta,
            slope_classification,
            slope_angle_rad,
            is_sliding_down_slope,
            platform_carry,
            coyote_ticks_remaining: self.coyote_ticks_remaining,
            jump_buffer_ticks_remaining: self.jump_buffer_ticks_remaining,
        }
    }
}
