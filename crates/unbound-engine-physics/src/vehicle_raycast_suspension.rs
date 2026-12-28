//! Deterministic raycast suspension vehicle dynamics and tire friction-circle solver.
//!
//! SSOT for raycast suspension spring-damper forces, per-axle anti-roll bar load transfer,
//! simplified Pacejka longitudinal/lateral tire grip, and friction-circle clamping in
//! `unbound-engine-physics`.

use std::collections::BTreeMap;

use glam::{Quat, Vec3};
use serde::{Deserialize, Serialize};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::determinism::{det_atan2, det_cos, det_sin, det_sqrt};

/// Domain separator for BLAKE3 state hashing of [`VehicleRaycastSuspensionSolver`].
pub const VEHICLE_RAYCAST_SUSPENSION_HASH_DOMAIN: &[u8] =
    b"unbound.physics.vehicle_raycast_suspension.v1";

/// Default chassis mass in kilograms used when an invalid mass is supplied.
pub const DEFAULT_CHASSIS_MASS: f32 = 1_200.0;
/// Default maximum front wheel steering angle in radians (~31.5 degrees).
pub const DEFAULT_MAX_STEER_ANGLE_RAD: f32 = 0.55;
/// Default low-speed threshold (m/s) used for smooth low-speed braking and lateral damping.
pub const DEFAULT_LOW_SPEED_DAMPING_THRESHOLD: f32 = 0.5;
/// Default maximum net force clamp per physics step in Newtons.
pub const DEFAULT_MAX_TOTAL_FORCE: f32 = 120_000.0;
/// Default peak longitudinal drive force per driven wheel in Newtons.
pub const DEFAULT_MAX_DRIVE_FORCE: f32 = 6_000.0;
/// Default peak braking force per wheel in Newtons.
pub const DEFAULT_MAX_BRAKE_FORCE: f32 = 8_000.0;
/// Default lateral grip multiplier applied to non-steerable rear wheels under handbrake.
pub const DEFAULT_HANDBRAKE_REAR_GRIP_SCALE: f32 = 0.25;
/// Default simplified Pacejka stiffness factor (B).
pub const DEFAULT_PACEJKA_STIFFNESS_B: f32 = 8.0;
/// Default simplified Pacejka shape factor (C).
pub const DEFAULT_PACEJKA_SHAPE_C: f32 = 1.35;
/// Default simplified Pacejka curvature factor (E).
pub const DEFAULT_PACEJKA_CURVATURE_E: f32 = 0.2;
/// Default rolling resistance coefficient.
pub const DEFAULT_ROLLING_RESISTANCE_COEFF: f32 = 0.015;

const EPSILON_NORMAL_LEN_SQ: f32 = 1.0e-12;
const EPSILON_FORCE: f32 = 1.0e-6;
const MAX_ABS_SLIP: f32 = 10.0;

/// Lateral side of a wheel on its axle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WheelSide {
    Left,
    Right,
}

impl WheelSide {
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
        }
    }
}

/// Static suspension and tire configuration for a single wheel.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WheelConfig {
    pub wheel_id: u16,
    pub axle_id: u8,
    pub side: WheelSide,
    pub hardpoint_local: [f32; 3],
    pub rest_length: f32,
    pub wheel_radius: f32,
    pub spring_stiffness: f32,
    pub rebound_damping: f32,
    pub compression_damping: f32,
    pub max_suspension_force: f32,
    pub friction_coeff: f32,
    pub steerable: bool,
    pub driven: bool,
}

impl Default for WheelConfig {
    fn default() -> Self {
        Self {
            wheel_id: 0,
            axle_id: 0,
            side: WheelSide::Left,
            hardpoint_local: [0.0, 0.0, 0.0],
            rest_length: 0.45,
            wheel_radius: 0.35,
            spring_stiffness: 35_000.0,
            rebound_damping: 4_200.0,
            compression_damping: 3_200.0,
            max_suspension_force: 25_000.0,
            friction_coeff: 1.1,
            steerable: false,
            driven: false,
        }
    }
}

impl WheelConfig {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(self.wheel_id));
        hasher.write_u32(u32::from(self.axle_id));
        hasher.write_bytes(&[self.side.discriminant()]);
        for component in self.hardpoint_local {
            hasher.write_f32(component);
        }
        hasher.write_f32(self.rest_length);
        hasher.write_f32(self.wheel_radius);
        hasher.write_f32(self.spring_stiffness);
        hasher.write_f32(self.rebound_damping);
        hasher.write_f32(self.compression_damping);
        hasher.write_f32(self.max_suspension_force);
        hasher.write_f32(self.friction_coeff);
        hasher.write_bool(self.steerable);
        hasher.write_bool(self.driven);
    }
}

/// Vehicle-level suspension, anti-roll, steering, and tire parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VehicleSuspensionConfig {
    pub chassis_mass: f32,
    pub anti_roll_stiffness_by_axle: BTreeMap<u8, f32>,
    pub max_steer_angle_rad: f32,
    pub low_speed_damping_threshold: f32,
    pub max_total_force: f32,
    pub max_drive_force: f32,
    pub max_brake_force: f32,
    pub handbrake_rear_grip_scale: f32,
    pub pacejka_stiffness_b: f32,
    pub pacejka_shape_c: f32,
    pub pacejka_curvature_e: f32,
    pub rolling_resistance_coeff: f32,
}

impl Default for VehicleSuspensionConfig {
    fn default() -> Self {
        let mut anti_roll_stiffness_by_axle = BTreeMap::new();
        anti_roll_stiffness_by_axle.insert(0, 8_000.0);
        anti_roll_stiffness_by_axle.insert(1, 6_500.0);
        Self {
            chassis_mass: DEFAULT_CHASSIS_MASS,
            anti_roll_stiffness_by_axle,
            max_steer_angle_rad: DEFAULT_MAX_STEER_ANGLE_RAD,
            low_speed_damping_threshold: DEFAULT_LOW_SPEED_DAMPING_THRESHOLD,
            max_total_force: DEFAULT_MAX_TOTAL_FORCE,
            max_drive_force: DEFAULT_MAX_DRIVE_FORCE,
            max_brake_force: DEFAULT_MAX_BRAKE_FORCE,
            handbrake_rear_grip_scale: DEFAULT_HANDBRAKE_REAR_GRIP_SCALE,
            pacejka_stiffness_b: DEFAULT_PACEJKA_STIFFNESS_B,
            pacejka_shape_c: DEFAULT_PACEJKA_SHAPE_C,
            pacejka_curvature_e: DEFAULT_PACEJKA_CURVATURE_E,
            rolling_resistance_coeff: DEFAULT_ROLLING_RESISTANCE_COEFF,
        }
    }
}

impl VehicleSuspensionConfig {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.chassis_mass);
        hasher.write_u64(self.anti_roll_stiffness_by_axle.len() as u64);
        for (&axle_id, &stiffness) in &self.anti_roll_stiffness_by_axle {
            hasher.write_u32(u32::from(axle_id));
            hasher.write_f32(stiffness);
        }
        hasher.write_f32(self.max_steer_angle_rad);
        hasher.write_f32(self.low_speed_damping_threshold);
        hasher.write_f32(self.max_total_force);
        hasher.write_f32(self.max_drive_force);
        hasher.write_f32(self.max_brake_force);
        hasher.write_f32(self.handbrake_rear_grip_scale);
        hasher.write_f32(self.pacejka_stiffness_b);
        hasher.write_f32(self.pacejka_shape_c);
        hasher.write_f32(self.pacejka_curvature_e);
        hasher.write_f32(self.rolling_resistance_coeff);
    }
}

/// External raycast contact sample for a single wheel.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WheelContactSample {
    pub wheel_id: u16,
    pub grounded: bool,
    pub hit_distance: f32,
    pub surface_normal: [f32; 3],
    pub surface_friction_scale: f32,
    pub wheel_velocity_world: [f32; 3],
}

impl Default for WheelContactSample {
    fn default() -> Self {
        Self {
            wheel_id: 0,
            grounded: false,
            hit_distance: 0.0,
            surface_normal: [0.0, 1.0, 0.0],
            surface_friction_scale: 1.0,
            wheel_velocity_world: [0.0, 0.0, 0.0],
        }
    }
}

/// Driver control inputs for a single fixed physics step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct VehicleControlInput {
    pub throttle: f32,
    pub brake: f32,
    pub steer: f32,
    pub handbrake: bool,
}

/// Per-wheel solved suspension and tire force outputs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WheelForceOutput {
    pub wheel_id: u16,
    pub axle_id: u8,
    pub side: WheelSide,
    pub grounded: bool,
    pub compression: f32,
    pub compression_ratio: f32,
    pub compression_velocity: f32,
    pub normal_force: f32,
    pub anti_roll_transfer_force: f32,
    pub longitudinal_force: f32,
    pub lateral_force: f32,
    pub longitudinal_slip: f32,
    pub lateral_slip: f32,
    pub friction_circle_clamped: bool,
    pub steer_angle_rad: f32,
    pub world_force: [f32; 3],
    pub world_torque: [f32; 3],
}

/// Aggregated output for a single vehicle suspension solve step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VehicleStepOutput {
    pub step_index: u64,
    pub wheels: Vec<WheelForceOutput>,
    pub total_force: [f32; 3],
    pub total_torque: [f32; 3],
    pub grounded_wheel_count: usize,
    pub sanitized_input_count: u32,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct WheelRuntimeState {
    prev_compression: f32,
    last_compression_velocity: f32,
    last_longitudinal_slip: f32,
    last_lateral_slip: f32,
    was_grounded: bool,
}

impl WheelRuntimeState {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.prev_compression);
        hasher.write_f32(self.last_compression_velocity);
        hasher.write_f32(self.last_longitudinal_slip);
        hasher.write_f32(self.last_lateral_slip);
        hasher.write_bool(self.was_grounded);
    }
}

#[derive(Debug, Clone, PartialEq)]
struct VehicleSolverPieSnapshot {
    config: VehicleSuspensionConfig,
    wheels: BTreeMap<u16, WheelConfig>,
    wheel_states: BTreeMap<u16, WheelRuntimeState>,
    step_count: u64,
    total_sanitized_inputs: u64,
}

#[derive(Debug, Clone, Copy)]
struct IntermediateWheelSolve {
    wheel_id: u16,
    axle_id: u8,
    side: WheelSide,
    grounded: bool,
    compression: f32,
    compression_ratio: f32,
    compression_velocity: f32,
    base_normal_force: f32,
    normal_force: f32,
    anti_roll_transfer_force: f32,
    max_suspension_force: f32,
    surface_normal: Vec3,
    surface_friction_scale: f32,
    wheel_velocity_world: Vec3,
}

/// Deterministic raycast suspension and tire friction-circle solver.
///
/// Uses `BTreeMap` keyed by `wheel_id` and `axle_id` for deterministic traversal,
/// provides domain-separated BLAKE3 state hashing, and supports zero-residue PIE reset
/// and snapshot restoration via [`PieParticipant`].
#[derive(Debug, Clone)]
pub struct VehicleRaycastSuspensionSolver {
    initial_config: VehicleSuspensionConfig,
    config: VehicleSuspensionConfig,
    initial_wheels: BTreeMap<u16, WheelConfig>,
    wheels: BTreeMap<u16, WheelConfig>,
    wheel_states: BTreeMap<u16, WheelRuntimeState>,
    step_count: u64,
    total_sanitized_inputs: u64,
    pie_snapshot: Option<VehicleSolverPieSnapshot>,
}

impl Default for VehicleRaycastSuspensionSolver {
    fn default() -> Self {
        Self::new(VehicleSuspensionConfig::default(), Vec::new())
    }
}

impl VehicleRaycastSuspensionSolver {
    /// Creates a new deterministic vehicle suspension solver with the given configuration and wheels.
    #[must_use]
    pub fn new(
        config: VehicleSuspensionConfig,
        wheels: impl IntoIterator<Item = WheelConfig>,
    ) -> Self {
        let mut wheel_map = BTreeMap::new();
        for wheel in wheels {
            wheel_map.insert(wheel.wheel_id, wheel);
        }
        Self {
            initial_config: config.clone(),
            config,
            initial_wheels: wheel_map.clone(),
            wheels: wheel_map,
            wheel_states: BTreeMap::new(),
            step_count: 0,
            total_sanitized_inputs: 0,
            pie_snapshot: None,
        }
    }

    /// Returns a reference to the current vehicle suspension configuration.
    #[must_use]
    pub fn config(&self) -> &VehicleSuspensionConfig {
        &self.config
    }

    /// Returns a mutable reference to the current vehicle suspension configuration.
    pub fn config_mut(&mut self) -> &mut VehicleSuspensionConfig {
        &mut self.config
    }

    /// Returns the registered wheels ordered deterministically by `wheel_id`.
    #[must_use]
    pub fn wheels(&self) -> &BTreeMap<u16, WheelConfig> {
        &self.wheels
    }

    /// Inserts or replaces a wheel configuration by `wheel_id`.
    pub fn upsert_wheel(&mut self, wheel: WheelConfig) {
        self.wheels.insert(wheel.wheel_id, wheel);
    }

    /// Removes a wheel configuration and its runtime state by `wheel_id`.
    pub fn remove_wheel(&mut self, wheel_id: u16) -> Option<WheelConfig> {
        self.wheel_states.remove(&wheel_id);
        self.wheels.remove(&wheel_id)
    }

    /// Returns the total number of executed solve steps.
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// Returns the cumulative count of sanitized non-finite or invalid inputs.
    #[must_use]
    pub const fn total_sanitized_inputs(&self) -> u64 {
        self.total_sanitized_inputs
    }

    /// Computes the domain-separated BLAKE3 state hash of the solver.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(VEHICLE_RAYCAST_SUSPENSION_HASH_DOMAIN);
        self.config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.total_sanitized_inputs);

        hasher.write_u64(self.wheels.len() as u64);
        for wheel in self.wheels.values() {
            wheel.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.wheel_states.len() as u64);
        for (&wheel_id, state) in &self.wheel_states {
            hasher.write_u32(u32::from(wheel_id));
            state.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }

    /// Computes the lowercase hexadecimal string representation of [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Advances the vehicle suspension and tire solver by one fixed timestep `dt`
    /// assuming an identity chassis orientation (`+X` right, `+Y` up, `+Z` forward).
    pub fn step(
        &mut self,
        samples: &[WheelContactSample],
        input: VehicleControlInput,
        dt: f32,
    ) -> VehicleStepOutput {
        self.step_with_orientation(Quat::IDENTITY, samples, input, dt)
    }

    /// Advances the vehicle suspension and tire solver by one fixed timestep `dt`
    /// using the provided world-space chassis orientation quaternion.
    pub fn step_with_orientation(
        &mut self,
        chassis_rotation: Quat,
        samples: &[WheelContactSample],
        input: VehicleControlInput,
        dt: f32,
    ) -> VehicleStepOutput {
        self.step_count = self.step_count.saturating_add(1);
        let mut sanitized = 0_u32;

        // Validate chassis mass (defensive guard against zero/negative/non-finite mass).
        let _effective_mass = sanitize_positive(
            self.config.chassis_mass,
            DEFAULT_CHASSIS_MASS,
            &mut sanitized,
        );

        let safe_rot = sanitize_quat(chassis_rotation, &mut sanitized);
        let throttle = sanitize_finite(input.throttle, 0.0, &mut sanitized).clamp(-1.0, 1.0);
        let brake = sanitize_finite(input.brake, 0.0, &mut sanitized).clamp(0.0, 1.0);
        let steer = sanitize_finite(input.steer, 0.0, &mut sanitized).clamp(-1.0, 1.0);
        let handbrake = input.handbrake;

        let max_steer_rad = sanitize_non_negative(
            self.config.max_steer_angle_rad,
            DEFAULT_MAX_STEER_ANGLE_RAD,
            &mut sanitized,
        );
        let low_speed_threshold = sanitize_positive(
            self.config.low_speed_damping_threshold,
            DEFAULT_LOW_SPEED_DAMPING_THRESHOLD,
            &mut sanitized,
        )
        .max(1.0e-3);
        let max_total_force = sanitize_non_negative(
            self.config.max_total_force,
            DEFAULT_MAX_TOTAL_FORCE,
            &mut sanitized,
        );
        let max_drive_force = sanitize_non_negative(
            self.config.max_drive_force,
            DEFAULT_MAX_DRIVE_FORCE,
            &mut sanitized,
        );
        let max_brake_force = sanitize_non_negative(
            self.config.max_brake_force,
            DEFAULT_MAX_BRAKE_FORCE,
            &mut sanitized,
        );
        let handbrake_rear_grip_scale = sanitize_non_negative(
            self.config.handbrake_rear_grip_scale,
            DEFAULT_HANDBRAKE_REAR_GRIP_SCALE,
            &mut sanitized,
        )
        .clamp(0.0, 1.0);
        let pacejka_b = sanitize_positive(
            self.config.pacejka_stiffness_b,
            DEFAULT_PACEJKA_STIFFNESS_B,
            &mut sanitized,
        );
        let pacejka_c = sanitize_positive(
            self.config.pacejka_shape_c,
            DEFAULT_PACEJKA_SHAPE_C,
            &mut sanitized,
        );
        let pacejka_e = sanitize_finite(
            self.config.pacejka_curvature_e,
            DEFAULT_PACEJKA_CURVATURE_E,
            &mut sanitized,
        )
        .clamp(-2.0, 1.0);
        let rolling_resistance = sanitize_non_negative(
            self.config.rolling_resistance_coeff,
            DEFAULT_ROLLING_RESISTANCE_COEFF,
            &mut sanitized,
        );

        // Guard against invalid dt <= 0.0 or non-finite dt.
        if !dt.is_finite() || dt <= 0.0 {
            sanitized = sanitized.saturating_add(1);
            self.total_sanitized_inputs = self
                .total_sanitized_inputs
                .saturating_add(u64::from(sanitized));
            let wheels = self
                .wheels
                .values()
                .map(|cfg| WheelForceOutput {
                    wheel_id: cfg.wheel_id,
                    axle_id: cfg.axle_id,
                    side: cfg.side,
                    grounded: false,
                    compression: 0.0,
                    compression_ratio: 0.0,
                    compression_velocity: 0.0,
                    normal_force: 0.0,
                    anti_roll_transfer_force: 0.0,
                    longitudinal_force: 0.0,
                    lateral_force: 0.0,
                    longitudinal_slip: 0.0,
                    lateral_slip: 0.0,
                    friction_circle_clamped: false,
                    steer_angle_rad: 0.0,
                    world_force: [0.0, 0.0, 0.0],
                    world_torque: [0.0, 0.0, 0.0],
                })
                .collect();
            let state_hash = self.state_hash();
            return VehicleStepOutput {
                step_index: self.step_count,
                wheels,
                total_force: [0.0, 0.0, 0.0],
                total_torque: [0.0, 0.0, 0.0],
                grounded_wheel_count: 0,
                sanitized_input_count: sanitized,
                state_hash,
            };
        }

        // Index external raycast samples deterministically by wheel_id.
        let mut sample_map: BTreeMap<u16, WheelContactSample> = BTreeMap::new();
        for &sample in samples {
            sample_map.insert(sample.wheel_id, sample);
        }

        // Pass 1: per-wheel suspension compression and asymmetric compression/rebound damping.
        let mut intermediates: BTreeMap<u16, IntermediateWheelSolve> = BTreeMap::new();
        let mut axle_buckets: BTreeMap<u8, (Vec<u16>, Vec<u16>)> = BTreeMap::new();

        for (&wheel_id, cfg) in &self.wheels {
            let prev_state = self
                .wheel_states
                .get(&wheel_id)
                .copied()
                .unwrap_or_default();

            let rest_length = if cfg.rest_length.is_finite() && cfg.rest_length > 0.0 {
                cfg.rest_length
            } else {
                sanitized = sanitized.saturating_add(1);
                0.0
            };
            let wheel_radius = sanitize_non_negative(cfg.wheel_radius, 0.0, &mut sanitized);
            let spring_k = sanitize_non_negative(cfg.spring_stiffness, 0.0, &mut sanitized);
            let comp_damp = sanitize_non_negative(cfg.compression_damping, 0.0, &mut sanitized);
            let reb_damp = sanitize_non_negative(cfg.rebound_damping, 0.0, &mut sanitized);
            let max_susp = sanitize_non_negative(cfg.max_suspension_force, 0.0, &mut sanitized);

            let maybe_sample = sample_map.get(&wheel_id).copied();
            let (
                grounded,
                compression,
                compression_ratio,
                compression_velocity,
                base_normal_force,
                surface_normal,
                surface_friction_scale,
                wheel_velocity_world,
            ) = if let Some(sample) = maybe_sample {
                let surface_normal = sanitize_unit_normal(sample.surface_normal, &mut sanitized);
                let surface_friction_scale =
                    sanitize_non_negative(sample.surface_friction_scale, 1.0, &mut sanitized);
                let wheel_velocity_world =
                    sanitize_vec3(sample.wheel_velocity_world, &mut sanitized);

                if sample.grounded && rest_length > 0.0 {
                    let hit_distance = sanitize_finite(
                        sample.hit_distance,
                        rest_length + wheel_radius,
                        &mut sanitized,
                    );
                    let raw_comp = rest_length - (hit_distance - wheel_radius);
                    let compression = normalize_zero(raw_comp.clamp(0.0, rest_length));
                    let compression_ratio =
                        normalize_zero((compression / rest_length).clamp(0.0, 1.0));
                    let prev_comp = if prev_state.was_grounded {
                        prev_state.prev_compression
                    } else {
                        0.0
                    };
                    let compression_velocity = normalize_zero((compression - prev_comp) / dt);
                    let damping_coeff = if compression_velocity >= 0.0 {
                        comp_damp
                    } else {
                        reb_damp
                    };
                    let raw_force = spring_k * compression + damping_coeff * compression_velocity;
                    let normal_force = normalize_zero(raw_force.clamp(0.0, max_susp));
                    (
                        true,
                        compression,
                        compression_ratio,
                        compression_velocity,
                        normal_force,
                        surface_normal,
                        surface_friction_scale,
                        wheel_velocity_world,
                    )
                } else {
                    let compression_velocity = if prev_state.was_grounded {
                        normalize_zero(-prev_state.prev_compression / dt)
                    } else {
                        0.0
                    };
                    (
                        false,
                        0.0,
                        0.0,
                        compression_velocity,
                        0.0,
                        surface_normal,
                        surface_friction_scale,
                        wheel_velocity_world,
                    )
                }
            } else {
                let compression_velocity = if prev_state.was_grounded {
                    normalize_zero(-prev_state.prev_compression / dt)
                } else {
                    0.0
                };
                (
                    false,
                    0.0,
                    0.0,
                    compression_velocity,
                    0.0,
                    Vec3::Y,
                    1.0,
                    Vec3::ZERO,
                )
            };

            let bucket = axle_buckets.entry(cfg.axle_id).or_default();
            match cfg.side {
                WheelSide::Left => bucket.0.push(wheel_id),
                WheelSide::Right => bucket.1.push(wheel_id),
            }

            intermediates.insert(
                wheel_id,
                IntermediateWheelSolve {
                    wheel_id,
                    axle_id: cfg.axle_id,
                    side: cfg.side,
                    grounded,
                    compression,
                    compression_ratio,
                    compression_velocity,
                    base_normal_force,
                    normal_force: base_normal_force,
                    anti_roll_transfer_force: 0.0,
                    max_suspension_force: max_susp,
                    surface_normal,
                    surface_friction_scale,
                    wheel_velocity_world,
                },
            );
        }

        // Pass 2: deterministic anti-roll bar coupling per axle_id (BTreeMap order).
        for (axle_id, (left_ids, right_ids)) in &axle_buckets {
            if left_ids.is_empty() || right_ids.is_empty() {
                continue;
            }
            let arb_stiffness = match self.config.anti_roll_stiffness_by_axle.get(axle_id) {
                Some(&k) => sanitize_non_negative(k, 0.0, &mut sanitized),
                None => 0.0,
            };
            if arb_stiffness <= 0.0 {
                continue;
            }

            let left_avg_comp = average_compression(left_ids, &intermediates);
            let right_avg_comp = average_compression(right_ids, &intermediates);
            let transfer_force = normalize_zero(arb_stiffness * (left_avg_comp - right_avg_comp));

            let left_share = transfer_force / (left_ids.len() as f32);
            let right_share = -transfer_force / (right_ids.len() as f32);

            for &lid in left_ids {
                if let Some(entry) = intermediates.get_mut(&lid)
                    && entry.grounded
                {
                    let updated = (entry.base_normal_force + left_share)
                        .clamp(0.0, entry.max_suspension_force);
                    entry.anti_roll_transfer_force =
                        normalize_zero(updated - entry.base_normal_force);
                    entry.normal_force = normalize_zero(updated);
                }
            }

            for &rid in right_ids {
                if let Some(entry) = intermediates.get_mut(&rid)
                    && entry.grounded
                {
                    let updated = (entry.base_normal_force + right_share)
                        .clamp(0.0, entry.max_suspension_force);
                    entry.anti_roll_transfer_force =
                        normalize_zero(updated - entry.base_normal_force);
                    entry.normal_force = normalize_zero(updated);
                }
            }
        }

        // Pass 3: Pacejka-style tire grip, friction-circle clamping, and force/torque aggregation.
        let chassis_forward = safe_rot * Vec3::Z;
        let chassis_right = safe_rot * Vec3::X;

        let mut wheel_outputs = Vec::with_capacity(self.wheels.len());
        let mut total_force = Vec3::ZERO;
        let mut total_torque = Vec3::ZERO;
        let mut grounded_wheel_count = 0_usize;

        for (&wheel_id, cfg) in &self.wheels {
            let Some(inter) = intermediates.get(&wheel_id).copied() else {
                continue;
            };

            let steer_angle_rad = if cfg.steerable {
                normalize_zero(steer * max_steer_rad)
            } else {
                0.0
            };

            let hardpoint = sanitize_vec3(cfg.hardpoint_local, &mut sanitized);
            let wheel_friction_coeff =
                sanitize_non_negative(cfg.friction_coeff, 0.0, &mut sanitized);

            let (
                longitudinal_force,
                lateral_force,
                longitudinal_slip,
                lateral_slip,
                friction_circle_clamped,
                world_force,
                world_torque,
            ) = if inter.grounded && inter.normal_force > 0.0 {
                grounded_wheel_count += 1;

                let (wheel_forward, wheel_right) = build_wheel_tangent_frame(
                    chassis_forward,
                    chassis_right,
                    inter.surface_normal,
                    steer_angle_rad,
                );

                let v_long = inter.wheel_velocity_world.dot(wheel_forward);
                let v_lat = inter.wheel_velocity_world.dot(wheel_right);

                let mu_eff = wheel_friction_coeff * inter.surface_friction_scale;
                let max_grip = normalize_zero((mu_eff * inter.normal_force).max(0.0));

                let rear_handbrake = handbrake && !cfg.steerable;

                // Requested longitudinal force from drive, brake/handbrake, and rolling resistance.
                let drive_req = if cfg.driven && !rear_handbrake {
                    throttle * max_drive_force
                } else {
                    0.0
                };
                let brake_effort = if rear_handbrake { 1.0 } else { brake };
                let low_speed_long_factor = (v_long / low_speed_threshold).clamp(-1.0, 1.0);
                let brake_req = -brake_effort * max_brake_force * low_speed_long_factor;
                let rolling_req = -rolling_resistance * inter.normal_force * low_speed_long_factor;
                let net_long_req = drive_req + brake_req + rolling_req;

                let (raw_long_force, long_slip) = if max_grip > EPSILON_FORCE {
                    let slip = (net_long_req / max_grip).clamp(-MAX_ABS_SLIP, MAX_ABS_SLIP);
                    let pacejka_val = simplified_pacejka(slip, pacejka_b, pacejka_c, pacejka_e);
                    (max_grip * pacejka_val, normalize_zero(slip))
                } else {
                    (0.0, 0.0)
                };

                // Lateral slip angle and Pacejka lateral grip (reduced on rear wheels during handbrake).
                let denom_speed = v_long.abs().max(low_speed_threshold);
                let lat_slip = normalize_zero(
                    (-det_atan2(v_lat, denom_speed)).clamp(-MAX_ABS_SLIP, MAX_ABS_SLIP),
                );
                let lat_grip_scale = if rear_handbrake {
                    handbrake_rear_grip_scale
                } else {
                    1.0
                };
                let raw_lat_force = if max_grip > EPSILON_FORCE {
                    let pacejka_val = simplified_pacejka(lat_slip, pacejka_b, pacejka_c, pacejka_e);
                    max_grip * lat_grip_scale * pacejka_val
                } else {
                    0.0
                };

                // Friction circle clamp: sqrt(F_long^2 + F_lat^2) <= mu_eff * F_n.
                let planar_sq = raw_long_force * raw_long_force + raw_lat_force * raw_lat_force;
                let planar_mag = det_sqrt(planar_sq);
                let (clamped_long, clamped_lat, clamped) =
                    if planar_mag > max_grip && planar_mag > EPSILON_FORCE {
                        let scale = max_grip / planar_mag;
                        (
                            normalize_zero(raw_long_force * scale),
                            normalize_zero(raw_lat_force * scale),
                            true,
                        )
                    } else {
                        (
                            normalize_zero(raw_long_force),
                            normalize_zero(raw_lat_force),
                            false,
                        )
                    };

                let wf = inter.surface_normal * inter.normal_force
                    + wheel_forward * clamped_long
                    + wheel_right * clamped_lat;
                let lever_arm = safe_rot * hardpoint;
                let wt = lever_arm.cross(wf);

                (
                    clamped_long,
                    clamped_lat,
                    long_slip,
                    lat_slip,
                    clamped,
                    wf,
                    wt,
                )
            } else {
                if inter.grounded {
                    grounded_wheel_count += 1;
                }
                (0.0, 0.0, 0.0, 0.0, false, Vec3::ZERO, Vec3::ZERO)
            };

            total_force += world_force;
            total_torque += world_torque;

            self.wheel_states.insert(
                wheel_id,
                WheelRuntimeState {
                    prev_compression: inter.compression,
                    last_compression_velocity: inter.compression_velocity,
                    last_longitudinal_slip: longitudinal_slip,
                    last_lateral_slip: lateral_slip,
                    was_grounded: inter.grounded,
                },
            );

            wheel_outputs.push(WheelForceOutput {
                wheel_id: inter.wheel_id,
                axle_id: inter.axle_id,
                side: inter.side,
                grounded: inter.grounded,
                compression: inter.compression,
                compression_ratio: inter.compression_ratio,
                compression_velocity: inter.compression_velocity,
                normal_force: inter.normal_force,
                anti_roll_transfer_force: inter.anti_roll_transfer_force,
                longitudinal_force,
                lateral_force,
                longitudinal_slip,
                lateral_slip,
                friction_circle_clamped,
                steer_angle_rad,
                world_force: [
                    normalize_zero(world_force.x),
                    normalize_zero(world_force.y),
                    normalize_zero(world_force.z),
                ],
                world_torque: [
                    normalize_zero(world_torque.x),
                    normalize_zero(world_torque.y),
                    normalize_zero(world_torque.z),
                ],
            });
        }

        // Clamp net total force magnitude to config.max_total_force.
        let total_force_mag = det_sqrt(total_force.length_squared());
        if total_force_mag > max_total_force && total_force_mag > EPSILON_FORCE {
            total_force *= max_total_force / total_force_mag;
        }

        self.total_sanitized_inputs = self
            .total_sanitized_inputs
            .saturating_add(u64::from(sanitized));
        let state_hash = self.state_hash();

        VehicleStepOutput {
            step_index: self.step_count,
            wheels: wheel_outputs,
            total_force: [
                normalize_zero(total_force.x),
                normalize_zero(total_force.y),
                normalize_zero(total_force.z),
            ],
            total_torque: [
                normalize_zero(total_torque.x),
                normalize_zero(total_torque.y),
                normalize_zero(total_torque.z),
            ],
            grounded_wheel_count,
            sanitized_input_count: sanitized,
            state_hash,
        }
    }
}

impl PieParticipant for VehicleRaycastSuspensionSolver {
    fn participant_name(&self) -> &'static str {
        "physics.vehicle_raycast_suspension_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(VehicleSolverPieSnapshot {
            config: self.config.clone(),
            wheels: self.wheels.clone(),
            wheel_states: self.wheel_states.clone(),
            step_count: self.step_count,
            total_sanitized_inputs: self.total_sanitized_inputs,
        });
    }

    fn reset_pie_state(&mut self) {
        self.config = self.initial_config.clone();
        self.wheels = self.initial_wheels.clone();
        self.wheel_states.clear();
        self.step_count = 0;
        self.total_sanitized_inputs = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.wheels = snapshot.wheels;
            self.wheel_states = snapshot.wheel_states;
            self.step_count = snapshot.step_count;
            self.total_sanitized_inputs = snapshot.total_sanitized_inputs;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
fn normalize_zero(value: f32) -> f32 {
    if value == 0.0 || !value.is_finite() {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_finite(value: f32, fallback: f32, sanitized: &mut u32) -> f32 {
    if value.is_finite() {
        normalize_zero(value)
    } else {
        *sanitized = sanitized.saturating_add(1);
        fallback
    }
}

#[inline]
fn sanitize_non_negative(value: f32, fallback: f32, sanitized: &mut u32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        normalize_zero(value)
    } else {
        *sanitized = sanitized.saturating_add(1);
        fallback
    }
}

#[inline]
fn sanitize_positive(value: f32, fallback: f32, sanitized: &mut u32) -> f32 {
    if value.is_finite() && value > 0.0 {
        normalize_zero(value)
    } else {
        *sanitized = sanitized.saturating_add(1);
        fallback
    }
}

#[inline]
fn sanitize_vec3(raw: [f32; 3], sanitized: &mut u32) -> Vec3 {
    Vec3::new(
        sanitize_finite(raw[0], 0.0, sanitized),
        sanitize_finite(raw[1], 0.0, sanitized),
        sanitize_finite(raw[2], 0.0, sanitized),
    )
}

fn sanitize_unit_normal(raw: [f32; 3], sanitized: &mut u32) -> Vec3 {
    let v = sanitize_vec3(raw, sanitized);
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= EPSILON_NORMAL_LEN_SQ {
        *sanitized = sanitized.saturating_add(1);
        Vec3::Y
    } else {
        v / det_sqrt(len_sq)
    }
}

fn sanitize_quat(q: Quat, sanitized: &mut u32) -> Quat {
    if !q.x.is_finite() || !q.y.is_finite() || !q.z.is_finite() || !q.w.is_finite() {
        *sanitized = sanitized.saturating_add(1);
        return Quat::IDENTITY;
    }
    let len_sq = q.length_squared();
    if !len_sq.is_finite() || len_sq <= EPSILON_NORMAL_LEN_SQ {
        *sanitized = sanitized.saturating_add(1);
        Quat::IDENTITY
    } else {
        let inv = 1.0 / det_sqrt(len_sq);
        Quat::from_xyzw(q.x * inv, q.y * inv, q.z * inv, q.w * inv)
    }
}

fn average_compression(ids: &[u16], intermediates: &BTreeMap<u16, IntermediateWheelSolve>) -> f32 {
    if ids.is_empty() {
        return 0.0;
    }
    let mut sum = 0.0_f32;
    for &id in ids {
        if let Some(entry) = intermediates.get(&id) {
            sum += entry.compression;
        }
    }
    normalize_zero(sum / (ids.len() as f32))
}

fn build_wheel_tangent_frame(
    chassis_forward: Vec3,
    chassis_right: Vec3,
    surface_normal: Vec3,
    steer_angle_rad: f32,
) -> (Vec3, Vec3) {
    let c = det_cos(steer_angle_rad);
    let s = det_sin(steer_angle_rad);
    let steered_forward = chassis_forward * c + chassis_right * s;

    let projected = steered_forward - surface_normal * steered_forward.dot(surface_normal);
    let proj_len_sq = projected.length_squared();
    let wheel_forward = if proj_len_sq > EPSILON_NORMAL_LEN_SQ {
        projected / det_sqrt(proj_len_sq)
    } else {
        let fallback_axis = if surface_normal.y.abs() < 0.9 {
            Vec3::Y
        } else {
            Vec3::X
        };
        let ortho = fallback_axis - surface_normal * fallback_axis.dot(surface_normal);
        let ortho_len_sq = ortho.length_squared();
        if ortho_len_sq > EPSILON_NORMAL_LEN_SQ {
            ortho / det_sqrt(ortho_len_sq)
        } else {
            Vec3::Z
        }
    };

    let right_raw = surface_normal.cross(wheel_forward);
    let right_len_sq = right_raw.length_squared();
    let wheel_right = if right_len_sq > EPSILON_NORMAL_LEN_SQ {
        right_raw / det_sqrt(right_len_sq)
    } else {
        Vec3::X
    };

    (wheel_forward, wheel_right)
}

#[inline]
fn simplified_pacejka(slip: f32, b: f32, c: f32, e: f32) -> f32 {
    let bx = b * slip;
    let atan_bx = det_atan2(bx, 1.0);
    let inner = bx - e * (bx - atan_bx);
    let atan_inner = det_atan2(inner, 1.0);
    normalize_zero(det_sin(c * atan_inner))
}
