use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub const CONVEYOR_BELT_SURFACE_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.conveyor_belt_surface_solver.v1";

pub const CONVEYOR_BPS_SCALE: u32 = 10_000;
const MS_PER_SECOND: u128 = 1_000;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ConveyorSurfaceId(pub u32);

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct RiderBodyId(pub u64);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vec3MmPerSec {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl Vec3MmPerSec {
    pub const ZERO: Self = Self { x: 0, y: 0, z: 0 };

    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConveyorSurfaceSpec {
    pub id: ConveyorSurfaceId,
    pub target_velocity: Vec3MmPerSec,
    pub ramp_accel_mm_s2: u64,
    pub traction_bps: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceContactSample {
    pub surface_id: ConveyorSurfaceId,
    pub contact_weight_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConveyorSolverConfig {
    pub max_surfaces: usize,
    pub max_riders: usize,
    pub max_traction_delta_mm_s: u64,
    pub detach_carryover_bps: u32,
}

impl Default for ConveyorSolverConfig {
    fn default() -> Self {
        Self {
            max_surfaces: 256,
            max_riders: 1_024,
            max_traction_delta_mm_s: 5_000,
            detach_carryover_bps: 8_500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiderCouplingResult {
    pub rider_id: RiderBodyId,
    pub applied_velocity: Vec3MmPerSec,
    pub carryover_velocity: Vec3MmPerSec,
    pub active_surface_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConveyorSolverError {
    InvalidConfig(&'static str),
    CapacityExceeded,
    SurfaceNotFound(ConveyorSurfaceId),
}

impl fmt::Display for ConveyorSolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid conveyor solver config: {reason}"),
            Self::CapacityExceeded => write!(f, "conveyor solver capacity exceeded"),
            Self::SurfaceNotFound(id) => write!(f, "conveyor surface {} not found", id.0),
        }
    }
}

impl std::error::Error for ConveyorSolverError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SurfaceRecord {
    spec: ConveyorSurfaceSpec,
    current_velocity: Vec3MmPerSec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConveyorPieSnapshot {
    surfaces: BTreeMap<ConveyorSurfaceId, SurfaceRecord>,
    riders: BTreeMap<RiderBodyId, Vec3MmPerSec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConveyorBeltSurfaceSolver {
    config: ConveyorSolverConfig,
    surfaces: BTreeMap<ConveyorSurfaceId, SurfaceRecord>,
    riders: BTreeMap<RiderBodyId, Vec3MmPerSec>,
    pie_snapshot: Option<ConveyorPieSnapshot>,
}

impl ConveyorBeltSurfaceSolver {
    pub fn new(config: ConveyorSolverConfig) -> Result<Self, ConveyorSolverError> {
        if config.max_surfaces == 0 {
            return Err(ConveyorSolverError::InvalidConfig(
                "max_surfaces must be greater than zero",
            ));
        }
        if config.max_riders == 0 {
            return Err(ConveyorSolverError::InvalidConfig(
                "max_riders must be greater than zero",
            ));
        }
        if config.detach_carryover_bps > CONVEYOR_BPS_SCALE {
            return Err(ConveyorSolverError::InvalidConfig(
                "detach_carryover_bps must be <= 10000",
            ));
        }
        Ok(Self {
            config,
            surfaces: BTreeMap::new(),
            riders: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &ConveyorSolverConfig {
        &self.config
    }

    #[must_use]
    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    #[must_use]
    pub fn rider_count(&self) -> usize {
        self.riders.len()
    }

    #[must_use]
    pub fn surface_velocity(&self, id: ConveyorSurfaceId) -> Option<Vec3MmPerSec> {
        self.surfaces.get(&id).map(|record| record.current_velocity)
    }

    #[must_use]
    pub fn surface_spec(&self, id: ConveyorSurfaceId) -> Option<&ConveyorSurfaceSpec> {
        self.surfaces.get(&id).map(|record| &record.spec)
    }

    #[must_use]
    pub fn rider_carryover(&self, rider_id: RiderBodyId) -> Option<Vec3MmPerSec> {
        self.riders.get(&rider_id).copied()
    }

    pub fn upsert_surface(&mut self, spec: ConveyorSurfaceSpec) -> Result<(), ConveyorSolverError> {
        if spec.traction_bps > CONVEYOR_BPS_SCALE {
            return Err(ConveyorSolverError::InvalidConfig(
                "traction_bps must be <= 10000",
            ));
        }
        if let Some(existing) = self.surfaces.get_mut(&spec.id) {
            existing.spec = spec;
            return Ok(());
        }
        if self.surfaces.len() >= self.config.max_surfaces {
            return Err(ConveyorSolverError::CapacityExceeded);
        }
        self.surfaces.insert(
            spec.id,
            SurfaceRecord {
                spec,
                current_velocity: Vec3MmPerSec::ZERO,
            },
        );
        Ok(())
    }

    pub fn set_surface_enabled(
        &mut self,
        id: ConveyorSurfaceId,
        enabled: bool,
    ) -> Result<(), ConveyorSolverError> {
        let record = self
            .surfaces
            .get_mut(&id)
            .ok_or(ConveyorSolverError::SurfaceNotFound(id))?;
        record.spec.enabled = enabled;
        Ok(())
    }

    pub fn step_surfaces(&mut self, dt_ms: u32) {
        if dt_ms == 0 {
            return;
        }
        let dt_u128 = u128::from(dt_ms);
        for record in self.surfaces.values_mut() {
            let effective_target = if record.spec.enabled {
                record.spec.target_velocity
            } else {
                Vec3MmPerSec::ZERO
            };
            let max_delta_u128 =
                (u128::from(record.spec.ramp_accel_mm_s2) * dt_u128) / MS_PER_SECOND;
            let max_delta = max_delta_u128.min(i128::MAX as u128) as i128;
            record.current_velocity =
                approach_vec3(record.current_velocity, effective_target, max_delta);
        }
    }

    pub fn solve_rider(
        &mut self,
        rider_id: RiderBodyId,
        contacts: &[SurfaceContactSample],
        dt_ms: u32,
    ) -> Result<RiderCouplingResult, ConveyorSolverError> {
        if !self.riders.contains_key(&rider_id) && self.riders.len() >= self.config.max_riders {
            return Err(ConveyorSolverError::CapacityExceeded);
        }

        // Aggregate contacts by ConveyorSurfaceId in BTreeMap order so result is
        // bit-identical regardless of input slice ordering.
        let mut aggregated: BTreeMap<ConveyorSurfaceId, u128> = BTreeMap::new();
        for sample in contacts {
            if !self.surfaces.contains_key(&sample.surface_id) {
                return Err(ConveyorSolverError::SurfaceNotFound(sample.surface_id));
            }
            let entry = aggregated.entry(sample.surface_id).or_insert(0);
            *entry = entry.saturating_add(u128::from(sample.contact_weight_bps));
        }

        let prev_vel = self
            .riders
            .get(&rider_id)
            .copied()
            .unwrap_or(Vec3MmPerSec::ZERO);

        let mut sum_weight: u128 = 0;
        let mut active_surface_count: u32 = 0;
        let mut weighted_x: i128 = 0;
        let mut weighted_y: i128 = 0;
        let mut weighted_z: i128 = 0;

        for (&surface_id, &weight) in &aggregated {
            if weight == 0 {
                continue;
            }
            let record = &self.surfaces[&surface_id];
            sum_weight = sum_weight.saturating_add(weight);
            active_surface_count = active_surface_count.saturating_add(1);

            let traction = i128::from(record.spec.traction_bps);
            let bps_den = i128::from(CONVEYOR_BPS_SCALE);
            let eff_vx = (i128::from(record.current_velocity.x) * traction) / bps_den;
            let eff_vy = (i128::from(record.current_velocity.y) * traction) / bps_den;
            let eff_vz = (i128::from(record.current_velocity.z) * traction) / bps_den;

            let w_i128 = weight.min(i128::MAX as u128) as i128;
            weighted_x = weighted_x.saturating_add(eff_vx.saturating_mul(w_i128));
            weighted_y = weighted_y.saturating_add(eff_vy.saturating_mul(w_i128));
            weighted_z = weighted_z.saturating_add(eff_vz.saturating_mul(w_i128));
        }

        let (applied_velocity, carryover_velocity) = if sum_weight == 0 {
            let next_vel = if dt_ms == 0 {
                prev_vel
            } else {
                scale_vec3_bps(prev_vel, self.config.detach_carryover_bps)
            };
            (next_vel, next_vel)
        } else {
            let den = sum_weight.min(i128::MAX as u128) as i128;
            let desired = Vec3MmPerSec::new(
                clamp_i128_to_i64(weighted_x / den),
                clamp_i128_to_i64(weighted_y / den),
                clamp_i128_to_i64(weighted_z / den),
            );
            let applied = if dt_ms == 0 {
                prev_vel
            } else {
                let max_delta = i128::from(self.config.max_traction_delta_mm_s);
                approach_vec3(prev_vel, desired, max_delta)
            };
            (applied, applied)
        };

        self.riders.insert(rider_id, carryover_velocity);

        Ok(RiderCouplingResult {
            rider_id,
            applied_velocity,
            carryover_velocity,
            active_surface_count,
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CONVEYOR_BELT_SURFACE_SOLVER_HASH_DOMAIN);
        hasher.write_u64(self.config.max_surfaces as u64);
        hasher.write_u64(self.config.max_riders as u64);
        hasher.write_u64(self.config.max_traction_delta_mm_s);
        hasher.write_u32(self.config.detach_carryover_bps);

        hasher.write_u64(self.surfaces.len() as u64);
        for (&id, record) in &self.surfaces {
            hasher.write_u32(id.0);
            hasher.write_i64(record.spec.target_velocity.x);
            hasher.write_i64(record.spec.target_velocity.y);
            hasher.write_i64(record.spec.target_velocity.z);
            hasher.write_u64(record.spec.ramp_accel_mm_s2);
            hasher.write_u32(record.spec.traction_bps);
            hasher.write_u32(u32::from(record.spec.enabled));
            hasher.write_i64(record.current_velocity.x);
            hasher.write_i64(record.current_velocity.y);
            hasher.write_i64(record.current_velocity.z);
        }

        hasher.write_u64(self.riders.len() as u64);
        for (&rider_id, vel) in &self.riders {
            hasher.write_u64(rider_id.0);
            hasher.write_i64(vel.x);
            hasher.write_i64(vel.y);
            hasher.write_i64(vel.z);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.surfaces.clear();
        self.riders.clear();
    }
}

impl PieParticipant for ConveyorBeltSurfaceSolver {
    fn participant_name(&self) -> &'static str {
        "physics.conveyor_belt_surface_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ConveyorPieSnapshot {
            surfaces: self.surfaces.clone(),
            riders: self.riders.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.surfaces = snapshot.surfaces;
            self.riders = snapshot.riders;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
const fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[inline]
fn approach_i64(current: i64, target: i64, max_delta: i128) -> i64 {
    let cur = i128::from(current);
    let tgt = i128::from(target);
    let diff = tgt - cur;
    let step = diff.clamp(-max_delta, max_delta);
    clamp_i128_to_i64(cur + step)
}

#[inline]
fn approach_vec3(current: Vec3MmPerSec, target: Vec3MmPerSec, max_delta: i128) -> Vec3MmPerSec {
    Vec3MmPerSec::new(
        approach_i64(current.x, target.x, max_delta),
        approach_i64(current.y, target.y, max_delta),
        approach_i64(current.z, target.z, max_delta),
    )
}

#[inline]
fn scale_vec3_bps(vel: Vec3MmPerSec, bps: u32) -> Vec3MmPerSec {
    let factor = i128::from(bps);
    let den = i128::from(CONVEYOR_BPS_SCALE);
    Vec3MmPerSec::new(
        clamp_i128_to_i64((i128::from(vel.x) * factor) / den),
        clamp_i128_to_i64((i128::from(vel.y) * factor) / den),
        clamp_i128_to_i64((i128::from(vel.z) * factor) / den),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> ConveyorSolverConfig {
        ConveyorSolverConfig {
            max_surfaces: 8,
            max_riders: 8,
            max_traction_delta_mm_s: 2_000,
            detach_carryover_bps: 5_000,
        }
    }

    #[test]
    fn rejects_invalid_config_and_traction_bounds() {
        assert!(matches!(
            ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
                max_surfaces: 0,
                ..default_config()
            }),
            Err(ConveyorSolverError::InvalidConfig(_))
        ));
        assert!(matches!(
            ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
                max_riders: 0,
                ..default_config()
            }),
            Err(ConveyorSolverError::InvalidConfig(_))
        ));
        assert!(matches!(
            ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
                detach_carryover_bps: 10_001,
                ..default_config()
            }),
            Err(ConveyorSolverError::InvalidConfig(_))
        ));

        let mut solver = ConveyorBeltSurfaceSolver::new(default_config()).expect("valid config");
        assert!(matches!(
            solver.upsert_surface(ConveyorSurfaceSpec {
                id: ConveyorSurfaceId(1),
                target_velocity: Vec3MmPerSec::new(1_000, 0, 0),
                ramp_accel_mm_s2: 1_000,
                traction_bps: 10_001,
                enabled: true,
            }),
            Err(ConveyorSolverError::InvalidConfig(_))
        ));
    }

    #[test]
    fn surface_ramp_up_and_disable_ramp_down() {
        let mut solver = ConveyorBeltSurfaceSolver::new(default_config()).expect("valid config");
        solver
            .upsert_surface(ConveyorSurfaceSpec {
                id: ConveyorSurfaceId(1),
                target_velocity: Vec3MmPerSec::new(4_000, -2_000, 0),
                ramp_accel_mm_s2: 2_000,
                traction_bps: 10_000,
                enabled: true,
            })
            .expect("upsert");

        // dt = 500 ms -> max_delta = 1_000 mm/s
        solver.step_surfaces(500);
        assert_eq!(
            solver.surface_velocity(ConveyorSurfaceId(1)),
            Some(Vec3MmPerSec::new(1_000, -1_000, 0))
        );

        // dt = 0 ms -> unchanged
        solver.step_surfaces(0);
        assert_eq!(
            solver.surface_velocity(ConveyorSurfaceId(1)),
            Some(Vec3MmPerSec::new(1_000, -1_000, 0))
        );

        // Disable surface -> ramps down toward zero
        solver
            .set_surface_enabled(ConveyorSurfaceId(1), false)
            .expect("disable");
        solver.step_surfaces(500);
        assert_eq!(
            solver.surface_velocity(ConveyorSurfaceId(1)),
            Some(Vec3MmPerSec::ZERO)
        );

        assert_eq!(
            solver.set_surface_enabled(ConveyorSurfaceId(99), true),
            Err(ConveyorSolverError::SurfaceNotFound(ConveyorSurfaceId(99)))
        );
    }

    #[test]
    fn zero_weight_and_empty_contacts_trigger_carryover_decay_without_div_zero() {
        let mut solver = ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
            max_surfaces: 4,
            max_riders: 4,
            max_traction_delta_mm_s: 10_000,
            detach_carryover_bps: 5_000,
        })
        .expect("valid config");

        solver
            .upsert_surface(ConveyorSurfaceSpec {
                id: ConveyorSurfaceId(1),
                target_velocity: Vec3MmPerSec::new(2_000, 0, -1_000),
                ramp_accel_mm_s2: 10_000,
                traction_bps: 10_000,
                enabled: true,
            })
            .expect("upsert");
        solver.step_surfaces(1_000);

        let res_on = solver
            .solve_rider(
                RiderBodyId(7),
                &[SurfaceContactSample {
                    surface_id: ConveyorSurfaceId(1),
                    contact_weight_bps: 10_000,
                }],
                16,
            )
            .expect("solve on belt");
        assert_eq!(res_on.applied_velocity, Vec3MmPerSec::new(2_000, 0, -1_000));
        assert_eq!(res_on.active_surface_count, 1);

        // Zero-weight contact -> treated as detached, decays by 50%
        let res_zero_w = solver
            .solve_rider(
                RiderBodyId(7),
                &[SurfaceContactSample {
                    surface_id: ConveyorSurfaceId(1),
                    contact_weight_bps: 0,
                }],
                16,
            )
            .expect("solve zero weight");
        assert_eq!(
            res_zero_w.applied_velocity,
            Vec3MmPerSec::new(1_000, 0, -500)
        );
        assert_eq!(
            res_zero_w.carryover_velocity,
            Vec3MmPerSec::new(1_000, 0, -500)
        );
        assert_eq!(res_zero_w.active_surface_count, 0);

        // Empty contacts -> decays by another 50%
        let res_empty = solver
            .solve_rider(RiderBodyId(7), &[], 16)
            .expect("solve empty");
        assert_eq!(res_empty.applied_velocity, Vec3MmPerSec::new(500, 0, -250));
        assert_eq!(res_empty.active_surface_count, 0);
    }

    #[test]
    fn extreme_i64_and_u64_values_never_panic() {
        let mut solver = ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
            max_surfaces: 4,
            max_riders: 4,
            max_traction_delta_mm_s: u64::MAX,
            detach_carryover_bps: 10_000,
        })
        .expect("valid config");

        solver
            .upsert_surface(ConveyorSurfaceSpec {
                id: ConveyorSurfaceId(1),
                target_velocity: Vec3MmPerSec::new(i64::MAX, i64::MIN, i64::MAX),
                ramp_accel_mm_s2: u64::MAX,
                traction_bps: 10_000,
                enabled: true,
            })
            .expect("upsert");

        solver.step_surfaces(u32::MAX);
        assert_eq!(
            solver.surface_velocity(ConveyorSurfaceId(1)),
            Some(Vec3MmPerSec::new(i64::MAX, i64::MIN, i64::MAX))
        );

        let out = solver
            .solve_rider(
                RiderBodyId(1),
                &[
                    SurfaceContactSample {
                        surface_id: ConveyorSurfaceId(1),
                        contact_weight_bps: u32::MAX,
                    },
                    SurfaceContactSample {
                        surface_id: ConveyorSurfaceId(1),
                        contact_weight_bps: u32::MAX,
                    },
                ],
                u32::MAX,
            )
            .expect("extreme solve");
        assert_eq!(out.active_surface_count, 1);
    }
}
