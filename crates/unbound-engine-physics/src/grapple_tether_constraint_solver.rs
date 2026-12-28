use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub use crate::wind_vortex_field::{Vec3Mm, isqrt_u128};

pub const GRAPPLE_TETHER_CONSTRAINT_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.grapple_tether_constraint_solver.v1";

pub const TETHER_PERMILLE_SCALE: u128 = 1_000;
const UNIT_DIR_MICRO_SCALE: u128 = 1_000_000;
const IMPULSE_DENOM_SCALE: u128 = 1_000_000_000;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TetherId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TetherState {
    Slack,
    Taut,
    Snapped,
}

impl TetherState {
    #[inline]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Slack => 0,
            Self::Taut => 1,
            Self::Snapped => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetherSpec {
    pub anchor_mm: Vec3Mm,
    pub rest_length_mm: u64,
    pub min_length_mm: u64,
    pub max_length_mm: u64,
    pub stiffness_permille: u32,
    pub damping_permille: u32,
    pub snap_tension_threshold: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetherBodySample {
    pub body_pos_mm: Vec3Mm,
    pub body_vel_mm_s: Vec3Mm,
    pub inv_mass_micro: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetherStepOutput {
    pub tether_id: TetherId,
    pub state: TetherState,
    pub current_length_mm: u64,
    pub stretch_mm: u64,
    pub tension_magnitude: u64,
    pub delta_vel_mm_s: Vec3Mm,
    pub pos_correction_mm: Vec3Mm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TetherError {
    DuplicateTetherId(TetherId),
    UnknownTetherId(TetherId),
    InvalidLengthBounds {
        min_length_mm: u64,
        rest_length_mm: u64,
        max_length_mm: u64,
    },
    TetherSnapped(TetherId),
}

impl fmt::Display for TetherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTetherId(id) => write!(f, "duplicate tether id {}", id.0),
            Self::UnknownTetherId(id) => write!(f, "unknown tether id {}", id.0),
            Self::InvalidLengthBounds {
                min_length_mm,
                rest_length_mm,
                max_length_mm,
            } => write!(
                f,
                "invalid tether length bounds: min={min_length_mm}, rest={rest_length_mm}, max={max_length_mm}"
            ),
            Self::TetherSnapped(id) => write!(f, "tether {} is already snapped", id.0),
        }
    }
}

impl std::error::Error for TetherError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TetherRecord {
    spec: TetherSpec,
    state: TetherState,
    last_length_mm: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrappleTetherPieSnapshot {
    tethers: BTreeMap<TetherId, TetherRecord>,
    step_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrappleTetherConstraintSolver {
    tethers: BTreeMap<TetherId, TetherRecord>,
    step_count: u64,
    pie_snapshot: Option<GrappleTetherPieSnapshot>,
}

impl GrappleTetherConstraintSolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.tethers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tethers.is_empty()
    }

    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    #[must_use]
    pub fn tether_spec(&self, id: TetherId) -> Option<&TetherSpec> {
        self.tethers.get(&id).map(|record| &record.spec)
    }

    pub fn attach_tether(&mut self, id: TetherId, spec: TetherSpec) -> Result<(), TetherError> {
        if self.tethers.contains_key(&id) {
            return Err(TetherError::DuplicateTetherId(id));
        }
        if spec.min_length_mm > spec.max_length_mm
            || spec.rest_length_mm < spec.min_length_mm
            || spec.rest_length_mm > spec.max_length_mm
        {
            return Err(TetherError::InvalidLengthBounds {
                min_length_mm: spec.min_length_mm,
                rest_length_mm: spec.rest_length_mm,
                max_length_mm: spec.max_length_mm,
            });
        }
        let initial_length = spec.rest_length_mm;
        self.tethers.insert(
            id,
            TetherRecord {
                spec,
                state: TetherState::Slack,
                last_length_mm: initial_length,
            },
        );
        Ok(())
    }

    pub fn detach_tether(&mut self, id: TetherId) -> bool {
        self.tethers.remove(&id).is_some()
    }

    pub fn reel_length_mm(&mut self, id: TetherId, delta_mm: i64) -> Result<u64, TetherError> {
        let record = self
            .tethers
            .get_mut(&id)
            .ok_or(TetherError::UnknownTetherId(id))?;
        if record.state == TetherState::Snapped {
            return Err(TetherError::TetherSnapped(id));
        }
        let target = i128::from(record.spec.rest_length_mm) + i128::from(delta_mm);
        let clamped = target.clamp(
            i128::from(record.spec.min_length_mm),
            i128::from(record.spec.max_length_mm),
        ) as u64;
        record.spec.rest_length_mm = clamped;
        Ok(clamped)
    }

    pub fn update_anchor_mm(&mut self, id: TetherId, anchor_mm: Vec3Mm) -> Result<(), TetherError> {
        let record = self
            .tethers
            .get_mut(&id)
            .ok_or(TetherError::UnknownTetherId(id))?;
        record.spec.anchor_mm = anchor_mm;
        Ok(())
    }

    pub fn step_all(
        &mut self,
        samples: &BTreeMap<TetherId, TetherBodySample>,
        dt_ms: u32,
    ) -> Vec<TetherStepOutput> {
        self.step_count = self.step_count.saturating_add(1);
        let mut outputs = Vec::with_capacity(self.tethers.len());

        for (&id, record) in &mut self.tethers {
            let Some(sample) = samples.get(&id) else {
                continue;
            };
            outputs.push(solve_single_tether(id, record, sample, dt_ms));
        }

        outputs
    }

    #[must_use]
    pub fn tether_state(&self, id: TetherId) -> Option<TetherState> {
        self.tethers.get(&id).map(|record| record.state)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(GRAPPLE_TETHER_CONSTRAINT_SOLVER_HASH_DOMAIN);
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.tethers.len() as u64);
        for (&id, record) in &self.tethers {
            hasher.write_u64(id.0);
            hasher.write_i64(record.spec.anchor_mm.x);
            hasher.write_i64(record.spec.anchor_mm.y);
            hasher.write_i64(record.spec.anchor_mm.z);
            hasher.write_u64(record.spec.rest_length_mm);
            hasher.write_u64(record.spec.min_length_mm);
            hasher.write_u64(record.spec.max_length_mm);
            hasher.write_u32(record.spec.stiffness_permille);
            hasher.write_u32(record.spec.damping_permille);
            hasher.write_u64(record.spec.snap_tension_threshold);
            hasher.write_u32(record.state.as_u32());
            hasher.write_u64(record.last_length_mm);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.tethers.clear();
        self.step_count = 0;
    }
}

impl PieParticipant for GrappleTetherConstraintSolver {
    fn participant_name(&self) -> &'static str {
        "physics.grapple_tether_constraint_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(GrappleTetherPieSnapshot {
            tethers: self.tethers.clone(),
            step_count: self.step_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.tethers = snapshot.tethers;
            self.step_count = snapshot.step_count;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn solve_single_tether(
    id: TetherId,
    record: &mut TetherRecord,
    sample: &TetherBodySample,
    dt_ms: u32,
) -> TetherStepOutput {
    let dx = i128::from(sample.body_pos_mm.x) - i128::from(record.spec.anchor_mm.x);
    let dy = i128::from(sample.body_pos_mm.y) - i128::from(record.spec.anchor_mm.y);
    let dz = i128::from(sample.body_pos_mm.z) - i128::from(record.spec.anchor_mm.z);

    let current_length_u128 = vec3_length_u128([dx, dy, dz]);
    let current_length_mm = u64::try_from(current_length_u128).unwrap_or(u64::MAX);
    record.last_length_mm = current_length_mm;

    if record.state == TetherState::Snapped {
        return TetherStepOutput {
            tether_id: id,
            state: TetherState::Snapped,
            current_length_mm,
            stretch_mm: 0,
            tension_magnitude: 0,
            delta_vel_mm_s: Vec3Mm::ZERO,
            pos_correction_mm: Vec3Mm::ZERO,
        };
    }

    let rest_u128 = u128::from(record.spec.rest_length_mm);
    if current_length_u128 == 0 || current_length_u128 <= rest_u128 {
        record.state = TetherState::Slack;
        return TetherStepOutput {
            tether_id: id,
            state: TetherState::Slack,
            current_length_mm,
            stretch_mm: 0,
            tension_magnitude: 0,
            delta_vel_mm_s: Vec3Mm::ZERO,
            pos_correction_mm: Vec3Mm::ZERO,
        };
    }

    let stretch_u128 = current_length_u128 - rest_u128;
    let stretch_mm = u64::try_from(stretch_u128).unwrap_or(u64::MAX);

    let unit_out_x = scale_signed_ratio(dx, UNIT_DIR_MICRO_SCALE, current_length_u128);
    let unit_out_y = scale_signed_ratio(dy, UNIT_DIR_MICRO_SCALE, current_length_u128);
    let unit_out_z = scale_signed_ratio(dz, UNIT_DIR_MICRO_SCALE, current_length_u128);

    let radial_vel_mm_s = (unit_out_x * i128::from(sample.body_vel_mm_s.x)
        + unit_out_y * i128::from(sample.body_vel_mm_s.y)
        + unit_out_z * i128::from(sample.body_vel_mm_s.z))
        / (UNIT_DIR_MICRO_SCALE as i128);

    let spring_tension = mul_div_u128(
        stretch_u128,
        u128::from(record.spec.stiffness_permille),
        TETHER_PERMILLE_SCALE,
    );
    let outward_vel_u128 = if radial_vel_mm_s > 0 {
        radial_vel_mm_s.unsigned_abs()
    } else {
        0
    };
    let damping_tension = mul_div_u128(
        outward_vel_u128,
        u128::from(record.spec.damping_permille),
        TETHER_PERMILLE_SCALE,
    );
    let tension_u128 = spring_tension.saturating_add(damping_tension);
    let tension_magnitude = u64::try_from(tension_u128).unwrap_or(u64::MAX);

    if record.spec.snap_tension_threshold > 0
        && tension_u128 > u128::from(record.spec.snap_tension_threshold)
    {
        record.state = TetherState::Snapped;
        return TetherStepOutput {
            tether_id: id,
            state: TetherState::Snapped,
            current_length_mm,
            stretch_mm,
            tension_magnitude,
            delta_vel_mm_s: Vec3Mm::ZERO,
            pos_correction_mm: Vec3Mm::ZERO,
        };
    }

    record.state = TetherState::Taut;

    if dt_ms == 0 || sample.inv_mass_micro == 0 {
        return TetherStepOutput {
            tether_id: id,
            state: TetherState::Taut,
            current_length_mm,
            stretch_mm,
            tension_magnitude,
            delta_vel_mm_s: Vec3Mm::ZERO,
            pos_correction_mm: Vec3Mm::ZERO,
        };
    }

    let dt_inv_mass = u128::from(dt_ms) * u128::from(sample.inv_mass_micro);
    let delta_v_mag = mul_div_u128(tension_u128, dt_inv_mass, IMPULSE_DENOM_SCALE);

    let pos_factor_permille = u128::from(record.spec.stiffness_permille.min(1_000));
    let pos_corr_mag = mul_div_u128(stretch_u128, pos_factor_permille, TETHER_PERMILLE_SCALE);

    let unit_in = [-unit_out_x, -unit_out_y, -unit_out_z];
    let delta_vel_mm_s = Vec3Mm::new(
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[0],
            delta_v_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[1],
            delta_v_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[2],
            delta_v_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
    );
    let pos_correction_mm = Vec3Mm::new(
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[0],
            pos_corr_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[1],
            pos_corr_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
        clamp_i128_to_i64(scale_signed_ratio(
            unit_in[2],
            pos_corr_mag,
            UNIT_DIR_MICRO_SCALE,
        )),
    );

    TetherStepOutput {
        tether_id: id,
        state: TetherState::Taut,
        current_length_mm,
        stretch_mm,
        tension_magnitude,
        delta_vel_mm_s,
        pos_correction_mm,
    }
}

fn vec3_length_u128(v: [i128; 3]) -> u128 {
    let ax = v[0].unsigned_abs();
    let ay = v[1].unsigned_abs();
    let az = v[2].unsigned_abs();
    let max_c = ax.max(ay).max(az);
    if max_c == 0 {
        return 0;
    }
    let shift = if max_c > (1_u128 << 61) {
        (128 - max_c.leading_zeros()).saturating_sub(61)
    } else {
        0
    };
    let sx = ax >> shift;
    let sy = ay >> shift;
    let sz = az >> shift;
    isqrt_u128(sx * sx + sy * sy + sz * sz) << shift
}

fn mul_div_u128(a: u128, b: u128, den: u128) -> u128 {
    if a == 0 || b == 0 || den == 0 {
        return 0;
    }
    if let Some(prod) = a.checked_mul(b) {
        return prod / den;
    }
    let shift_a = (128 - a.leading_zeros()).saturating_sub(64);
    let shift_b = (128 - b.leading_zeros()).saturating_sub(64);
    let total_shift = shift_a + shift_b;
    let sa = a >> shift_a;
    let sb = b >> shift_b;
    let prod = sa * sb;
    if total_shift >= 128 {
        return u128::MAX;
    }
    let scaled_den = den >> total_shift;
    if let Some(q) = prod.checked_div(scaled_den) {
        q
    } else {
        let q = prod / den;
        if q.leading_zeros() < total_shift {
            u128::MAX
        } else {
            q << total_shift
        }
    }
}

fn scale_signed_ratio(component: i128, num: u128, den: u128) -> i128 {
    if component == 0 || num == 0 || den == 0 {
        return 0;
    }
    let neg = component < 0;
    let abs_c = component.unsigned_abs();
    let mag = mul_div_u128(abs_c, num, den);
    let capped = mag.min(i128::MAX as u128) as i128;
    if neg { -capped } else { capped }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn default_spec() -> TetherSpec {
        TetherSpec {
            anchor_mm: Vec3Mm::ZERO,
            rest_length_mm: 5_000,
            min_length_mm: 1_000,
            max_length_mm: 10_000,
            stiffness_permille: 1_000,
            damping_permille: 200,
            snap_tension_threshold: 10_000,
        }
    }

    #[test]
    fn attach_validates_bounds_and_rejects_duplicates() {
        let mut solver = GrappleTetherConstraintSolver::new();
        let mut bad = default_spec();
        bad.min_length_mm = 6_000;
        assert!(matches!(
            solver.attach_tether(TetherId(1), bad),
            Err(TetherError::InvalidLengthBounds { .. })
        ));

        solver
            .attach_tether(TetherId(1), default_spec())
            .expect("valid tether must attach");
        assert_eq!(
            solver.attach_tether(TetherId(1), default_spec()),
            Err(TetherError::DuplicateTetherId(TetherId(1)))
        );
        assert!(solver.detach_tether(TetherId(1)));
        assert!(!solver.detach_tether(TetherId(1)));
    }

    #[test]
    fn reel_length_clamps_to_min_max_without_overflow() {
        let mut solver = GrappleTetherConstraintSolver::new();
        solver
            .attach_tether(TetherId(7), default_spec())
            .expect("attach");
        assert_eq!(solver.reel_length_mm(TetherId(7), -2_000), Ok(3_000));
        assert_eq!(solver.reel_length_mm(TetherId(7), i64::MIN), Ok(1_000));
        assert_eq!(solver.reel_length_mm(TetherId(7), i64::MAX), Ok(10_000));
        assert_eq!(
            solver.reel_length_mm(TetherId(99), 100),
            Err(TetherError::UnknownTetherId(TetherId(99)))
        );
    }

    #[test]
    fn slack_taut_snapped_transitions_and_zero_guards() {
        let mut solver = GrappleTetherConstraintSolver::new();
        solver
            .attach_tether(TetherId(1), default_spec())
            .expect("attach");

        let mut samples = BTreeMap::new();
        // Coincident anchor and body -> Slack, zero impulse
        samples.insert(
            TetherId(1),
            TetherBodySample {
                body_pos_mm: Vec3Mm::ZERO,
                body_vel_mm_s: Vec3Mm::new(500, 0, 0),
                inv_mass_micro: 1_000_000,
            },
        );
        let out = solver.step_all(&samples, 16);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, TetherState::Slack);
        assert_eq!(out[0].delta_vel_mm_s, Vec3Mm::ZERO);
        assert_eq!(out[0].pos_correction_mm, Vec3Mm::ZERO);

        // Stretched 2_000 mm -> Taut, pulls toward -X
        samples.insert(
            TetherId(1),
            TetherBodySample {
                body_pos_mm: Vec3Mm::new(7_000, 0, 0),
                body_vel_mm_s: Vec3Mm::new(1_000, 0, 0),
                inv_mass_micro: 1_000_000,
            },
        );
        // dt_ms == 0 -> Taut, zero impulse
        let out_zero_dt = solver.step_all(&samples, 0);
        assert_eq!(out_zero_dt[0].state, TetherState::Taut);
        assert_eq!(out_zero_dt[0].delta_vel_mm_s, Vec3Mm::ZERO);
        assert_eq!(out_zero_dt[0].pos_correction_mm, Vec3Mm::ZERO);

        // Normal dt_ms == 16
        let out_taut = solver.step_all(&samples, 16);
        assert_eq!(out_taut[0].state, TetherState::Taut);
        assert_eq!(out_taut[0].current_length_mm, 7_000);
        assert_eq!(out_taut[0].stretch_mm, 2_000);
        assert_eq!(out_taut[0].tension_magnitude, 2_200);
        assert!(out_taut[0].delta_vel_mm_s.x < 0);
        assert_eq!(out_taut[0].pos_correction_mm, Vec3Mm::new(-2_000, 0, 0));

        // Exceed snap threshold (> 10_000) -> Snapped, zero impulse forever
        samples.insert(
            TetherId(1),
            TetherBodySample {
                body_pos_mm: Vec3Mm::new(20_000, 0, 0),
                body_vel_mm_s: Vec3Mm::ZERO,
                inv_mass_micro: 1_000_000,
            },
        );
        let out_snap = solver.step_all(&samples, 16);
        assert_eq!(out_snap[0].state, TetherState::Snapped);
        assert_eq!(out_snap[0].delta_vel_mm_s, Vec3Mm::ZERO);
        assert_eq!(out_snap[0].pos_correction_mm, Vec3Mm::ZERO);

        // Subsequent frame remains Snapped with zero impulse
        let out_after = solver.step_all(&samples, 16);
        assert_eq!(out_after[0].state, TetherState::Snapped);
        assert_eq!(out_after[0].tension_magnitude, 0);
        assert_eq!(out_after[0].delta_vel_mm_s, Vec3Mm::ZERO);
        assert_eq!(
            solver.reel_length_mm(TetherId(1), -500),
            Err(TetherError::TetherSnapped(TetherId(1)))
        );
    }

    #[test]
    fn extreme_i64_coordinates_never_panic() {
        let mut solver = GrappleTetherConstraintSolver::new();
        solver
            .attach_tether(
                TetherId(1),
                TetherSpec {
                    anchor_mm: Vec3Mm::new(i64::MIN, i64::MIN, i64::MIN),
                    rest_length_mm: 1_000,
                    min_length_mm: 0,
                    max_length_mm: u64::MAX,
                    stiffness_permille: u32::MAX,
                    damping_permille: u32::MAX,
                    snap_tension_threshold: 0,
                },
            )
            .expect("attach");
        let mut samples = BTreeMap::new();
        samples.insert(
            TetherId(1),
            TetherBodySample {
                body_pos_mm: Vec3Mm::new(i64::MAX, i64::MAX, i64::MAX),
                body_vel_mm_s: Vec3Mm::new(i64::MAX, i64::MAX, i64::MAX),
                inv_mass_micro: u32::MAX,
            },
        );
        let out = solver.step_all(&samples, u32::MAX);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, TetherState::Taut);
        assert!(out[0].delta_vel_mm_s.x <= 0);
        assert!(out[0].pos_correction_mm.x <= 0);
    }
}
