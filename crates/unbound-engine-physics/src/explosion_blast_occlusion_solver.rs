use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub const EXPLOSION_BLAST_OCCLUSION_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.explosion_blast_occlusion_solver.v1";

pub const BLAST_BPS_SCALE: u16 = 10_000;
pub const DEFAULT_MIN_MASS_GRAMS: u64 = 100;
pub const DEFAULT_MAX_IMPULSE_NS_MILLI: u64 = 1_000_000_000;
pub const DEFAULT_MAX_DELTA_VELOCITY_MM_S: u64 = 100_000;
pub const DEFAULT_MAX_AFFECTED_TARGETS_CAP: u32 = 1_024;
const DIR_UNIT_SCALE: u128 = 10_000;
const IMPULSE_TO_MM_S_FACTOR: u128 = 1_000;
const STEP_TIER_HIGH_THRESHOLD_BPS: u128 = 6_667;
const STEP_TIER_MID_THRESHOLD_BPS: u128 = 3_334;
const STEP_TIER_HIGH_VALUE_BPS: u16 = 7_500;
const STEP_TIER_MID_VALUE_BPS: u16 = 5_000;
const STEP_TIER_LOW_VALUE_BPS: u16 = 2_500;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum BlastFalloffCurve {
    #[default]
    Linear,
    Quadratic,
    StepTier,
}

impl BlastFalloffCurve {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::Linear => 0,
            Self::Quadratic => 1,
            Self::StepTier => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlastSpec {
    pub blast_id: u64,
    pub origin_mm: [i64; 3],
    pub inner_radius_mm: u64,
    pub outer_radius_mm: u64,
    pub peak_impulse_ns_milli: u64,
    pub upward_lift_bps: u16,
    pub falloff: BlastFalloffCurve,
    pub max_affected_targets: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlastTargetCandidate {
    pub body_id: u64,
    pub position_mm: [i64; 3],
    pub mass_grams: u64,
    pub occlusion_bps: u16,
    pub blast_resistance_bps: u16,
    pub immovable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlastImpulseOutput {
    pub body_id: u64,
    pub distance_mm: u64,
    pub effective_scale_bps: u16,
    pub impulse_vec_milli: [i64; 3],
    pub delta_velocity_mm_s: [i64; 3],
}

impl BlastImpulseOutput {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.body_id);
        hasher.write_u64(self.distance_mm);
        hasher.write_u32(u32::from(self.effective_scale_bps));
        for component in self.impulse_vec_milli {
            hasher.write_i64(component);
        }
        for component in self.delta_velocity_mm_s {
            hasher.write_i64(component);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlastSolveSummary {
    pub blast_id: u64,
    pub falloff: BlastFalloffCurve,
    pub total_candidates: u32,
    pub affected_count: u32,
    pub skipped_out_of_range: u32,
    pub skipped_occluded: u32,
    pub skipped_immovable: u32,
    pub truncated_by_cap: u32,
    pub total_impulse_magnitude_milli: u128,
    pub outputs: Vec<BlastImpulseOutput>,
}

impl BlastSolveSummary {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.blast_id);
        hasher.write_u32(u32::from(self.falloff.as_u8()));
        hasher.write_u32(self.total_candidates);
        hasher.write_u32(self.affected_count);
        hasher.write_u32(self.skipped_out_of_range);
        hasher.write_u32(self.skipped_occluded);
        hasher.write_u32(self.skipped_immovable);
        hasher.write_u32(self.truncated_by_cap);
        hasher.write_u64(self.total_impulse_magnitude_milli as u64);
        hasher.write_u64((self.total_impulse_magnitude_milli >> 64) as u64);
        hasher.write_u64(self.outputs.len() as u64);
        for output in &self.outputs {
            output.write_to_hasher(hasher);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExplosionBlastSolverConfig {
    pub min_mass_grams: u64,
    pub max_impulse_ns_milli: u64,
    pub max_delta_velocity_mm_s: u64,
    pub max_affected_targets_cap: u32,
}

impl Default for ExplosionBlastSolverConfig {
    fn default() -> Self {
        Self {
            min_mass_grams: DEFAULT_MIN_MASS_GRAMS,
            max_impulse_ns_milli: DEFAULT_MAX_IMPULSE_NS_MILLI,
            max_delta_velocity_mm_s: DEFAULT_MAX_DELTA_VELOCITY_MM_S,
            max_affected_targets_cap: DEFAULT_MAX_AFFECTED_TARGETS_CAP,
        }
    }
}

impl ExplosionBlastSolverConfig {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.min_mass_grams);
        hasher.write_u64(self.max_impulse_ns_milli);
        hasher.write_u64(self.max_delta_velocity_mm_s);
        hasher.write_u32(self.max_affected_targets_cap);
    }
}

#[derive(Debug, Clone)]
struct ExplosionBlastPieSnapshot {
    config: ExplosionBlastSolverConfig,
    total_blasts_solved: u64,
    last_summary: Option<BlastSolveSummary>,
}

#[derive(Debug, Clone, Default)]
pub struct ExplosionBlastOcclusionSolver {
    config: ExplosionBlastSolverConfig,
    total_blasts_solved: u64,
    last_summary: Option<BlastSolveSummary>,
    pie_snapshot: Option<ExplosionBlastPieSnapshot>,
}

impl ExplosionBlastOcclusionSolver {
    #[must_use]
    pub const fn new(config: ExplosionBlastSolverConfig) -> Self {
        Self {
            config,
            total_blasts_solved: 0,
            last_summary: None,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> ExplosionBlastSolverConfig {
        self.config
    }

    #[must_use]
    pub const fn total_blasts_solved(&self) -> u64 {
        self.total_blasts_solved
    }

    #[must_use]
    pub fn last_blast_summary(&self) -> Option<&BlastSolveSummary> {
        self.last_summary.as_ref()
    }

    pub fn solve_blast(
        &mut self,
        spec: &BlastSpec,
        candidates: &[BlastTargetCandidate],
    ) -> Vec<BlastImpulseOutput> {
        let total_candidates = u32::try_from(candidates.len()).unwrap_or(u32::MAX);
        let mut skipped_out_of_range = 0_u32;
        let mut skipped_occluded = 0_u32;
        let mut skipped_immovable = 0_u32;

        if spec.outer_radius_mm == 0 || candidates.is_empty() {
            for candidate in candidates {
                if candidate.immovable {
                    skipped_immovable = skipped_immovable.saturating_add(1);
                } else if candidate.occlusion_bps >= BLAST_BPS_SCALE {
                    skipped_occluded = skipped_occluded.saturating_add(1);
                } else {
                    skipped_out_of_range = skipped_out_of_range.saturating_add(1);
                }
            }
            self.total_blasts_solved = self.total_blasts_solved.saturating_add(1);
            self.last_summary = Some(BlastSolveSummary {
                blast_id: spec.blast_id,
                falloff: spec.falloff,
                total_candidates,
                affected_count: 0,
                skipped_out_of_range,
                skipped_occluded,
                skipped_immovable,
                truncated_by_cap: 0,
                total_impulse_magnitude_milli: 0,
                outputs: Vec::new(),
            });
            return Vec::new();
        }

        let outer_radius_u128 = u128::from(spec.outer_radius_mm);
        let inner_radius_mm = spec.inner_radius_mm.min(spec.outer_radius_mm);
        let mut eligible: Vec<(u64, BlastTargetCandidate, [i128; 3])> = Vec::new();

        for &candidate in candidates {
            if candidate.immovable {
                skipped_immovable = skipped_immovable.saturating_add(1);
                continue;
            }
            if candidate.occlusion_bps >= BLAST_BPS_SCALE {
                skipped_occluded = skipped_occluded.saturating_add(1);
                continue;
            }
            let delta = [
                i128::from(candidate.position_mm[0]) - i128::from(spec.origin_mm[0]),
                i128::from(candidate.position_mm[1]) - i128::from(spec.origin_mm[1]),
                i128::from(candidate.position_mm[2]) - i128::from(spec.origin_mm[2]),
            ];
            let dist_u128 = vec3_length_u128(delta);
            if dist_u128 > outer_radius_u128 {
                skipped_out_of_range = skipped_out_of_range.saturating_add(1);
                continue;
            }
            let distance_mm = u64::try_from(dist_u128).unwrap_or(u64::MAX);
            eligible.push((distance_mm, candidate, delta));
        }

        eligible.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.body_id.cmp(&b.1.body_id))
                .then_with(|| a.1.position_mm.cmp(&b.1.position_mm))
                .then_with(|| a.1.mass_grams.cmp(&b.1.mass_grams))
                .then_with(|| a.1.occlusion_bps.cmp(&b.1.occlusion_bps))
                .then_with(|| a.1.blast_resistance_bps.cmp(&b.1.blast_resistance_bps))
        });

        let cap = spec
            .max_affected_targets
            .min(self.config.max_affected_targets_cap) as usize;
        let truncated_by_cap = if eligible.len() > cap {
            let dropped = eligible.len() - cap;
            eligible.truncate(cap);
            u32::try_from(dropped).unwrap_or(u32::MAX)
        } else {
            0
        };

        let min_mass = self.config.min_mass_grams.max(1);
        let lift_bps = spec.upward_lift_bps.min(BLAST_BPS_SCALE);
        let mut outputs = Vec::with_capacity(eligible.len());
        let mut total_impulse_magnitude_milli = 0_u128;

        for (distance_mm, candidate, delta) in eligible {
            let falloff_bps = evaluate_blast_falloff_bps(
                distance_mm,
                inner_radius_mm,
                spec.outer_radius_mm,
                spec.falloff,
            );
            let effective_scale_bps = combine_effective_scale_bps(
                falloff_bps,
                candidate.occlusion_bps,
                candidate.blast_resistance_bps,
            );
            let raw_impulse = (u128::from(spec.peak_impulse_ns_milli)
                .saturating_mul(u128::from(effective_scale_bps)))
                / u128::from(BLAST_BPS_SCALE);
            let impulse_mag = raw_impulse.min(u128::from(self.config.max_impulse_ns_milli));
            total_impulse_magnitude_milli =
                total_impulse_magnitude_milli.saturating_add(impulse_mag);

            let effective_mass_grams = candidate.mass_grams.max(min_mass);
            let raw_dv_mag = scale_unsigned_ratio(
                impulse_mag,
                IMPULSE_TO_MM_S_FACTOR,
                u128::from(effective_mass_grams),
            );
            let dv_mag = raw_dv_mag.min(u128::from(self.config.max_delta_velocity_mm_s));

            let (dir_vec, dir_len) =
                compute_blast_direction(delta, u128::from(distance_mm), lift_bps);
            let impulse_vec_milli = project_vector_along_direction(dir_vec, dir_len, impulse_mag);
            let delta_velocity_mm_s = project_vector_along_direction(dir_vec, dir_len, dv_mag);

            outputs.push(BlastImpulseOutput {
                body_id: candidate.body_id,
                distance_mm,
                effective_scale_bps,
                impulse_vec_milli,
                delta_velocity_mm_s,
            });
        }

        let affected_count = u32::try_from(outputs.len()).unwrap_or(u32::MAX);
        self.total_blasts_solved = self.total_blasts_solved.saturating_add(1);
        self.last_summary = Some(BlastSolveSummary {
            blast_id: spec.blast_id,
            falloff: spec.falloff,
            total_candidates,
            affected_count,
            skipped_out_of_range,
            skipped_occluded,
            skipped_immovable,
            truncated_by_cap,
            total_impulse_magnitude_milli,
            outputs: outputs.clone(),
        });

        outputs
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(EXPLOSION_BLAST_OCCLUSION_SOLVER_HASH_DOMAIN);
        self.config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.total_blasts_solved);
        match &self.last_summary {
            None => hasher.write_u32(0),
            Some(summary) => {
                hasher.write_u32(1);
                summary.write_to_hasher(&mut hasher);
            }
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.total_blasts_solved = 0;
        self.last_summary = None;
    }
}

impl PieParticipant for ExplosionBlastOcclusionSolver {
    fn participant_name(&self) -> &'static str {
        "physics.explosion_blast_occlusion_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ExplosionBlastPieSnapshot {
            config: self.config,
            total_blasts_solved: self.total_blasts_solved,
            last_summary: self.last_summary.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.total_blasts_solved = snapshot.total_blasts_solved;
            self.last_summary = snapshot.last_summary;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
pub const fn evaluate_blast_falloff_bps(
    distance_mm: u64,
    inner_radius_mm: u64,
    outer_radius_mm: u64,
    curve: BlastFalloffCurve,
) -> u16 {
    if outer_radius_mm == 0 || distance_mm > outer_radius_mm {
        return 0;
    }
    let clamped_inner = if inner_radius_mm > outer_radius_mm {
        outer_radius_mm
    } else {
        inner_radius_mm
    };
    if distance_mm <= clamped_inner {
        return BLAST_BPS_SCALE;
    }
    if distance_mm >= outer_radius_mm {
        return 0;
    }
    let span = (outer_radius_mm - clamped_inner) as u128;
    let remaining = (outer_radius_mm - distance_mm) as u128;
    let linear_bps = (remaining * (BLAST_BPS_SCALE as u128)) / span;
    match curve {
        BlastFalloffCurve::Linear => linear_bps as u16,
        BlastFalloffCurve::Quadratic => {
            ((linear_bps * linear_bps) / (BLAST_BPS_SCALE as u128)) as u16
        }
        BlastFalloffCurve::StepTier => {
            if linear_bps >= STEP_TIER_HIGH_THRESHOLD_BPS {
                STEP_TIER_HIGH_VALUE_BPS
            } else if linear_bps >= STEP_TIER_MID_THRESHOLD_BPS {
                STEP_TIER_MID_VALUE_BPS
            } else if linear_bps > 0 {
                STEP_TIER_LOW_VALUE_BPS
            } else {
                0
            }
        }
    }
}

#[must_use]
pub const fn combine_effective_scale_bps(
    falloff_bps: u16,
    occlusion_bps: u16,
    blast_resistance_bps: u16,
) -> u16 {
    let clamped_falloff = if falloff_bps > BLAST_BPS_SCALE {
        BLAST_BPS_SCALE
    } else {
        falloff_bps
    };
    let clamped_occlusion = if occlusion_bps > BLAST_BPS_SCALE {
        BLAST_BPS_SCALE
    } else {
        occlusion_bps
    };
    let clamped_resistance = if blast_resistance_bps > BLAST_BPS_SCALE {
        BLAST_BPS_SCALE
    } else {
        blast_resistance_bps
    };
    let occlusion_pass = (BLAST_BPS_SCALE - clamped_occlusion) as u128;
    let resistance_pass = (BLAST_BPS_SCALE - clamped_resistance) as u128;
    let after_occlusion = ((clamped_falloff as u128) * occlusion_pass) / (BLAST_BPS_SCALE as u128);
    let combined = (after_occlusion * resistance_pass) / (BLAST_BPS_SCALE as u128);
    combined as u16
}

fn compute_blast_direction(delta: [i128; 3], dist_u128: u128, lift_bps: u16) -> ([i128; 3], u128) {
    if dist_u128 == 0 {
        return ([0, DIR_UNIT_SCALE as i128, 0], DIR_UNIT_SCALE);
    }
    let nx = scale_signed_ratio(delta[0], DIR_UNIT_SCALE, dist_u128);
    let ny = scale_signed_ratio(delta[1], DIR_UNIT_SCALE, dist_u128)
        .saturating_add(i128::from(lift_bps));
    let nz = scale_signed_ratio(delta[2], DIR_UNIT_SCALE, dist_u128);
    let lifted = [nx, ny, nz];
    let lifted_len = vec3_length_u128(lifted);
    if lifted_len == 0 {
        ([0, DIR_UNIT_SCALE as i128, 0], DIR_UNIT_SCALE)
    } else {
        (lifted, lifted_len)
    }
}

fn project_vector_along_direction(dir: [i128; 3], dir_len: u128, magnitude: u128) -> [i64; 3] {
    if magnitude == 0 || dir_len == 0 {
        return [0, 0, 0];
    }
    [
        clamp_i128_to_i64(scale_signed_ratio(dir[0], magnitude, dir_len)),
        clamp_i128_to_i64(scale_signed_ratio(dir[1], magnitude, dir_len)),
        clamp_i128_to_i64(scale_signed_ratio(dir[2], magnitude, dir_len)),
    ]
}

fn vec3_length_u128(v: [i128; 3]) -> u128 {
    let ax = v[0].unsigned_abs();
    let ay = v[1].unsigned_abs();
    let az = v[2].unsigned_abs();
    let safe_limit = 1_u128 << 62;
    if ax <= safe_limit && ay <= safe_limit && az <= safe_limit {
        let sq = ax
            .saturating_mul(ax)
            .saturating_add(ay.saturating_mul(ay))
            .saturating_add(az.saturating_mul(az));
        isqrt_u128(sq)
    } else {
        let max_comp = ax.max(ay).max(az);
        let shift = (128 - max_comp.leading_zeros()).saturating_sub(62);
        let sx = ax >> shift;
        let sy = ay >> shift;
        let sz = az >> shift;
        let sq = sx
            .saturating_mul(sx)
            .saturating_add(sy.saturating_mul(sy))
            .saturating_add(sz.saturating_mul(sz));
        let root = isqrt_u128(sq);
        if shift >= 128 || root > (u128::MAX >> shift) {
            u128::MAX
        } else {
            root << shift
        }
    }
}

const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

fn scale_unsigned_ratio(value: u128, num: u128, den: u128) -> u128 {
    if value == 0 || num == 0 || den == 0 {
        return 0;
    }
    if let Some(prod) = value.checked_mul(num) {
        prod / den
    } else {
        let shift_v = (128 - value.leading_zeros()).saturating_sub(64);
        let shift_n = (128 - num.leading_zeros()).saturating_sub(64);
        let total_shift = shift_v + shift_n;
        let sv = value >> shift_v;
        let sn = num >> shift_n;
        let sd = (den >> total_shift).max(1);
        (sv * sn) / sd
    }
}

fn scale_signed_ratio(component: i128, num: u128, den: u128) -> i128 {
    if component == 0 || num == 0 || den == 0 {
        return 0;
    }
    let neg = component < 0;
    let mag = scale_unsigned_ratio(component.unsigned_abs(), num, den);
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

    #[test]
    fn isqrt_and_vec3_length_handle_zero_pythagorean_and_extreme_coords() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(100_000_000), 10_000);
        assert_eq!(isqrt_u128(u128::MAX), u128::from(u64::MAX));

        assert_eq!(vec3_length_u128([0, 0, 0]), 0);
        assert_eq!(vec3_length_u128([3_000, 4_000, 0]), 5_000);
        assert_eq!(vec3_length_u128([-2_000, 3_000, -6_000]), 7_000);
        assert!(vec3_length_u128([i128::from(i64::MAX) - i128::from(i64::MIN), 0, 0]) > 0);
    }

    #[test]
    fn falloff_curves_are_monotonic_and_respect_inner_outer_clamps() {
        assert_eq!(
            evaluate_blast_falloff_bps(0, 2_000, 10_000, BlastFalloffCurve::Linear),
            BLAST_BPS_SCALE
        );
        assert_eq!(
            evaluate_blast_falloff_bps(2_000, 2_000, 10_000, BlastFalloffCurve::Linear),
            BLAST_BPS_SCALE
        );
        assert_eq!(
            evaluate_blast_falloff_bps(6_000, 2_000, 10_000, BlastFalloffCurve::Linear),
            5_000
        );
        assert_eq!(
            evaluate_blast_falloff_bps(6_000, 2_000, 10_000, BlastFalloffCurve::Quadratic),
            2_500
        );
        assert_eq!(
            evaluate_blast_falloff_bps(6_000, 2_000, 10_000, BlastFalloffCurve::StepTier),
            STEP_TIER_MID_VALUE_BPS
        );
        assert_eq!(
            evaluate_blast_falloff_bps(10_000, 2_000, 10_000, BlastFalloffCurve::Linear),
            0
        );
        assert_eq!(
            evaluate_blast_falloff_bps(10_001, 2_000, 10_000, BlastFalloffCurve::Linear),
            0
        );
        assert_eq!(
            evaluate_blast_falloff_bps(5_000, 8_000, 5_000, BlastFalloffCurve::Linear),
            BLAST_BPS_SCALE
        );
        assert_eq!(
            evaluate_blast_falloff_bps(0, 0, 0, BlastFalloffCurve::Linear),
            0
        );
    }

    #[test]
    fn combine_effective_scale_clamps_inputs_and_multiplies_in_bps() {
        assert_eq!(combine_effective_scale_bps(10_000, 0, 0), 10_000);
        assert_eq!(combine_effective_scale_bps(8_000, 5_000, 0), 4_000);
        assert_eq!(combine_effective_scale_bps(8_000, 5_000, 2_500), 3_000);
        assert_eq!(combine_effective_scale_bps(10_000, 15_000, 0), 0);
        assert_eq!(combine_effective_scale_bps(10_000, 0, 12_000), 0);
    }

    #[test]
    fn zero_distance_and_cancelled_lift_fallback_to_pure_upward_direction() {
        let (dir_zero, len_zero) = compute_blast_direction([0, 0, 0], 0, 2_500);
        assert_eq!(dir_zero, [0, DIR_UNIT_SCALE as i128, 0]);
        assert_eq!(len_zero, DIR_UNIT_SCALE);

        let (dir_cancel, len_cancel) =
            compute_blast_direction([0, -10_000, 0], 10_000, BLAST_BPS_SCALE);
        assert_eq!(dir_cancel, [0, DIR_UNIT_SCALE as i128, 0]);
        assert_eq!(len_cancel, DIR_UNIT_SCALE);
    }
}
