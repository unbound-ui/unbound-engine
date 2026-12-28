use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub const SURFACE_FRICTION_SLIP_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.surface_friction_slip_solver.v1";

pub const FRICTION_BPS_SCALE: u32 = 10_000;
pub const MICROSECONDS_PER_SECOND: u64 = 1_000_000;
pub const DEFAULT_STATIC_MU_BPS: u32 = 8_000;
pub const DEFAULT_DYNAMIC_MU_BPS: u32 = 6_000;
pub const DEFAULT_SLIP_ENTRY_SPEED_MM_S: u32 = 500;
pub const DEFAULT_GRIP_RECOVERY_SPEED_MM_S: u32 = 200;
pub const DEFAULT_GRIP_RECOVERY_RATE_BPS_PER_SEC: u32 = 2_500;
const DEGENERATE_SLIP_GRIP_FLOOR_BPS: u32 = 5_000;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct SurfaceBodyId(pub u64);

impl SurfaceBodyId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct SurfaceMaterialId(pub u32);

impl SurfaceMaterialId {
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum FrictionRegime {
    #[default]
    StaticHold,
    DynamicSlip,
    RecoveringGrip,
}

impl FrictionRegime {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::StaticHold => 0,
            Self::DynamicSlip => 1,
            Self::RecoveringGrip => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SurfaceFrictionProfile {
    pub material_id: SurfaceMaterialId,
    pub static_mu_bps: u32,
    pub dynamic_mu_bps: u32,
    pub slip_entry_speed_mm_s: u32,
    pub grip_recovery_speed_mm_s: u32,
    pub grip_recovery_rate_bps_per_sec: u32,
}

impl SurfaceFrictionProfile {
    #[must_use]
    pub const fn conservative_default(material_id: SurfaceMaterialId) -> Self {
        Self {
            material_id,
            static_mu_bps: DEFAULT_STATIC_MU_BPS,
            dynamic_mu_bps: DEFAULT_DYNAMIC_MU_BPS,
            slip_entry_speed_mm_s: DEFAULT_SLIP_ENTRY_SPEED_MM_S,
            grip_recovery_speed_mm_s: DEFAULT_GRIP_RECOVERY_SPEED_MM_S,
            grip_recovery_rate_bps_per_sec: DEFAULT_GRIP_RECOVERY_RATE_BPS_PER_SEC,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.material_id.0);
        hasher.write_u32(self.static_mu_bps);
        hasher.write_u32(self.dynamic_mu_bps);
        hasher.write_u32(self.slip_entry_speed_mm_s);
        hasher.write_u32(self.grip_recovery_speed_mm_s);
        hasher.write_u32(self.grip_recovery_rate_bps_per_sec);
    }
}

impl Default for SurfaceFrictionProfile {
    fn default() -> Self {
        Self::conservative_default(SurfaceMaterialId(0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlipStepInput {
    pub body_id: SurfaceBodyId,
    pub material_id: SurfaceMaterialId,
    pub tangent_vel_mm_s: [i64; 2],
    pub slope_sin_bps: u32,
    pub slope_cos_bps: u32,
    pub gravity_mm_s2: u32,
    pub dt_us: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlipStepOutput {
    pub regime: FrictionRegime,
    pub next_tangent_vel_mm_s: [i64; 2],
    pub grip_factor_bps: u32,
    pub applied_decel_mm_s2: u32,
    pub stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct BodyFrictionState {
    regime: FrictionRegime,
    grip_factor_bps: u32,
    slip_count: u64,
}

impl Default for BodyFrictionState {
    fn default() -> Self {
        Self {
            regime: FrictionRegime::StaticHold,
            grip_factor_bps: FRICTION_BPS_SCALE,
            slip_count: 0,
        }
    }
}

impl BodyFrictionState {
    fn write_to_hasher(&self, body_id: SurfaceBodyId, hasher: &mut Blake3Hasher) {
        hasher.write_u64(body_id.0);
        hasher.write_u32(u32::from(self.regime.as_u8()));
        hasher.write_u32(self.grip_factor_bps);
        hasher.write_u64(self.slip_count);
    }
}

#[derive(Debug, Clone)]
struct SurfaceFrictionSlipPieSnapshot {
    profiles: BTreeMap<SurfaceMaterialId, SurfaceFrictionProfile>,
    bodies: BTreeMap<SurfaceBodyId, BodyFrictionState>,
}

#[derive(Debug, Clone, Default)]
pub struct SurfaceFrictionSlipSolver {
    profiles: BTreeMap<SurfaceMaterialId, SurfaceFrictionProfile>,
    bodies: BTreeMap<SurfaceBodyId, BodyFrictionState>,
    pie_snapshot: Option<SurfaceFrictionSlipPieSnapshot>,
}

impl SurfaceFrictionSlipSolver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            profiles: BTreeMap::new(),
            bodies: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn register_profile(&mut self, profile: SurfaceFrictionProfile) {
        self.profiles.insert(profile.material_id, profile);
    }

    #[must_use]
    pub fn profile(&self, material_id: SurfaceMaterialId) -> Option<SurfaceFrictionProfile> {
        self.profiles.get(&material_id).copied()
    }

    #[must_use]
    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    #[must_use]
    pub fn body_count(&self) -> usize {
        self.bodies.len()
    }

    pub fn remove_body(&mut self, body_id: SurfaceBodyId) -> bool {
        self.bodies.remove(&body_id).is_some()
    }

    #[must_use]
    pub fn body_regime(&self, body_id: SurfaceBodyId) -> Option<FrictionRegime> {
        self.bodies.get(&body_id).map(|state| state.regime)
    }

    #[must_use]
    pub fn body_grip_factor_bps(&self, body_id: SurfaceBodyId) -> Option<u32> {
        self.bodies.get(&body_id).map(|state| state.grip_factor_bps)
    }

    #[must_use]
    pub fn body_slip_count(&self, body_id: SurfaceBodyId) -> Option<u64> {
        self.bodies.get(&body_id).map(|state| state.slip_count)
    }

    pub fn step_body(&mut self, input: SlipStepInput) -> SlipStepOutput {
        let profile = self
            .profiles
            .get(&input.material_id)
            .copied()
            .unwrap_or_else(|| SurfaceFrictionProfile::conservative_default(input.material_id));

        let slope_sin_bps = input.slope_sin_bps.min(FRICTION_BPS_SCALE);
        let slope_cos_bps = input.slope_cos_bps.min(FRICTION_BPS_SCALE);
        let speed = vec2_length_u128(input.tangent_vel_mm_s);

        let slope_exceeds_static = input.gravity_mm_s2 > 0
            && u128::from(slope_sin_bps).saturating_mul(u128::from(FRICTION_BPS_SCALE))
                > u128::from(profile.static_mu_bps).saturating_mul(u128::from(slope_cos_bps));

        let speed_exceeds_entry = speed > u128::from(profile.slip_entry_speed_mm_s);
        let recovery_speed = profile
            .grip_recovery_speed_mm_s
            .min(profile.slip_entry_speed_mm_s);
        let slip_grip_floor = compute_slip_grip_floor_bps(&profile);

        let mut state = self.bodies.get(&input.body_id).copied().unwrap_or_default();

        if input.dt_us == 0 {
            if slope_exceeds_static || speed_exceeds_entry {
                if state.regime != FrictionRegime::DynamicSlip {
                    state.slip_count = state.slip_count.saturating_add(1);
                }
                state.regime = FrictionRegime::DynamicSlip;
                state.grip_factor_bps = state.grip_factor_bps.min(slip_grip_floor);
            }
            self.bodies.insert(input.body_id, state);
            return SlipStepOutput {
                regime: state.regime,
                next_tangent_vel_mm_s: input.tangent_vel_mm_s,
                grip_factor_bps: state.grip_factor_bps,
                applied_decel_mm_s2: 0,
                stopped: speed == 0,
            };
        }

        if slope_exceeds_static || speed_exceeds_entry {
            if state.regime != FrictionRegime::DynamicSlip {
                state.slip_count = state.slip_count.saturating_add(1);
            }
            state.regime = FrictionRegime::DynamicSlip;
            state.grip_factor_bps = state.grip_factor_bps.min(slip_grip_floor);
        }

        let effective_mu_bps =
            effective_friction_mu_bps(&profile, state.regime, state.grip_factor_bps);
        let normal_accel_mm_s2 = u128::from(input.gravity_mm_s2)
            .saturating_mul(u128::from(slope_cos_bps))
            / u128::from(FRICTION_BPS_SCALE);
        let decel_u128 = u128::from(effective_mu_bps).saturating_mul(normal_accel_mm_s2)
            / u128::from(FRICTION_BPS_SCALE);
        let applied_decel_mm_s2 = if speed == 0 {
            0
        } else {
            u32::try_from(decel_u128).unwrap_or(u32::MAX)
        };

        let (next_tangent_vel_mm_s, next_speed, stopped) = apply_friction_deceleration(
            input.tangent_vel_mm_s,
            speed,
            applied_decel_mm_s2,
            input.dt_us,
        );

        if !slope_exceeds_static && next_speed <= u128::from(recovery_speed) {
            match state.regime {
                FrictionRegime::StaticHold => {
                    state.grip_factor_bps = FRICTION_BPS_SCALE;
                }
                FrictionRegime::DynamicSlip => {
                    state.regime = FrictionRegime::RecoveringGrip;
                    let delta_grip = compute_grip_recovery_delta(
                        profile.grip_recovery_rate_bps_per_sec,
                        input.dt_us,
                    );
                    state.grip_factor_bps = state
                        .grip_factor_bps
                        .saturating_add(delta_grip)
                        .min(FRICTION_BPS_SCALE);
                    if state.grip_factor_bps >= FRICTION_BPS_SCALE {
                        state.regime = FrictionRegime::StaticHold;
                    }
                }
                FrictionRegime::RecoveringGrip => {
                    let delta_grip = compute_grip_recovery_delta(
                        profile.grip_recovery_rate_bps_per_sec,
                        input.dt_us,
                    );
                    state.grip_factor_bps = state
                        .grip_factor_bps
                        .saturating_add(delta_grip)
                        .min(FRICTION_BPS_SCALE);
                    if state.grip_factor_bps >= FRICTION_BPS_SCALE {
                        state.regime = FrictionRegime::StaticHold;
                    }
                }
            }
        }

        self.bodies.insert(input.body_id, state);

        SlipStepOutput {
            regime: state.regime,
            next_tangent_vel_mm_s,
            grip_factor_bps: state.grip_factor_bps,
            applied_decel_mm_s2,
            stopped,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SURFACE_FRICTION_SLIP_SOLVER_HASH_DOMAIN);
        hasher.write_u64(self.profiles.len() as u64);
        for profile in self.profiles.values() {
            profile.write_to_hasher(&mut hasher);
        }
        hasher.write_u64(self.bodies.len() as u64);
        for (&body_id, state) in &self.bodies {
            state.write_to_hasher(body_id, &mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.bodies.clear();
    }
}

impl PieParticipant for SurfaceFrictionSlipSolver {
    fn participant_name(&self) -> &'static str {
        "physics.surface_friction_slip_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SurfaceFrictionSlipPieSnapshot {
            profiles: self.profiles.clone(),
            bodies: self.bodies.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.profiles = snapshot.profiles;
            self.bodies = snapshot.bodies;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

const fn compute_slip_grip_floor_bps(profile: &SurfaceFrictionProfile) -> u32 {
    if profile.static_mu_bps == 0 {
        return 0;
    }
    if profile.dynamic_mu_bps >= profile.static_mu_bps {
        return DEGENERATE_SLIP_GRIP_FLOOR_BPS;
    }
    let scaled = (profile.dynamic_mu_bps as u128) * (FRICTION_BPS_SCALE as u128)
        / (profile.static_mu_bps as u128);
    if scaled >= FRICTION_BPS_SCALE as u128 {
        FRICTION_BPS_SCALE - 1
    } else {
        scaled as u32
    }
}

const fn effective_friction_mu_bps(
    profile: &SurfaceFrictionProfile,
    regime: FrictionRegime,
    grip_factor_bps: u32,
) -> u32 {
    match regime {
        FrictionRegime::StaticHold => profile.static_mu_bps,
        FrictionRegime::DynamicSlip => profile.dynamic_mu_bps,
        FrictionRegime::RecoveringGrip => {
            let grip = if grip_factor_bps > FRICTION_BPS_SCALE {
                FRICTION_BPS_SCALE
            } else {
                grip_factor_bps
            };
            if profile.static_mu_bps >= profile.dynamic_mu_bps {
                let span = (profile.static_mu_bps - profile.dynamic_mu_bps) as u128;
                let bonus = (span * (grip as u128)) / (FRICTION_BPS_SCALE as u128);
                profile.dynamic_mu_bps.saturating_add(bonus as u32)
            } else {
                profile.dynamic_mu_bps
            }
        }
    }
}

const fn compute_grip_recovery_delta(rate_bps_per_sec: u32, dt_us: u32) -> u32 {
    let delta = ((rate_bps_per_sec as u128) * (dt_us as u128)) / (MICROSECONDS_PER_SECOND as u128);
    if delta > FRICTION_BPS_SCALE as u128 {
        FRICTION_BPS_SCALE
    } else {
        delta as u32
    }
}

fn apply_friction_deceleration(
    vel: [i64; 2],
    speed: u128,
    applied_decel_mm_s2: u32,
    dt_us: u32,
) -> ([i64; 2], u128, bool) {
    if speed == 0 {
        return ([0, 0], 0, true);
    }
    let delta_v = u128::from(applied_decel_mm_s2).saturating_mul(u128::from(dt_us))
        / u128::from(MICROSECONDS_PER_SECOND);
    if delta_v == 0 {
        return (vel, speed, false);
    }
    if delta_v >= speed {
        return ([0, 0], 0, true);
    }
    let next_speed = speed - delta_v;
    let next_vx = clamp_i128_to_i64(scale_signed_ratio(i128::from(vel[0]), next_speed, speed));
    let next_vy = clamp_i128_to_i64(scale_signed_ratio(i128::from(vel[1]), next_speed, speed));
    let stopped = next_vx == 0 && next_vy == 0;
    let actual_next_speed = if stopped {
        0
    } else {
        vec2_length_u128([next_vx, next_vy])
    };
    ([next_vx, next_vy], actual_next_speed, stopped)
}

#[must_use]
pub fn vec2_length_u128(v: [i64; 2]) -> u128 {
    let ax = u128::from(v[0].unsigned_abs());
    let ay = u128::from(v[1].unsigned_abs());
    let sq = ax.saturating_mul(ax).saturating_add(ay.saturating_mul(ay));
    isqrt_u128(sq)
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
    fn isqrt_and_vec2_length_cover_zero_pythagorean_and_extremes() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(25_000_000), 5_000);
        assert_eq!(isqrt_u128(u128::MAX), u128::from(u64::MAX));

        assert_eq!(vec2_length_u128([0, 0]), 0);
        assert_eq!(vec2_length_u128([3_000, 4_000]), 5_000);
        assert_eq!(vec2_length_u128([-3_000, -4_000]), 5_000);
        assert!(vec2_length_u128([i64::MAX, i64::MIN]) > 0);
    }

    #[test]
    fn slip_grip_floor_handles_normal_zero_and_degenerate_profiles() {
        let ice = SurfaceFrictionProfile {
            material_id: SurfaceMaterialId(1),
            static_mu_bps: 2_000,
            dynamic_mu_bps: 500,
            slip_entry_speed_mm_s: 300,
            grip_recovery_speed_mm_s: 100,
            grip_recovery_rate_bps_per_sec: 2_000,
        };
        assert_eq!(compute_slip_grip_floor_bps(&ice), 2_500);

        let frictionless = SurfaceFrictionProfile {
            static_mu_bps: 0,
            dynamic_mu_bps: 0,
            ..ice
        };
        assert_eq!(compute_slip_grip_floor_bps(&frictionless), 0);

        let inverted = SurfaceFrictionProfile {
            static_mu_bps: 4_000,
            dynamic_mu_bps: 5_000,
            ..ice
        };
        assert_eq!(
            compute_slip_grip_floor_bps(&inverted),
            DEGENERATE_SLIP_GRIP_FLOOR_BPS
        );
    }

    #[test]
    fn deceleration_never_reverses_velocity_direction() {
        let (next, speed, stopped) = apply_friction_deceleration([120, -90], 150, 10_000, 100_000);
        assert_eq!(next, [0, 0]);
        assert_eq!(speed, 0);
        assert!(stopped);

        let (partial, partial_speed, partial_stopped) =
            apply_friction_deceleration([-600, 800], 1_000, 2_000, 100_000);
        assert!(!partial_stopped);
        assert!(partial[0] <= 0 && partial[0] > -600);
        assert!(partial[1] >= 0 && partial[1] < 800);
        assert_eq!(partial_speed, 800);
    }
}
