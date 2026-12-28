use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`ProceduralRecoilSpringSolver::state_hash`].
pub const PROCEDURAL_RECOIL_HASH_DOMAIN: &[u8] =
    b"unbound.animation.procedural_recoil_spring_solver.v1";

/// Fixed-point permille denominator (`1_000 == 1.0x`).
pub const RECOIL_PERMILLE_SCALE: u32 = 1_000;

/// Maximum deterministic integration substep in milliseconds (`<= 16ms`).
pub const MAX_RECOIL_SUBSTEP_MS: u32 = 16;

const MILLIS_PER_SEC: i128 = 1_000;
const PERMILLE_TIMES_MILLIS: i128 = 1_000_000;
const STABILITY_UNIT_NUMERATOR: i128 = 1_000_000_000;

/// Stable identifier for a registered weapon/camera recoil rig.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoilRigId(pub u64);

/// 6-DOF deterministic procedural recoil pose offset (micrometers & millidegrees).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoilPoseOffset {
    pub kick_back_um: i64,
    pub kick_up_um: i64,
    pub kick_side_um: i64,
    pub pitch_mdeg: i64,
    pub yaw_mdeg: i64,
    pub roll_mdeg: i64,
}

impl RecoilPoseOffset {
    #[must_use]
    const fn from_axes(axes: [i64; 6]) -> Self {
        Self {
            kick_back_um: axes[0],
            kick_up_um: axes[1],
            kick_side_um: axes[2],
            pitch_mdeg: axes[3],
            yaw_mdeg: axes[4],
            roll_mdeg: axes[5],
        }
    }
}

/// Pure-integer spring-damper parameters for a recoil rig.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoilSpringProfile {
    /// Spring stiffness in permille of `1 / s^2` (e.g. `45_000` == `45.0 s^-2`).
    pub stiffness_permille: u32,
    /// Viscous damping coefficient in permille of `1 / s` (e.g. `12_000` == `12.0 s^-1`).
    pub damping_permille: u32,
    /// Symmetric hard clamp for linear kick axes in micrometers (`>= 0`).
    pub max_linear_um: i64,
    /// Symmetric hard clamp for angular kick axes in millidegrees (`>= 0`).
    pub max_angle_mdeg: i64,
    /// Deadband threshold for snapping offset & velocity to exact zero (`>= 0`).
    pub settle_epsilon: i64,
    /// First-shot impulse multiplier in permille (`1_000 == 1.0x`, `1_500 == 1.5x`).
    pub first_shot_scale_permille: u32,
}

impl Default for RecoilSpringProfile {
    fn default() -> Self {
        Self {
            stiffness_permille: 45_000,
            damping_permille: 12_000,
            max_linear_um: 50_000,
            max_angle_mdeg: 15_000,
            settle_epsilon: 10,
            first_shot_scale_permille: 1_500,
        }
    }
}

/// 6-DOF velocity impulse injected on a shot, swing, or impact event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoilImpulse {
    /// Linear velocity delta `[kick_back, kick_up, kick_side]` in `um / s`.
    pub linear_vel_um_s: [i64; 3],
    /// Angular velocity delta `[pitch, yaw, roll]` in `mdeg / s`.
    pub angular_vel_mdeg_s: [i64; 3],
}

/// Error returned by [`ProceduralRecoilSpringSolver`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoilError {
    /// Profile contains negative `max_linear_um`, `max_angle_mdeg`, or `settle_epsilon`.
    InvalidLimits,
    /// Rig ID is already registered in the solver.
    RigAlreadyRegistered(RecoilRigId),
    /// Rig ID was not found in the solver.
    RigNotFound(RecoilRigId),
}

impl fmt::Display for RecoilError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => {
                write!(
                    f,
                    "recoil profile limits and settle_epsilon must be non-negative"
                )
            }
            Self::RigAlreadyRegistered(rig_id) => {
                write!(f, "recoil rig {} is already registered", rig_id.0)
            }
            Self::RigNotFound(rig_id) => {
                write!(f, "recoil rig {} is not registered", rig_id.0)
            }
        }
    }
}

impl std::error::Error for RecoilError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoilRigState {
    profile: RecoilSpringProfile,
    /// `[kick_back_um, kick_up_um, kick_side_um, pitch_mdeg, yaw_mdeg, roll_mdeg]`
    offset: [i64; 6],
    /// `[v_back_um_s, v_up_um_s, v_side_um_s, v_pitch_mdeg_s, v_yaw_mdeg_s, v_roll_mdeg_s]`
    velocity: [i64; 6],
    burst_count: u64,
    settled: bool,
}

impl RecoilRigState {
    fn new(profile: RecoilSpringProfile) -> Self {
        Self {
            profile,
            offset: [0; 6],
            velocity: [0; 6],
            burst_count: 0,
            settled: true,
        }
    }

    #[must_use]
    const fn pose_offset(&self) -> RecoilPoseOffset {
        RecoilPoseOffset::from_axes(self.offset)
    }

    #[must_use]
    fn is_within_settle_band(&self) -> bool {
        let eps = self.profile.settle_epsilon.unsigned_abs();
        for idx in 0..6 {
            if self.offset[idx].unsigned_abs() > eps || self.velocity[idx].unsigned_abs() > eps {
                return false;
            }
        }
        true
    }

    fn snap_settled(&mut self) {
        self.offset = [0; 6];
        self.velocity = [0; 6];
        self.burst_count = 0;
        self.settled = true;
    }

    #[must_use]
    const fn axis_limit(&self, axis: usize) -> i64 {
        if axis < 3 {
            self.profile.max_linear_um
        } else {
            self.profile.max_angle_mdeg
        }
    }
}

/// Deterministic fixed-point 6-DOF procedural weapon recoil spring-damper solver.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProceduralRecoilSpringSolver {
    rigs: BTreeMap<RecoilRigId, RecoilRigState>,
    pie_snapshot: Option<BTreeMap<RecoilRigId, RecoilRigState>>,
}

impl ProceduralRecoilSpringSolver {
    /// Creates an empty deterministic recoil solver.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rigs: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Registers a recoil rig with the given spring profile.
    pub fn register_rig(
        &mut self,
        rig_id: RecoilRigId,
        profile: RecoilSpringProfile,
    ) -> Result<(), RecoilError> {
        if profile.max_linear_um < 0 || profile.max_angle_mdeg < 0 || profile.settle_epsilon < 0 {
            return Err(RecoilError::InvalidLimits);
        }
        if self.rigs.contains_key(&rig_id) {
            return Err(RecoilError::RigAlreadyRegistered(rig_id));
        }
        self.rigs.insert(rig_id, RecoilRigState::new(profile));
        Ok(())
    }

    /// Unregisters a recoil rig, returning `true` if it existed.
    pub fn unregister_rig(&mut self, rig_id: RecoilRigId) -> bool {
        self.rigs.remove(&rig_id).is_some()
    }

    /// Injects a 6-DOF recoil velocity impulse onto a registered rig.
    ///
    /// When the rig is currently settled (`is_settled == true`), the impulse is scaled by
    /// `profile.first_shot_scale_permille / 1_000` in `i128` with saturating arithmetic.
    pub fn apply_impulse(
        &mut self,
        rig_id: RecoilRigId,
        impulse: RecoilImpulse,
    ) -> Result<(), RecoilError> {
        let Some(rig) = self.rigs.get_mut(&rig_id) else {
            return Err(RecoilError::RigNotFound(rig_id));
        };

        let raw_vel = [
            impulse.linear_vel_um_s[0],
            impulse.linear_vel_um_s[1],
            impulse.linear_vel_um_s[2],
            impulse.angular_vel_mdeg_s[0],
            impulse.angular_vel_mdeg_s[1],
            impulse.angular_vel_mdeg_s[2],
        ];

        let scale_permille = if rig.settled {
            i128::from(rig.profile.first_shot_scale_permille)
        } else {
            i128::from(RECOIL_PERMILLE_SCALE)
        };

        for (idx, &delta) in raw_vel.iter().enumerate() {
            let scaled = scale_permille_i64(delta, scale_permille);
            rig.velocity[idx] = rig.velocity[idx].saturating_add(scaled);
        }

        rig.burst_count = rig.burst_count.saturating_add(1);
        if rig.is_within_settle_band() {
            rig.snap_settled();
        } else {
            rig.settled = false;
        }
        Ok(())
    }

    /// Advances all registered rigs deterministically in ascending [`RecoilRigId`] order.
    ///
    /// Large `dt_ms` values are split into fixed substeps of at most [`MAX_RECOIL_SUBSTEP_MS`]
    /// (`16ms`) using `i128` Symplectic Euler integration with saturating arithmetic.
    pub fn step_all(&mut self, dt_ms: u32) -> BTreeMap<RecoilRigId, RecoilPoseOffset> {
        let mut offsets = BTreeMap::new();
        for (&rig_id, rig) in &mut self.rigs {
            if dt_ms > 0 && !rig.settled {
                let mut remaining = dt_ms;
                while remaining > 0 {
                    let sub_dt = remaining.min(MAX_RECOIL_SUBSTEP_MS);
                    step_rig_substep(rig, sub_dt);
                    if rig.settled {
                        break;
                    }
                    remaining -= sub_dt;
                }
            }
            offsets.insert(rig_id, rig.pose_offset());
        }
        offsets
    }

    /// Returns the current 6-DOF offset of a registered rig.
    #[must_use]
    pub fn current_offset(&self, rig_id: RecoilRigId) -> Option<RecoilPoseOffset> {
        self.rigs.get(&rig_id).map(RecoilRigState::pose_offset)
    }

    /// Returns whether a registered rig has settled to exact zero.
    #[must_use]
    pub fn is_settled(&self, rig_id: RecoilRigId) -> Option<bool> {
        self.rigs.get(&rig_id).map(|rig| rig.settled)
    }

    /// Computes a domain-separated BLAKE3 hash over all registered rigs in ascending ID order.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PROCEDURAL_RECOIL_HASH_DOMAIN);
        hasher.write_u64(self.rigs.len() as u64);
        for (&rig_id, rig) in &self.rigs {
            hasher.write_u64(rig_id.0);
            hasher.write_u32(rig.profile.stiffness_permille);
            hasher.write_u32(rig.profile.damping_permille);
            hasher.write_i64(rig.profile.max_linear_um);
            hasher.write_i64(rig.profile.max_angle_mdeg);
            hasher.write_i64(rig.profile.settle_epsilon);
            hasher.write_u32(rig.profile.first_shot_scale_permille);
            for &axis_offset in &rig.offset {
                hasher.write_i64(axis_offset);
            }
            for &axis_velocity in &rig.velocity {
                hasher.write_i64(axis_velocity);
            }
            hasher.write_u64(rig.burst_count);
            hasher.write_bool(rig.settled);
        }
        hasher.finalize()
    }

    /// Clears all registered rigs and transient solver state for PIE reset.
    pub fn reset_for_pie(&mut self) {
        self.rigs.clear();
    }
}

impl PieParticipant for ProceduralRecoilSpringSolver {
    fn participant_name(&self) -> &'static str {
        "procedural_recoil_spring_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.rigs.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.rigs = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i128::from(i64::MAX) {
        i64::MAX
    } else if value < i128::from(i64::MIN) {
        i64::MIN
    } else {
        value as i64
    }
}

#[inline]
fn scale_permille_i64(value: i64, scale_permille: i128) -> i64 {
    let prod = i128::from(value).saturating_mul(scale_permille);
    clamp_i128_to_i64(prod / i128::from(RECOIL_PERMILLE_SCALE))
}

#[inline]
fn div_away_from_zero(num: i128, den: i128) -> i128 {
    debug_assert!(den > 0);
    if num == 0 {
        0
    } else if num > 0 {
        num.saturating_add(den - 1) / den
    } else {
        num.saturating_sub(den - 1) / den
    }
}

fn step_rig_substep(rig: &mut RecoilRigState, sub_dt_ms: u32) {
    let dt = i128::from(sub_dt_ms);
    let dt_sq = dt.saturating_mul(dt);

    // Cap effective stiffness so k * dt^2 <= 1, preventing Symplectic Euler divergence
    // under extreme stiffness values while leaving physical recoil springs untouched.
    let max_stable_stiffness = STABILITY_UNIT_NUMERATOR / dt_sq;
    let k_eff = i128::from(rig.profile.stiffness_permille).min(max_stable_stiffness);

    // Cap effective damping so c * dt <= 1, preventing velocity sign-flip instability.
    let c_dt_ppm = i128::from(rig.profile.damping_permille)
        .saturating_mul(dt)
        .min(PERMILLE_TIMES_MILLIS);

    for axis in 0..6 {
        let limit = i128::from(rig.axis_limit(axis));
        let x = i128::from(rig.offset[axis]);
        let v = i128::from(rig.velocity[axis]);

        // Symplectic Euler velocity update in i128:
        // dv_spring = -k * x * dt
        let spring_num = k_eff.saturating_mul(x).saturating_mul(dt);
        let dv_spring = -div_away_from_zero(spring_num, PERMILLE_TIMES_MILLIS);

        // dv_damp = -c * v * dt (clamped to never overshoot zero velocity)
        let damp_num = c_dt_ppm.saturating_mul(v);
        let raw_dv_damp = -div_away_from_zero(damp_num, PERMILLE_TIMES_MILLIS);
        let dv_damp = if v > 0 {
            raw_dv_damp.clamp(-v, 0)
        } else if v < 0 {
            raw_dv_damp.clamp(0, -v)
        } else {
            0
        };

        let mut v_next = v.saturating_add(dv_spring).saturating_add(dv_damp);

        // Symplectic Euler position update using updated velocity:
        // dx = v_next * dt
        let dx = div_away_from_zero(v_next.saturating_mul(dt), MILLIS_PER_SEC);
        let mut x_next = x.saturating_add(dx);

        // Symmetric hard clamp with inelastic stop on boundary hit.
        if x_next > limit {
            x_next = limit;
            if v_next > 0 {
                v_next = 0;
            }
        } else if x_next < -limit {
            x_next = -limit;
            if v_next < 0 {
                v_next = 0;
            }
        }

        rig.offset[axis] = clamp_i128_to_i64(x_next);
        rig.velocity[axis] = clamp_i128_to_i64(v_next);
    }

    if rig.is_within_settle_band() {
        rig.snap_settled();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ProceduralRecoilSpringSolver, RecoilError, RecoilImpulse, RecoilPoseOffset, RecoilRigId,
        RecoilSpringProfile,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn register_rejects_negative_limits_and_duplicates() {
        let mut solver = ProceduralRecoilSpringSolver::new();
        let rig = RecoilRigId(1);

        let bad_linear = RecoilSpringProfile {
            max_linear_um: -1,
            ..RecoilSpringProfile::default()
        };
        assert_eq!(
            solver.register_rig(rig, bad_linear),
            Err(RecoilError::InvalidLimits)
        );

        let bad_angle = RecoilSpringProfile {
            max_angle_mdeg: -5,
            ..RecoilSpringProfile::default()
        };
        assert_eq!(
            solver.register_rig(rig, bad_angle),
            Err(RecoilError::InvalidLimits)
        );

        let bad_eps = RecoilSpringProfile {
            settle_epsilon: -1,
            ..RecoilSpringProfile::default()
        };
        assert_eq!(
            solver.register_rig(rig, bad_eps),
            Err(RecoilError::InvalidLimits)
        );

        assert!(
            solver
                .register_rig(rig, RecoilSpringProfile::default())
                .is_ok()
        );
        assert_eq!(
            solver.register_rig(rig, RecoilSpringProfile::default()),
            Err(RecoilError::RigAlreadyRegistered(rig))
        );
        assert!(solver.unregister_rig(rig));
        assert!(!solver.unregister_rig(rig));
    }

    #[test]
    fn apply_impulse_scales_first_shot_and_converges_to_exact_zero() {
        let mut solver = ProceduralRecoilSpringSolver::new();
        let rig = RecoilRigId(42);
        let profile = RecoilSpringProfile {
            stiffness_permille: 60_000,
            damping_permille: 14_000,
            max_linear_um: 50_000,
            max_angle_mdeg: 15_000,
            settle_epsilon: 10,
            first_shot_scale_permille: 2_000,
        };
        solver.register_rig(rig, profile).unwrap();
        assert_eq!(solver.is_settled(rig), Some(true));

        solver
            .apply_impulse(
                rig,
                RecoilImpulse {
                    linear_vel_um_s: [100_000, 50_000, -20_000],
                    angular_vel_mdeg_s: [40_000, 10_000, -5_000],
                },
            )
            .unwrap();
        assert_eq!(solver.is_settled(rig), Some(false));

        let first_step = solver.step_all(16);
        let offset = first_step[&rig];
        assert!(offset.kick_back_um > 0);
        assert!(offset.pitch_mdeg > 0);

        for _ in 0..200 {
            solver.step_all(16);
        }
        assert_eq!(solver.is_settled(rig), Some(true));
        assert_eq!(
            solver.current_offset(rig),
            Some(RecoilPoseOffset::default())
        );
    }

    #[test]
    fn extreme_stiffness_damping_and_dt_never_overflow_or_diverge() {
        let mut solver = ProceduralRecoilSpringSolver::new();
        let rig = RecoilRigId(9);
        let profile = RecoilSpringProfile {
            stiffness_permille: u32::MAX,
            damping_permille: u32::MAX,
            max_linear_um: 1_000,
            max_angle_mdeg: 500,
            settle_epsilon: 1,
            first_shot_scale_permille: u32::MAX,
        };
        solver.register_rig(rig, profile).unwrap();
        solver
            .apply_impulse(
                rig,
                RecoilImpulse {
                    linear_vel_um_s: [i64::MAX, i64::MIN, i64::MAX / 2],
                    angular_vel_mdeg_s: [i64::MIN, i64::MAX, -1_000_000],
                },
            )
            .unwrap();

        let offsets = solver.step_all(5_000);
        let pose = offsets[&rig];
        assert!(pose.kick_back_um.abs() <= 1_000);
        assert!(pose.kick_up_um.abs() <= 1_000);
        assert!(pose.kick_side_um.abs() <= 1_000);
        assert!(pose.pitch_mdeg.abs() <= 500);
        assert!(pose.yaw_mdeg.abs() <= 500);
        assert!(pose.roll_mdeg.abs() <= 500);
    }

    #[test]
    fn pie_participant_roundtrip_and_reset_have_zero_residue() {
        let mut solver = ProceduralRecoilSpringSolver::new();
        let rig = RecoilRigId(7);
        solver
            .register_rig(rig, RecoilSpringProfile::default())
            .unwrap();
        let before = PieParticipant::state_hash(&solver);

        solver.capture_pie_snapshot();
        solver
            .apply_impulse(
                rig,
                RecoilImpulse {
                    linear_vel_um_s: [80_000, 40_000, 0],
                    angular_vel_mdeg_s: [30_000, 0, 0],
                },
            )
            .unwrap();
        solver.step_all(16);
        assert_ne!(PieParticipant::state_hash(&solver), before);

        solver.reset_pie_state();
        assert_eq!(solver.current_offset(rig), None);
        assert_eq!(
            solver.state_hash(),
            ProceduralRecoilSpringSolver::new().state_hash()
        );

        solver.restore_pie_snapshot();
        assert_eq!(solver.participant_name(), "procedural_recoil_spring_solver");
        assert_eq!(PieParticipant::state_hash(&solver), before);
    }
}
