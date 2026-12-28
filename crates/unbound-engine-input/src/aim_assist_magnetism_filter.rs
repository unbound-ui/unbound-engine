use std::cmp::Ordering;
use std::collections::BTreeMap;

use unbound_engine_core::Blake3Hasher;

pub const AIM_ASSIST_MAGNETISM_FILTER_HASH_DOMAIN: &str =
    "unbound.input.aim_assist_magnetism_filter.v1";

pub const AIM_ASSIST_STICK_MIN: i32 = -10_000;
pub const AIM_ASSIST_STICK_MAX: i32 = 10_000;
pub const AIM_ASSIST_BPS_SCALE: u16 = 10_000;
pub const AIM_ASSIST_MAGNETISM_TIME_BASE_MS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AimAssistConfig {
    pub slowdown_outer_mdeg: u32,
    pub slowdown_inner_mdeg: u32,
    pub min_sensitivity_bps: u16,
    pub magnetism_strength_bps: u16,
    pub require_stick_engagement: bool,
    pub engagement_threshold: u16,
    pub switch_hysteresis_mdeg: u32,
    pub lock_grace_ms: u32,
}

impl AimAssistConfig {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.slowdown_outer_mdeg);
        hasher.write_u32(self.slowdown_inner_mdeg);
        hasher.write_u32(u32::from(self.min_sensitivity_bps));
        hasher.write_u32(u32::from(self.magnetism_strength_bps));
        hasher.write_bool(self.require_stick_engagement);
        hasher.write_u32(u32::from(self.engagement_threshold));
        hasher.write_u32(self.switch_hysteresis_mdeg);
        hasher.write_u32(self.lock_grace_ms);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AimTargetCandidate {
    pub target_id: u64,
    pub offset_yaw_mdeg: i32,
    pub offset_pitch_mdeg: i32,
    pub angular_radius_mdeg: u32,
    pub distance_mm: u64,
    pub priority_weight: u16,
}

impl AimTargetCandidate {
    #[must_use]
    pub const fn new(
        target_id: u64,
        offset_yaw_mdeg: i32,
        offset_pitch_mdeg: i32,
        angular_radius_mdeg: u32,
        distance_mm: u64,
        priority_weight: u16,
    ) -> Self {
        Self {
            target_id,
            offset_yaw_mdeg,
            offset_pitch_mdeg,
            angular_radius_mdeg,
            distance_mm,
            priority_weight,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AimAssistOutput {
    pub filtered_stick_x: i32,
    pub filtered_stick_y: i32,
    pub magnetism_delta_yaw_mdeg: i32,
    pub magnetism_delta_pitch_mdeg: i32,
    pub sensitivity_scale_bps: u16,
    pub locked_target_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlayerLockState {
    target_id: u64,
    grace_remaining_ms: u32,
}

impl PlayerLockState {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.target_id);
        hasher.write_u32(self.grace_remaining_ms);
    }
}

#[derive(Debug, Clone, Copy)]
struct EvaluatedCandidate {
    candidate: AimTargetCandidate,
    center_dist_sq: u128,
    surface_dist_mdeg: u128,
    adjusted_dist_mdeg: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AimAssistMagnetismFilter {
    default_config: AimAssistConfig,
    player_configs: BTreeMap<u8, AimAssistConfig>,
    player_locks: BTreeMap<u8, PlayerLockState>,
}

impl AimAssistMagnetismFilter {
    #[must_use]
    pub fn new(config: AimAssistConfig) -> Self {
        Self {
            default_config: config,
            player_configs: BTreeMap::new(),
            player_locks: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn default_config(&self) -> AimAssistConfig {
        self.default_config
    }

    #[must_use]
    pub fn player_config(&self, player_id: u8) -> AimAssistConfig {
        self.player_configs
            .get(&player_id)
            .copied()
            .unwrap_or(self.default_config)
    }

    pub fn set_player_config(&mut self, player_id: u8, config: AimAssistConfig) {
        if config == self.default_config {
            self.player_configs.remove(&player_id);
        } else {
            self.player_configs.insert(player_id, config);
        }
    }

    pub fn clear_player_config(&mut self, player_id: u8) -> Option<AimAssistConfig> {
        self.player_configs.remove(&player_id)
    }

    pub fn clear_player_lock(&mut self, player_id: u8) -> bool {
        self.player_locks.remove(&player_id).is_some()
    }

    #[must_use]
    pub fn locked_target(&self, player_id: u8) -> Option<u64> {
        self.player_locks.get(&player_id).map(|lock| lock.target_id)
    }

    #[must_use]
    pub fn lock_grace_remaining_ms(&self, player_id: u8) -> u32 {
        self.player_locks
            .get(&player_id)
            .map_or(0, |lock| lock.grace_remaining_ms)
    }

    pub fn filter_step(
        &mut self,
        player_id: u8,
        stick_x: i32,
        stick_y: i32,
        candidates: &[AimTargetCandidate],
        delta_ms: u32,
    ) -> AimAssistOutput {
        let config = self.player_config(player_id);
        let clamped_x = stick_x.clamp(AIM_ASSIST_STICK_MIN, AIM_ASSIST_STICK_MAX);
        let clamped_y = stick_y.clamp(AIM_ASSIST_STICK_MIN, AIM_ASSIST_STICK_MAX);

        if config.slowdown_outer_mdeg == 0 {
            self.player_locks.remove(&player_id);
            return AimAssistOutput {
                filtered_stick_x: clamped_x,
                filtered_stick_y: clamped_y,
                magnetism_delta_yaw_mdeg: 0,
                magnetism_delta_pitch_mdeg: 0,
                sensitivity_scale_bps: AIM_ASSIST_BPS_SCALE,
                locked_target_id: None,
            };
        }

        let current_lock = self.player_locks.get(&player_id).copied();
        let locked_id = current_lock.map(|lock| lock.target_id);

        let locked_eligible = locked_id.is_some_and(|id| {
            candidates.iter().any(|candidate| {
                candidate.target_id == id
                    && evaluate_candidate(*candidate, config.slowdown_outer_mdeg, 0).is_some()
            })
        });

        let selected = if let Some(lock) = current_lock {
            if locked_eligible {
                let best = select_best_candidate(
                    candidates,
                    config.slowdown_outer_mdeg,
                    Some(lock.target_id),
                    config.switch_hysteresis_mdeg,
                );
                if let Some(winner) = best {
                    self.player_locks.insert(
                        player_id,
                        PlayerLockState {
                            target_id: winner.candidate.target_id,
                            grace_remaining_ms: config.lock_grace_ms,
                        },
                    );
                }
                best
            } else {
                let remaining = lock.grace_remaining_ms.saturating_sub(delta_ms);
                if remaining > 0 {
                    self.player_locks.insert(
                        player_id,
                        PlayerLockState {
                            target_id: lock.target_id,
                            grace_remaining_ms: remaining,
                        },
                    );
                    return AimAssistOutput {
                        filtered_stick_x: clamped_x,
                        filtered_stick_y: clamped_y,
                        magnetism_delta_yaw_mdeg: 0,
                        magnetism_delta_pitch_mdeg: 0,
                        sensitivity_scale_bps: AIM_ASSIST_BPS_SCALE,
                        locked_target_id: Some(lock.target_id),
                    };
                }

                self.player_locks.remove(&player_id);
                let best = select_best_candidate(candidates, config.slowdown_outer_mdeg, None, 0);
                if let Some(winner) = best {
                    self.player_locks.insert(
                        player_id,
                        PlayerLockState {
                            target_id: winner.candidate.target_id,
                            grace_remaining_ms: config.lock_grace_ms,
                        },
                    );
                }
                best
            }
        } else {
            let best = select_best_candidate(candidates, config.slowdown_outer_mdeg, None, 0);
            if let Some(winner) = best {
                self.player_locks.insert(
                    player_id,
                    PlayerLockState {
                        target_id: winner.candidate.target_id,
                        grace_remaining_ms: config.lock_grace_ms,
                    },
                );
            }
            best
        };

        let Some(active) = selected else {
            return AimAssistOutput {
                filtered_stick_x: clamped_x,
                filtered_stick_y: clamped_y,
                magnetism_delta_yaw_mdeg: 0,
                magnetism_delta_pitch_mdeg: 0,
                sensitivity_scale_bps: AIM_ASSIST_BPS_SCALE,
                locked_target_id: None,
            };
        };

        let sensitivity_scale_bps = compute_sensitivity_scale_bps(config, active.surface_dist_mdeg);
        let filtered_stick_x = scale_stick_axis(clamped_x, sensitivity_scale_bps);
        let filtered_stick_y = scale_stick_axis(clamped_y, sensitivity_scale_bps);

        let engaged = is_stick_engaged(config, clamped_x, clamped_y);
        let (magnetism_delta_yaw_mdeg, magnetism_delta_pitch_mdeg) = if engaged {
            compute_magnetism_delta(config, active, delta_ms)
        } else {
            (0, 0)
        };

        AimAssistOutput {
            filtered_stick_x,
            filtered_stick_y,
            magnetism_delta_yaw_mdeg,
            magnetism_delta_pitch_mdeg,
            sensitivity_scale_bps,
            locked_target_id: Some(active.candidate.target_id),
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(AIM_ASSIST_MAGNETISM_FILTER_HASH_DOMAIN);
        self.default_config.write_blake3(hasher);

        hasher.write_u64(self.player_configs.len() as u64);
        for (&player_id, &config) in &self.player_configs {
            hasher.write_u32(u32::from(player_id));
            config.write_blake3(hasher);
        }

        hasher.write_u64(self.player_locks.len() as u64);
        for (&player_id, &lock) in &self.player_locks {
            hasher.write_u32(u32::from(player_id));
            lock.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.player_locks.clear();
    }
}

fn evaluate_candidate(
    candidate: AimTargetCandidate,
    slowdown_outer_mdeg: u32,
    hysteresis_penalty_mdeg: u32,
) -> Option<EvaluatedCandidate> {
    let yaw = i128::from(candidate.offset_yaw_mdeg);
    let pitch = i128::from(candidate.offset_pitch_mdeg);
    let center_dist_sq = yaw
        .saturating_mul(yaw)
        .saturating_add(pitch.saturating_mul(pitch))
        .unsigned_abs();
    let center_dist_mdeg = center_dist_sq.isqrt();
    let surface_dist_mdeg =
        center_dist_mdeg.saturating_sub(u128::from(candidate.angular_radius_mdeg));

    if surface_dist_mdeg > u128::from(slowdown_outer_mdeg) {
        return None;
    }

    let adjusted_dist_mdeg = surface_dist_mdeg.saturating_add(u128::from(hysteresis_penalty_mdeg));

    Some(EvaluatedCandidate {
        candidate,
        center_dist_sq,
        surface_dist_mdeg,
        adjusted_dist_mdeg,
    })
}

fn compare_evaluated_candidates(a: &EvaluatedCandidate, b: &EvaluatedCandidate) -> Ordering {
    let weight_a = u128::from(a.candidate.priority_weight.max(1));
    let weight_b = u128::from(b.candidate.priority_weight.max(1));

    let lhs = a.adjusted_dist_mdeg.saturating_mul(weight_b);
    let rhs = b.adjusted_dist_mdeg.saturating_mul(weight_a);

    lhs.cmp(&rhs)
        .then_with(|| {
            b.candidate
                .priority_weight
                .cmp(&a.candidate.priority_weight)
        })
        .then_with(|| a.center_dist_sq.cmp(&b.center_dist_sq))
        .then_with(|| a.candidate.distance_mm.cmp(&b.candidate.distance_mm))
        .then_with(|| a.candidate.target_id.cmp(&b.candidate.target_id))
        .then_with(|| {
            a.candidate
                .offset_yaw_mdeg
                .cmp(&b.candidate.offset_yaw_mdeg)
        })
        .then_with(|| {
            a.candidate
                .offset_pitch_mdeg
                .cmp(&b.candidate.offset_pitch_mdeg)
        })
        .then_with(|| {
            a.candidate
                .angular_radius_mdeg
                .cmp(&b.candidate.angular_radius_mdeg)
        })
}

fn select_best_candidate(
    candidates: &[AimTargetCandidate],
    slowdown_outer_mdeg: u32,
    locked_target_id: Option<u64>,
    switch_hysteresis_mdeg: u32,
) -> Option<EvaluatedCandidate> {
    let mut best: Option<EvaluatedCandidate> = None;

    for &candidate in candidates {
        let penalty = match locked_target_id {
            Some(locked_id) if locked_id != candidate.target_id => switch_hysteresis_mdeg,
            _ => 0,
        };
        let Some(evaluated) = evaluate_candidate(candidate, slowdown_outer_mdeg, penalty) else {
            continue;
        };
        match best {
            Some(ref current_best) => {
                if compare_evaluated_candidates(&evaluated, current_best) == Ordering::Less {
                    best = Some(evaluated);
                }
            }
            None => {
                best = Some(evaluated);
            }
        }
    }

    best
}

fn compute_sensitivity_scale_bps(config: AimAssistConfig, surface_dist_mdeg: u128) -> u16 {
    let min_bps = config.min_sensitivity_bps.min(AIM_ASSIST_BPS_SCALE);
    let outer = u128::from(config.slowdown_outer_mdeg);
    if outer == 0 {
        return AIM_ASSIST_BPS_SCALE;
    }

    let inner = u128::from(config.slowdown_inner_mdeg.min(config.slowdown_outer_mdeg));
    if surface_dist_mdeg <= inner {
        return min_bps;
    }
    if surface_dist_mdeg >= outer {
        return AIM_ASSIST_BPS_SCALE;
    }

    let span = outer.saturating_sub(inner);
    let progress = surface_dist_mdeg.saturating_sub(inner);
    let bps_range = u128::from(AIM_ASSIST_BPS_SCALE.saturating_sub(min_bps));
    let Some(delta_bps) = progress.saturating_mul(bps_range).checked_div(span) else {
        return min_bps;
    };
    let raw_scale = u128::from(min_bps).saturating_add(delta_bps);
    let clamped = raw_scale.clamp(u128::from(min_bps), u128::from(AIM_ASSIST_BPS_SCALE));
    u16::try_from(clamped).unwrap_or(AIM_ASSIST_BPS_SCALE)
}

fn scale_stick_axis(axis: i32, sensitivity_scale_bps: u16) -> i32 {
    let scaled = i128::from(axis).saturating_mul(i128::from(sensitivity_scale_bps))
        / i128::from(AIM_ASSIST_BPS_SCALE);
    let clamped = scaled.clamp(
        i128::from(AIM_ASSIST_STICK_MIN),
        i128::from(AIM_ASSIST_STICK_MAX),
    );
    i32::try_from(clamped).unwrap_or(0)
}

fn is_stick_engaged(config: AimAssistConfig, clamped_x: i32, clamped_y: i32) -> bool {
    if !config.require_stick_engagement {
        return true;
    }

    let sx = i128::from(clamped_x);
    let sy = i128::from(clamped_y);
    let mag_sq = sx
        .saturating_mul(sx)
        .saturating_add(sy.saturating_mul(sy))
        .unsigned_abs();
    let threshold = u128::from(config.engagement_threshold);
    let threshold_sq = threshold.saturating_mul(threshold);

    mag_sq > 0 && mag_sq >= threshold_sq
}

fn compute_magnetism_delta(
    config: AimAssistConfig,
    active: EvaluatedCandidate,
    delta_ms: u32,
) -> (i32, i32) {
    if delta_ms == 0 || config.magnetism_strength_bps == 0 || config.slowdown_outer_mdeg == 0 {
        return (0, 0);
    }

    let bps_scale = u128::from(AIM_ASSIST_BPS_SCALE);
    let strength_bps = u128::from(config.magnetism_strength_bps.min(AIM_ASSIST_BPS_SCALE));
    let outer = u128::from(config.slowdown_outer_mdeg);
    let inner = u128::from(config.slowdown_inner_mdeg.min(config.slowdown_outer_mdeg));

    let falloff_bps = if active.surface_dist_mdeg <= inner {
        bps_scale
    } else if active.surface_dist_mdeg >= outer {
        0
    } else {
        let span = outer.saturating_sub(inner);
        outer
            .saturating_sub(active.surface_dist_mdeg)
            .saturating_mul(bps_scale)
            .checked_div(span)
            .unwrap_or(bps_scale)
    };

    if falloff_bps == 0 {
        return (0, 0);
    }

    let time_factor_bps = u128::from(delta_ms)
        .saturating_mul(bps_scale)
        .checked_div(u128::from(AIM_ASSIST_MAGNETISM_TIME_BASE_MS))
        .unwrap_or(0)
        .min(bps_scale);

    let effective_pull_bps = strength_bps
        .saturating_mul(falloff_bps)
        .saturating_mul(time_factor_bps)
        / bps_scale.saturating_mul(bps_scale);

    if effective_pull_bps == 0 {
        return (0, 0);
    }

    let pull_i128 = i128::try_from(effective_pull_bps).unwrap_or(0);
    let scale_i128 = i128::from(AIM_ASSIST_BPS_SCALE);

    let delta_yaw =
        i128::from(active.candidate.offset_yaw_mdeg).saturating_mul(pull_i128) / scale_i128;
    let delta_pitch =
        i128::from(active.candidate.offset_pitch_mdeg).saturating_mul(pull_i128) / scale_i128;

    let yaw_out =
        i32::try_from(delta_yaw.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or(0);
    let pitch_out =
        i32::try_from(delta_pitch.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or(0);

    (yaw_out, pitch_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_config() -> AimAssistConfig {
        AimAssistConfig {
            slowdown_outer_mdeg: 6_000,
            slowdown_inner_mdeg: 2_000,
            min_sensitivity_bps: 4_000,
            magnetism_strength_bps: 5_000,
            require_stick_engagement: true,
            engagement_threshold: 1_000,
            switch_hysteresis_mdeg: 800,
            lock_grace_ms: 120,
        }
    }

    #[test]
    fn slowdown_interpolates_linearly_between_inner_and_outer_cone() {
        let cfg = standard_config();
        assert_eq!(compute_sensitivity_scale_bps(cfg, 0), 4_000);
        assert_eq!(compute_sensitivity_scale_bps(cfg, 2_000), 4_000);
        assert_eq!(compute_sensitivity_scale_bps(cfg, 4_000), 7_000);
        assert_eq!(compute_sensitivity_scale_bps(cfg, 6_000), 10_000);
        assert_eq!(compute_sensitivity_scale_bps(cfg, 9_000), 10_000);
    }

    #[test]
    fn stick_engagement_gate_blocks_stationary_magnetism() {
        let mut filter = AimAssistMagnetismFilter::new(standard_config());
        let target = AimTargetCandidate::new(42, 1_500, -1_000, 200, 10_000, 100);

        let idle_out = filter.filter_step(0, 0, 0, &[target], 16);
        assert_eq!(idle_out.locked_target_id, Some(42));
        assert_eq!(idle_out.magnetism_delta_yaw_mdeg, 0);
        assert_eq!(idle_out.magnetism_delta_pitch_mdeg, 0);

        let below_threshold = filter.filter_step(0, 600, 700, &[target], 16);
        assert_eq!(below_threshold.magnetism_delta_yaw_mdeg, 0);
        assert_eq!(below_threshold.magnetism_delta_pitch_mdeg, 0);

        let engaged = filter.filter_step(0, 1_200, 0, &[target], 16);
        assert!(engaged.magnetism_delta_yaw_mdeg > 0);
        assert!(engaged.magnetism_delta_pitch_mdeg < 0);
    }

    #[test]
    fn degenerate_configs_and_extreme_values_never_panic() {
        let mut zero_outer = AimAssistMagnetismFilter::new(AimAssistConfig {
            slowdown_outer_mdeg: 0,
            slowdown_inner_mdeg: 500,
            min_sensitivity_bps: 4_000,
            magnetism_strength_bps: 10_000,
            require_stick_engagement: false,
            engagement_threshold: 0,
            switch_hysteresis_mdeg: 500,
            lock_grace_ms: 100,
        });
        let extreme = AimTargetCandidate::new(u64::MAX, i32::MIN, i32::MAX, u32::MAX, u64::MAX, 0);
        let out_zero = zero_outer.filter_step(0, i32::MAX, i32::MIN, &[extreme], 0);
        assert_eq!(out_zero.filtered_stick_x, AIM_ASSIST_STICK_MAX);
        assert_eq!(out_zero.filtered_stick_y, AIM_ASSIST_STICK_MIN);
        assert_eq!(out_zero.sensitivity_scale_bps, AIM_ASSIST_BPS_SCALE);
        assert_eq!(out_zero.locked_target_id, None);

        let mut inverted = AimAssistMagnetismFilter::new(AimAssistConfig {
            slowdown_outer_mdeg: 2_000,
            slowdown_inner_mdeg: 5_000,
            min_sensitivity_bps: 15_000,
            magnetism_strength_bps: 20_000,
            require_stick_engagement: false,
            engagement_threshold: 0,
            switch_hysteresis_mdeg: u32::MAX,
            lock_grace_ms: u32::MAX,
        });
        let out_inv = inverted.filter_step(1, 5_000, -5_000, &[extreme], u32::MAX);
        assert_eq!(out_inv.sensitivity_scale_bps, AIM_ASSIST_BPS_SCALE);
        assert!(out_inv.filtered_stick_x >= AIM_ASSIST_STICK_MIN);
        assert!(out_inv.filtered_stick_x <= AIM_ASSIST_STICK_MAX);
    }

    #[test]
    fn reset_for_pie_restores_initial_state_hash() {
        let cfg = standard_config();
        let baseline = AimAssistMagnetismFilter::new(cfg);
        let mut active = AimAssistMagnetismFilter::new(cfg);
        let target = AimTargetCandidate::new(7, 1_000, 500, 100, 5_000, 100);

        let _ = active.filter_step(0, 3_000, 0, &[target], 16);
        assert_ne!(active.state_hash(), baseline.state_hash());

        active.reset_for_pie();
        assert_eq!(active.locked_target(0), None);
        assert_eq!(active.state_hash(), baseline.state_hash());
    }
}
