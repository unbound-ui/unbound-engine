use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const MOTION_WARP_HASH_DOMAIN: &[u8] = b"unbound.animation.motion_warp_target_aligner.v1";
pub const MOTION_WARP_BPS_SCALE: u32 = 10_000;
pub const MOTION_WARP_HALF_TURN_MDEG: i32 = 180_000;
pub const MOTION_WARP_FULL_TURN_MDEG: i32 = 360_000;
pub const DEFAULT_FALLBACK_BASE_STEP_MM: u64 = 1_000;
pub const MAX_FALLBACK_STEP_DISPLACEMENT_MM: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpWindowSpec {
    pub window_id: u32,
    pub start_ms: u32,
    pub end_ms: u32,
    pub min_scale_bps: u32,
    pub max_scale_bps: u32,
    pub max_yaw_rate_mdeg_per_sec: u32,
    pub warp_translation: bool,
    pub warp_rotation: bool,
}

impl WarpWindowSpec {
    #[must_use]
    pub const fn normalized(self) -> Self {
        let (min_scale_bps, max_scale_bps) = if self.min_scale_bps > self.max_scale_bps {
            (self.max_scale_bps, self.min_scale_bps)
        } else {
            (self.min_scale_bps, self.max_scale_bps)
        };
        Self {
            window_id: self.window_id,
            start_ms: self.start_ms,
            end_ms: self.end_ms,
            min_scale_bps,
            max_scale_bps,
            max_yaw_rate_mdeg_per_sec: self.max_yaw_rate_mdeg_per_sec,
            warp_translation: self.warp_translation,
            warp_rotation: self.warp_rotation,
        }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.start_ms < self.end_ms
    }

    #[must_use]
    pub const fn contains_time(&self, clip_time_ms: u32) -> bool {
        self.is_valid() && clip_time_ms >= self.start_ms && clip_time_ms < self.end_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpTargetAnchor {
    pub position_mm: [i64; 3],
    pub yaw_mdeg: i32,
    pub stop_offset_mm: u32,
}

impl WarpTargetAnchor {
    #[must_use]
    pub const fn normalized(self) -> Self {
        Self {
            position_mm: self.position_mm,
            yaw_mdeg: normalize_yaw_mdeg(self.yaw_mdeg as i64),
            stop_offset_mm: self.stop_offset_mm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpStepInput {
    pub actor_id: u64,
    pub clip_time_ms: u32,
    pub delta_ms: u32,
    pub current_pos_mm: [i64; 3],
    pub current_yaw_mdeg: i32,
    pub raw_root_delta_mm: [i64; 3],
    pub raw_root_yaw_mdeg: i32,
    pub remaining_authored_delta_mm: [i64; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpStepOutput {
    pub warped_delta_mm: [i64; 3],
    pub warped_yaw_mdeg: i32,
    pub applied_scale_bps: u32,
    pub in_window: bool,
    pub clamped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpActorState {
    pub window: WarpWindowSpec,
    pub target: WarpTargetAnchor,
    pub accumulated_translation_error_mm: [i64; 3],
    pub accumulated_yaw_error_mdeg: i64,
    pub last_applied_scale_bps: u32,
    pub evaluated_steps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotionWarpSnapshot {
    actors: BTreeMap<u64, WarpActorState>,
    total_evaluated_steps: u64,
}

impl MotionWarpSnapshot {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(&self.actors, self.total_evaluated_steps)
    }
}

#[must_use]
pub const fn normalize_yaw_mdeg(angle_mdeg: i64) -> i32 {
    let full = MOTION_WARP_FULL_TURN_MDEG as i128;
    let half = MOTION_WARP_HALF_TURN_MDEG as i128;
    let mut rem = (angle_mdeg as i128) % full;
    if rem > half {
        rem -= full;
    } else if rem < -half {
        rem += full;
    }
    rem as i32
}

#[must_use]
pub const fn shortest_yaw_delta_mdeg(from_mdeg: i32, to_mdeg: i32) -> i32 {
    let diff = (to_mdeg as i64) - (from_mdeg as i64);
    normalize_yaw_mdeg(diff)
}

#[must_use]
const fn isqrt_u128(mut n: u128) -> u128 {
    let mut bit = 1_u128 << 126;
    while bit > n {
        bit >>= 2;
    }
    let mut res = 0_u128;
    while bit != 0 {
        if n >= res + bit {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

#[must_use]
const fn vec3_norm_i64(v: [i64; 3]) -> u128 {
    let x = (v[0] as i128).unsigned_abs();
    let y = (v[1] as i128).unsigned_abs();
    let z = (v[2] as i128).unsigned_abs();
    let sum_sq = x
        .saturating_mul(x)
        .saturating_add(y.saturating_mul(y))
        .saturating_add(z.saturating_mul(z));
    isqrt_u128(sum_sq)
}

#[must_use]
const fn vec3_norm_i128(v: [i128; 3]) -> u128 {
    let x = v[0].unsigned_abs();
    let y = v[1].unsigned_abs();
    let z = v[2].unsigned_abs();
    let sum_sq = x
        .saturating_mul(x)
        .saturating_add(y.saturating_mul(y))
        .saturating_add(z.saturating_mul(z));
    isqrt_u128(sum_sq)
}

#[must_use]
const fn mul_div_u128(value: u128, num: u128, den: u128) -> u128 {
    if den == 0 || value == 0 || num == 0 {
        return 0;
    }
    if let Some(prod) = value.checked_mul(num) {
        return prod / den;
    }
    let mut v = value;
    let mut n = num;
    let mut d = den;
    while v.checked_mul(n).is_none() {
        if d > 1 {
            if v >= n {
                v >>= 1;
            } else {
                n >>= 1;
            }
            d >>= 1;
        } else {
            return u128::MAX;
        }
    }
    match v.checked_mul(n) {
        Some(prod) => prod / d,
        None => u128::MAX,
    }
}

#[must_use]
const fn mul_div_signed_i128(value: i128, num: u128, den: u128) -> i128 {
    if den == 0 || value == 0 || num == 0 {
        return 0;
    }
    let mag = mul_div_u128(value.unsigned_abs(), num, den);
    if value < 0 {
        if mag >= (i128::MAX as u128) {
            i128::MIN
        } else {
            -(mag as i128)
        }
    } else if mag >= (i128::MAX as u128) {
        i128::MAX
    } else {
        mag as i128
    }
}

#[must_use]
const fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > (i64::MAX as i128) {
        i64::MAX
    } else if value < (i64::MIN as i128) {
        i64::MIN
    } else {
        value as i64
    }
}

#[must_use]
const fn scale_vec3_i64_by_bps(vec: [i64; 3], scale_bps: u32) -> [i64; 3] {
    let bps = scale_bps as u128;
    let den = MOTION_WARP_BPS_SCALE as u128;
    [
        clamp_i128_to_i64(mul_div_signed_i128(vec[0] as i128, bps, den)),
        clamp_i128_to_i64(mul_div_signed_i128(vec[1] as i128, bps, den)),
        clamp_i128_to_i64(mul_div_signed_i128(vec[2] as i128, bps, den)),
    ]
}

#[must_use]
const fn scale_vec3_i128_to_i64(vec: [i128; 3], num: u128, den: u128) -> [i64; 3] {
    [
        clamp_i128_to_i64(mul_div_signed_i128(vec[0], num, den)),
        clamp_i128_to_i64(mul_div_signed_i128(vec[1], num, den)),
        clamp_i128_to_i64(mul_div_signed_i128(vec[2], num, den)),
    ]
}

#[must_use]
const fn effective_desired_remaining_mm(
    current_pos_mm: [i64; 3],
    target: WarpTargetAnchor,
) -> [i128; 3] {
    let to_target = [
        (target.position_mm[0] as i128) - (current_pos_mm[0] as i128),
        (target.position_mm[1] as i128) - (current_pos_mm[1] as i128),
        (target.position_mm[2] as i128) - (current_pos_mm[2] as i128),
    ];
    let stop = target.stop_offset_mm as u128;
    if stop == 0 {
        return to_target;
    }
    let dist = vec3_norm_i128(to_target);
    if dist <= stop || dist == 0 {
        return [0, 0, 0];
    }
    let desired_dist = dist - stop;
    [
        mul_div_signed_i128(to_target[0], desired_dist, dist),
        mul_div_signed_i128(to_target[1], desired_dist, dist),
        mul_div_signed_i128(to_target[2], desired_dist, dist),
    ]
}

fn evaluate_translation_step(
    window: WarpWindowSpec,
    target: WarpTargetAnchor,
    input: &WarpStepInput,
    step_ms: u128,
    remaining_window_ms: u128,
) -> ([i64; 3], u32, bool) {
    if !window.warp_translation {
        return (input.raw_root_delta_mm, MOTION_WARP_BPS_SCALE, false);
    }

    let min_bps = window.min_scale_bps;
    let max_bps = window.max_scale_bps;
    let desired_rem = effective_desired_remaining_mm(input.current_pos_mm, target);
    let desired_rem_len = vec3_norm_i128(desired_rem);
    let authored_rem_len = vec3_norm_i64(input.remaining_authored_delta_mm);

    if authored_rem_len > 0 {
        let ideal_scale_bps = mul_div_u128(
            desired_rem_len,
            MOTION_WARP_BPS_SCALE as u128,
            authored_rem_len,
        );
        let (applied_scale_bps, clamped) = if ideal_scale_bps < (min_bps as u128) {
            (min_bps, true)
        } else if ideal_scale_bps > (max_bps as u128) {
            (max_bps, true)
        } else {
            (ideal_scale_bps as u32, false)
        };

        let raw_len = vec3_norm_i64(input.raw_root_delta_mm);
        if raw_len == 0 || applied_scale_bps == 0 {
            return ([0, 0, 0], applied_scale_bps, clamped);
        }

        let warped_step_len = mul_div_u128(
            raw_len,
            applied_scale_bps as u128,
            MOTION_WARP_BPS_SCALE as u128,
        );

        let warped_delta_mm = if desired_rem_len > 0 {
            scale_vec3_i128_to_i64(desired_rem, warped_step_len, desired_rem_len)
        } else {
            scale_vec3_i64_by_bps(input.raw_root_delta_mm, applied_scale_bps)
        };

        return (warped_delta_mm, applied_scale_bps, clamped);
    }

    let linear_step = [
        mul_div_signed_i128(desired_rem[0], step_ms, remaining_window_ms),
        mul_div_signed_i128(desired_rem[1], step_ms, remaining_window_ms),
        mul_div_signed_i128(desired_rem[2], step_ms, remaining_window_ms),
    ];
    let linear_step_len = vec3_norm_i128(linear_step);

    let scaled_cap = mul_div_u128(
        DEFAULT_FALLBACK_BASE_STEP_MM as u128,
        max_bps as u128,
        MOTION_WARP_BPS_SCALE as u128,
    );
    let step_cap = scaled_cap.min(MAX_FALLBACK_STEP_DISPLACEMENT_MM as u128);

    if step_cap == 0 {
        return ([0, 0, 0], 0, linear_step_len > 0);
    }

    if linear_step_len > step_cap {
        let clamped_delta = scale_vec3_i128_to_i64(linear_step, step_cap, linear_step_len);
        (clamped_delta, max_bps, true)
    } else {
        let delta = [
            clamp_i128_to_i64(linear_step[0]),
            clamp_i128_to_i64(linear_step[1]),
            clamp_i128_to_i64(linear_step[2]),
        ];
        let applied = MOTION_WARP_BPS_SCALE.clamp(min_bps, max_bps);
        (delta, applied, false)
    }
}

fn evaluate_rotation_step(
    window: WarpWindowSpec,
    target: WarpTargetAnchor,
    input: &WarpStepInput,
    step_ms: u128,
    remaining_window_ms: u128,
) -> (i32, bool) {
    if !window.warp_rotation {
        return (input.raw_root_yaw_mdeg, false);
    }

    let desired_rem_yaw = shortest_yaw_delta_mdeg(input.current_yaw_mdeg, target.yaw_mdeg);
    let ideal_yaw_step = mul_div_signed_i128(desired_rem_yaw as i128, step_ms, remaining_window_ms);

    let max_yaw_step = mul_div_u128(
        window.max_yaw_rate_mdeg_per_sec as u128,
        input.delta_ms as u128,
        1_000,
    )
    .min(MOTION_WARP_HALF_TURN_MDEG as u128);

    if ideal_yaw_step.unsigned_abs() > max_yaw_step {
        let limited = max_yaw_step as i32;
        let signed = if ideal_yaw_step >= 0 {
            limited
        } else {
            -limited
        };
        (signed, true)
    } else {
        (ideal_yaw_step as i32, false)
    }
}

fn compute_state_hash(
    actors: &BTreeMap<u64, WarpActorState>,
    total_evaluated_steps: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOTION_WARP_HASH_DOMAIN);
    hasher.write_u64(total_evaluated_steps);
    hasher.write_u64(actors.len() as u64);
    for (&actor_id, state) in actors {
        hasher.write_u64(actor_id);
        hasher.write_u32(state.window.window_id);
        hasher.write_u32(state.window.start_ms);
        hasher.write_u32(state.window.end_ms);
        hasher.write_u32(state.window.min_scale_bps);
        hasher.write_u32(state.window.max_scale_bps);
        hasher.write_u32(state.window.max_yaw_rate_mdeg_per_sec);
        hasher.write_u32(u32::from(state.window.warp_translation));
        hasher.write_u32(u32::from(state.window.warp_rotation));
        hasher.write_u64(state.target.position_mm[0] as u64);
        hasher.write_u64(state.target.position_mm[1] as u64);
        hasher.write_u64(state.target.position_mm[2] as u64);
        hasher.write_i32(state.target.yaw_mdeg);
        hasher.write_u32(state.target.stop_offset_mm);
        hasher.write_u64(state.accumulated_translation_error_mm[0] as u64);
        hasher.write_u64(state.accumulated_translation_error_mm[1] as u64);
        hasher.write_u64(state.accumulated_translation_error_mm[2] as u64);
        hasher.write_u64(state.accumulated_yaw_error_mdeg as u64);
        hasher.write_u32(state.last_applied_scale_bps);
        hasher.write_u64(state.evaluated_steps);
    }
    hasher.finalize()
}

#[derive(Debug, Clone)]
pub struct MotionWarpTargetAligner {
    actors: BTreeMap<u64, WarpActorState>,
    total_evaluated_steps: u64,
    pie_snapshot: Option<MotionWarpSnapshot>,
}

impl MotionWarpTargetAligner {
    #[must_use]
    pub fn new() -> Self {
        Self {
            actors: BTreeMap::new(),
            total_evaluated_steps: 0,
            pie_snapshot: None,
        }
    }

    pub fn begin_warp(&mut self, actor_id: u64, window: WarpWindowSpec, target: WarpTargetAnchor) {
        let state = WarpActorState {
            window: window.normalized(),
            target: target.normalized(),
            accumulated_translation_error_mm: [0, 0, 0],
            accumulated_yaw_error_mdeg: 0,
            last_applied_scale_bps: MOTION_WARP_BPS_SCALE,
            evaluated_steps: 0,
        };
        self.actors.insert(actor_id, state);
    }

    pub fn update_target(&mut self, actor_id: u64, target: WarpTargetAnchor) -> bool {
        if let Some(state) = self.actors.get_mut(&actor_id) {
            state.target = target.normalized();
            true
        } else {
            false
        }
    }

    pub fn cancel_warp(&mut self, actor_id: u64) -> bool {
        self.actors.remove(&actor_id).is_some()
    }

    #[must_use]
    pub fn active_actor_count(&self) -> usize {
        self.actors.len()
    }

    #[must_use]
    pub fn actor_state(&self, actor_id: u64) -> Option<WarpActorState> {
        self.actors.get(&actor_id).copied()
    }

    #[must_use]
    pub fn evaluate_step(&mut self, input: &WarpStepInput) -> WarpStepOutput {
        let passthrough = WarpStepOutput {
            warped_delta_mm: input.raw_root_delta_mm,
            warped_yaw_mdeg: input.raw_root_yaw_mdeg,
            applied_scale_bps: MOTION_WARP_BPS_SCALE,
            in_window: false,
            clamped: false,
        };

        if input.delta_ms == 0 {
            return passthrough;
        }

        let Some(state) = self.actors.get_mut(&input.actor_id) else {
            return passthrough;
        };

        let window = state.window;
        if !window.contains_time(input.clip_time_ms) {
            return passthrough;
        }

        let remaining_window_ms = (window.end_ms - input.clip_time_ms) as u128;
        let step_ms = (input.delta_ms as u128).min(remaining_window_ms);
        let target = state.target;

        let (warped_delta_mm, applied_scale_bps, translation_clamped) =
            evaluate_translation_step(window, target, input, step_ms, remaining_window_ms);
        let (warped_yaw_mdeg, rotation_clamped) =
            evaluate_rotation_step(window, target, input, step_ms, remaining_window_ms);

        for axis in 0..3 {
            let delta_diff = warped_delta_mm[axis].saturating_sub(input.raw_root_delta_mm[axis]);
            state.accumulated_translation_error_mm[axis] =
                state.accumulated_translation_error_mm[axis].saturating_add(delta_diff);
        }
        let yaw_diff =
            i64::from(warped_yaw_mdeg).saturating_sub(i64::from(input.raw_root_yaw_mdeg));
        state.accumulated_yaw_error_mdeg =
            state.accumulated_yaw_error_mdeg.saturating_add(yaw_diff);
        state.last_applied_scale_bps = applied_scale_bps;
        state.evaluated_steps = state.evaluated_steps.saturating_add(1);
        self.total_evaluated_steps = self.total_evaluated_steps.saturating_add(1);

        WarpStepOutput {
            warped_delta_mm,
            warped_yaw_mdeg,
            applied_scale_bps,
            in_window: true,
            clamped: translation_clamped || rotation_clamped,
        }
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> MotionWarpSnapshot {
        MotionWarpSnapshot {
            actors: self.actors.clone(),
            total_evaluated_steps: self.total_evaluated_steps,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &MotionWarpSnapshot) {
        self.actors = snapshot.actors.clone();
        self.total_evaluated_steps = snapshot.total_evaluated_steps;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(&self.actors, self.total_evaluated_steps)
    }

    pub fn reset_for_pie(&mut self) {
        self.actors.clear();
        self.total_evaluated_steps = 0;
    }
}

impl Default for MotionWarpTargetAligner {
    fn default() -> Self {
        Self::new()
    }
}

impl PieParticipant for MotionWarpTargetAligner {
    fn participant_name(&self) -> &'static str {
        "motion_warp_target_aligner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MOTION_WARP_BPS_SCALE, MOTION_WARP_HALF_TURN_MDEG, MotionWarpTargetAligner, WarpStepInput,
        WarpTargetAnchor, WarpWindowSpec, isqrt_u128, mul_div_u128, normalize_yaw_mdeg,
        shortest_yaw_delta_mdeg,
    };

    #[test]
    fn normalize_yaw_and_shortest_arc_handle_wraparound() {
        assert_eq!(normalize_yaw_mdeg(0), 0);
        assert_eq!(normalize_yaw_mdeg(180_000), MOTION_WARP_HALF_TURN_MDEG);
        assert_eq!(normalize_yaw_mdeg(-180_000), -MOTION_WARP_HALF_TURN_MDEG);
        assert_eq!(normalize_yaw_mdeg(190_000), -170_000);
        assert_eq!(normalize_yaw_mdeg(-190_000), 170_000);
        assert_eq!(normalize_yaw_mdeg(540_000), 180_000);
        assert_eq!(shortest_yaw_delta_mdeg(170_000, -170_000), 20_000);
        assert_eq!(shortest_yaw_delta_mdeg(-170_000, 170_000), -20_000);
    }

    #[test]
    fn inverted_scale_bounds_auto_normalize_without_panic() {
        let window = WarpWindowSpec {
            window_id: 1,
            start_ms: 100,
            end_ms: 500,
            min_scale_bps: 25_000,
            max_scale_bps: 5_000,
            max_yaw_rate_mdeg_per_sec: 180_000,
            warp_translation: true,
            warp_rotation: true,
        };
        let norm = window.normalized();
        assert_eq!(norm.min_scale_bps, 5_000);
        assert_eq!(norm.max_scale_bps, 25_000);
    }

    #[test]
    fn integer_math_helpers_avoid_overflow_at_extremes() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(1_000_000), 1_000);
        assert_eq!(isqrt_u128(u128::MAX), u64::MAX as u128);
        assert_eq!(mul_div_u128(u128::MAX, 10_000, 10_000), u128::MAX);
        assert_eq!(mul_div_u128(123, 456, 0), 0);
    }

    #[test]
    fn passthrough_applies_outside_window_or_zero_delta_or_unregistered() {
        let mut aligner = MotionWarpTargetAligner::new();
        let raw_input = WarpStepInput {
            actor_id: 42,
            clip_time_ms: 150,
            delta_ms: 50,
            current_pos_mm: [0, 0, 0],
            current_yaw_mdeg: 0,
            raw_root_delta_mm: [10, 20, 30],
            raw_root_yaw_mdeg: 1_500,
            remaining_authored_delta_mm: [100, 0, 0],
        };

        let out_unregistered = aligner.evaluate_step(&raw_input);
        assert!(!out_unregistered.in_window);
        assert!(!out_unregistered.clamped);
        assert_eq!(out_unregistered.warped_delta_mm, [10, 20, 30]);
        assert_eq!(out_unregistered.warped_yaw_mdeg, 1_500);
        assert_eq!(out_unregistered.applied_scale_bps, MOTION_WARP_BPS_SCALE);

        aligner.begin_warp(
            42,
            WarpWindowSpec {
                window_id: 7,
                start_ms: 200,
                end_ms: 200,
                min_scale_bps: 5_000,
                max_scale_bps: 20_000,
                max_yaw_rate_mdeg_per_sec: 180_000,
                warp_translation: true,
                warp_rotation: true,
            },
            WarpTargetAnchor {
                position_mm: [1_000, 0, 0],
                yaw_mdeg: 90_000,
                stop_offset_mm: 0,
            },
        );
        let out_invalid_window = aligner.evaluate_step(&WarpStepInput {
            clip_time_ms: 200,
            ..raw_input
        });
        assert!(!out_invalid_window.in_window);
        assert_eq!(out_invalid_window.warped_delta_mm, [10, 20, 30]);

        aligner.begin_warp(
            42,
            WarpWindowSpec {
                window_id: 8,
                start_ms: 100,
                end_ms: 400,
                min_scale_bps: 5_000,
                max_scale_bps: 20_000,
                max_yaw_rate_mdeg_per_sec: 180_000,
                warp_translation: true,
                warp_rotation: true,
            },
            WarpTargetAnchor {
                position_mm: [1_000, 0, 0],
                yaw_mdeg: 90_000,
                stop_offset_mm: 0,
            },
        );
        let out_zero_dt = aligner.evaluate_step(&WarpStepInput {
            delta_ms: 0,
            ..raw_input
        });
        assert!(!out_zero_dt.in_window);
        assert_eq!(out_zero_dt.warped_delta_mm, [10, 20, 30]);
    }
}
