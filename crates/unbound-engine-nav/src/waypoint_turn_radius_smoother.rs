use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.waypoint_turn_radius_smoother.v1";
const BPS_SCALE: i128 = 10_000;
const BPS_SCALE_U128: u128 = 10_000;
const COLLINEAR_FORWARD_COS_BPS: i128 = 9_999;
const HAIRPIN_REVERSAL_COS_BPS: i128 = -9_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NavPointMm {
    pub x_mm: i64,
    pub z_mm: i64,
}

impl NavPointMm {
    #[must_use]
    pub const fn new(x_mm: i64, z_mm: i64) -> Self {
        Self { x_mm, z_mm }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnSmootherConfig {
    pub min_turn_radius_mm: u32,
    pub max_corner_subdivisions: u8,
    pub corridor_clearance_mm: u32,
    pub min_segment_len_mm: u32,
    pub max_output_points: usize,
}

impl Default for TurnSmootherConfig {
    fn default() -> Self {
        Self {
            min_turn_radius_mm: 500,
            max_corner_subdivisions: 4,
            corridor_clearance_mm: 300,
            min_segment_len_mm: 50,
            max_output_points: 256,
        }
    }
}

impl TurnSmootherConfig {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.min_turn_radius_mm.to_le_bytes());
        hasher.update(&[self.max_corner_subdivisions]);
        hasher.update(&self.corridor_clearance_mm.to_le_bytes());
        hasher.update(&self.min_segment_len_mm.to_le_bytes());
        hasher.update(&(self.max_output_points as u64).to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CornerSmoothMode {
    DirectKeep,
    QuadraticBevel,
    FallbackOriginal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmoothedPathResult {
    pub points: Vec<NavPointMm>,
    pub smoothed_corners: u32,
    pub fallback_corners: u32,
    pub total_length_mm: u64,
}

impl SmoothedPathResult {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.smoothed_corners.to_le_bytes());
        hasher.update(&self.fallback_corners.to_le_bytes());
        hasher.update(&self.total_length_mm.to_le_bytes());
        hasher.update(&(self.points.len() as u64).to_le_bytes());
        for point in &self.points {
            hasher.update(&point.x_mm.to_le_bytes());
            hasher.update(&point.z_mm.to_le_bytes());
        }
    }
}

#[derive(Debug, Clone)]
struct CornerEvaluation {
    mode: CornerSmoothMode,
    samples: Vec<NavPointMm>,
}

#[derive(Debug, Clone)]
struct WaypointTurnRadiusSmootherPieSnapshot {
    results: BTreeMap<NavAgentId, SmoothedPathResult>,
}

#[derive(Debug, Clone)]
pub struct WaypointTurnRadiusSmoother {
    config: TurnSmootherConfig,
    results: BTreeMap<NavAgentId, SmoothedPathResult>,
    pie_snapshot: Option<Box<WaypointTurnRadiusSmootherPieSnapshot>>,
}

impl Default for WaypointTurnRadiusSmoother {
    fn default() -> Self {
        Self::new(TurnSmootherConfig::default())
    }
}

impl WaypointTurnRadiusSmoother {
    #[must_use]
    pub fn new(config: TurnSmootherConfig) -> Self {
        Self {
            config,
            results: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> TurnSmootherConfig {
        self.config
    }

    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.results.len()
    }

    #[must_use]
    pub fn last_result(&self, agent_id: NavAgentId) -> Option<&SmoothedPathResult> {
        self.results.get(&agent_id)
    }

    pub fn remove_agent(&mut self, agent_id: NavAgentId) -> bool {
        self.results.remove(&agent_id).is_some()
    }

    #[must_use]
    pub fn classify_corner(
        &self,
        prev: NavPointMm,
        curr: NavPointMm,
        next: NavPointMm,
    ) -> CornerSmoothMode {
        evaluate_corner(&self.config, prev, curr, next).mode
    }

    pub fn smooth_path(
        &mut self,
        agent_id: NavAgentId,
        raw_points: &[NavPointMm],
    ) -> SmoothedPathResult {
        let result = compute_smoothed_path(&self.config, raw_points);
        self.results.insert(agent_id, result.clone());
        result
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        self.config.update_hash(&mut hasher);
        hasher.update(&(self.results.len() as u64).to_le_bytes());
        for (&agent_id, result) in &self.results {
            hasher.update(&agent_id.0.to_le_bytes());
            result.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.results.clear();
    }
}

impl PieParticipant for WaypointTurnRadiusSmoother {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::waypoint_turn_radius_smoother"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(WaypointTurnRadiusSmootherPieSnapshot {
            results: self.results.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.results = snapshot.results;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn compute_smoothed_path(
    config: &TurnSmootherConfig,
    raw_points: &[NavPointMm],
) -> SmoothedPathResult {
    let clean = deduplicate_consecutive(raw_points);
    if clean.is_empty() {
        return SmoothedPathResult {
            points: Vec::new(),
            smoothed_corners: 0,
            fallback_corners: 0,
            total_length_mm: 0,
        };
    }

    if clean.len() < 3 {
        let total_length_mm = compute_total_length_mm(&clean);
        return SmoothedPathResult {
            points: clean,
            smoothed_corners: 0,
            fallback_corners: 0,
            total_length_mm,
        };
    }

    let first = clean[0];
    let last = clean[clean.len() - 1];

    let mut out = Vec::with_capacity(clean.len().saturating_mul(2));
    out.push(first);

    let mut smoothed_corners: u32 = 0;
    let mut fallback_corners: u32 = 0;

    for idx in 1..(clean.len() - 1) {
        let eval = evaluate_corner(config, clean[idx - 1], clean[idx], clean[idx + 1]);
        match eval.mode {
            CornerSmoothMode::DirectKeep => {
                push_if_distinct(&mut out, clean[idx]);
            }
            CornerSmoothMode::FallbackOriginal => {
                fallback_corners = fallback_corners.saturating_add(1);
                push_if_distinct(&mut out, clean[idx]);
            }
            CornerSmoothMode::QuadraticBevel => {
                smoothed_corners = smoothed_corners.saturating_add(1);
                for sample in eval.samples {
                    push_if_distinct(&mut out, sample);
                }
            }
        }
    }

    push_if_distinct(&mut out, last);
    if out.len() >= 2 {
        out[0] = first;
        if let Some(tail) = out.last_mut() {
            *tail = last;
        }
    }

    let cap = config.max_output_points.max(2);
    if out.len() > cap {
        out = downsample_preserving_endpoints(&out, cap);
    }

    let total_length_mm = compute_total_length_mm(&out);
    SmoothedPathResult {
        points: out,
        smoothed_corners,
        fallback_corners,
        total_length_mm,
    }
}

fn evaluate_corner(
    config: &TurnSmootherConfig,
    prev: NavPointMm,
    curr: NavPointMm,
    next: NavPointMm,
) -> CornerEvaluation {
    if config.min_turn_radius_mm == 0 || config.max_corner_subdivisions == 0 {
        return CornerEvaluation {
            mode: CornerSmoothMode::DirectKeep,
            samples: vec![curr],
        };
    }

    let in_dx = i128::from(curr.x_mm) - i128::from(prev.x_mm);
    let in_dz = i128::from(curr.z_mm) - i128::from(prev.z_mm);
    let out_dx = i128::from(next.x_mm) - i128::from(curr.x_mm);
    let out_dz = i128::from(next.z_mm) - i128::from(curr.z_mm);

    let len_in = hypot_u128(in_dx, in_dz);
    let len_out = hypot_u128(out_dx, out_dz);

    if len_in == 0 || len_out == 0 {
        return CornerEvaluation {
            mode: CornerSmoothMode::DirectKeep,
            samples: vec![curr],
        };
    }

    let cos_bps = compute_cos_bps(in_dx, in_dz, len_in, out_dx, out_dz, len_out);
    if cos_bps >= COLLINEAR_FORWARD_COS_BPS {
        return CornerEvaluation {
            mode: CornerSmoothMode::DirectKeep,
            samples: vec![curr],
        };
    }

    if cos_bps <= HAIRPIN_REVERSAL_COS_BPS {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    let min_seg = u128::from(config.min_segment_len_mm);
    if len_in < min_seg || len_out < min_seg {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    let clearance = u128::from(config.corridor_clearance_mm);
    if clearance == 0 {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    let num = (BPS_SCALE - cos_bps).unsigned_abs();
    let den = (BPS_SCALE + cos_bps).unsigned_abs().max(1);
    let ratio_sq = num
        .saturating_mul(BPS_SCALE_U128)
        .saturating_mul(BPS_SCALE_U128)
        / den;
    let tan_half_bps = isqrt_u128(ratio_sq);
    let desired_setback =
        u128::from(config.min_turn_radius_mm).saturating_mul(tan_half_bps) / BPS_SCALE_U128;

    let max_seg_setback = (len_in / 2).min(len_out / 2);
    let mut setback = desired_setback.min(max_seg_setback);
    if setback == 0 {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    let min_viable_setback = (min_seg / 2).max(1);

    let (mut p0, mut p2) =
        compute_bevel_anchors(curr, in_dx, in_dz, len_in, out_dx, out_dz, len_out, setback);
    let mut mid_dev = bezier_midpoint_deviation_mm(p0, curr, p2);

    if mid_dev > clearance {
        let shrunk = setback.saturating_mul(clearance) / mid_dev.max(1);
        if shrunk < min_viable_setback {
            return CornerEvaluation {
                mode: CornerSmoothMode::FallbackOriginal,
                samples: vec![curr],
            };
        }
        setback = shrunk;
        let anchors =
            compute_bevel_anchors(curr, in_dx, in_dz, len_in, out_dx, out_dz, len_out, setback);
        p0 = anchors.0;
        p2 = anchors.1;
        mid_dev = bezier_midpoint_deviation_mm(p0, curr, p2);

        while mid_dev > clearance && setback > min_viable_setback {
            setback -= 1;
            let anchors =
                compute_bevel_anchors(curr, in_dx, in_dz, len_in, out_dx, out_dz, len_out, setback);
            p0 = anchors.0;
            p2 = anchors.1;
            mid_dev = bezier_midpoint_deviation_mm(p0, curr, p2);
        }

        if mid_dev > clearance {
            return CornerEvaluation {
                mode: CornerSmoothMode::FallbackOriginal,
                samples: vec![curr],
            };
        }
    }

    if p0 == curr || p2 == curr || p0 == p2 {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    let subdivisions = u128::from(config.max_corner_subdivisions);
    let denom = subdivisions.saturating_mul(subdivisions);
    let mut samples = Vec::with_capacity(usize::from(config.max_corner_subdivisions) + 1);
    for step in 0..=subdivisions {
        let inv = subdivisions - step;
        let w0 = inv * inv;
        let w1 = 2 * step * inv;
        let w2 = step * step;
        let sample = eval_quadratic_bezier_point(p0, curr, p2, w0, w1, w2, denom);
        push_if_distinct(&mut samples, sample);
    }

    if samples.len() < 2 {
        return CornerEvaluation {
            mode: CornerSmoothMode::FallbackOriginal,
            samples: vec![curr],
        };
    }

    CornerEvaluation {
        mode: CornerSmoothMode::QuadraticBevel,
        samples,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_bevel_anchors(
    curr: NavPointMm,
    in_dx: i128,
    in_dz: i128,
    len_in: u128,
    out_dx: i128,
    out_dz: i128,
    len_out: u128,
    setback: u128,
) -> (NavPointMm, NavPointMm) {
    let p0_dx = scale_div_rounded(in_dx, setback, len_in);
    let p0_dz = scale_div_rounded(in_dz, setback, len_in);
    let p2_dx = scale_div_rounded(out_dx, setback, len_out);
    let p2_dz = scale_div_rounded(out_dz, setback, len_out);

    let p0 = NavPointMm {
        x_mm: clamp_i128_to_i64(i128::from(curr.x_mm) - p0_dx),
        z_mm: clamp_i128_to_i64(i128::from(curr.z_mm) - p0_dz),
    };
    let p2 = NavPointMm {
        x_mm: clamp_i128_to_i64(i128::from(curr.x_mm) + p2_dx),
        z_mm: clamp_i128_to_i64(i128::from(curr.z_mm) + p2_dz),
    };
    (p0, p2)
}

fn bezier_midpoint_deviation_mm(p0: NavPointMm, p1: NavPointMm, p2: NavPointMm) -> u128 {
    let mid_x = div_round_i128(
        i128::from(p0.x_mm) + 2 * i128::from(p1.x_mm) + i128::from(p2.x_mm),
        4,
    );
    let mid_z = div_round_i128(
        i128::from(p0.z_mm) + 2 * i128::from(p1.z_mm) + i128::from(p2.z_mm),
        4,
    );
    let dx = mid_x - i128::from(p1.x_mm);
    let dz = mid_z - i128::from(p1.z_mm);
    hypot_u128(dx, dz)
}

fn eval_quadratic_bezier_point(
    p0: NavPointMm,
    p1: NavPointMm,
    p2: NavPointMm,
    w0: u128,
    w1: u128,
    w2: u128,
    denom: u128,
) -> NavPointMm {
    let d0_x = i128::from(p0.x_mm) - i128::from(p1.x_mm);
    let d0_z = i128::from(p0.z_mm) - i128::from(p1.z_mm);
    let d2_x = i128::from(p2.x_mm) - i128::from(p1.x_mm);
    let d2_z = i128::from(p2.z_mm) - i128::from(p1.z_mm);

    let _ = w1;
    let w0_i = i128::try_from(w0).unwrap_or(i128::MAX);
    let w2_i = i128::try_from(w2).unwrap_or(i128::MAX);
    let denom_i = i128::try_from(denom.max(1)).unwrap_or(i128::MAX);

    let off_x = div_round_i128(
        w0_i.saturating_mul(d0_x)
            .saturating_add(w2_i.saturating_mul(d2_x)),
        denom_i,
    );
    let off_z = div_round_i128(
        w0_i.saturating_mul(d0_z)
            .saturating_add(w2_i.saturating_mul(d2_z)),
        denom_i,
    );

    NavPointMm {
        x_mm: clamp_i128_to_i64(i128::from(p1.x_mm) + off_x),
        z_mm: clamp_i128_to_i64(i128::from(p1.z_mm) + off_z),
    }
}

fn compute_cos_bps(
    in_dx: i128,
    in_dz: i128,
    len_in: u128,
    out_dx: i128,
    out_dz: i128,
    len_out: u128,
) -> i128 {
    let shift_in = shift_for_unit_projection(len_in);
    let shift_out = shift_for_unit_projection(len_out);

    let a_x = in_dx >> shift_in;
    let a_z = in_dz >> shift_in;
    let b_x = out_dx >> shift_out;
    let b_z = out_dz >> shift_out;
    let l_a = (len_in >> shift_in).max(1);
    let l_b = (len_out >> shift_out).max(1);

    let dot = a_x
        .saturating_mul(b_x)
        .saturating_add(a_z.saturating_mul(b_z));
    let denom = i128::try_from(l_a.saturating_mul(l_b))
        .unwrap_or(i128::MAX)
        .max(1);
    let scaled = dot.saturating_mul(BPS_SCALE) / denom;
    scaled.clamp(-BPS_SCALE, BPS_SCALE)
}

fn shift_for_unit_projection(len: u128) -> u32 {
    const SAFE_LIMIT: u128 = 1 << 40;
    if len <= SAFE_LIMIT {
        return 0;
    }
    let leading = len.leading_zeros();
    let bit_width = 128 - leading;
    bit_width.saturating_sub(40)
}

fn scale_div_rounded(component: i128, factor: u128, denom: u128) -> i128 {
    if component == 0 || factor == 0 || denom == 0 {
        return 0;
    }
    let sign = if component < 0 { -1_i128 } else { 1_i128 };
    let mag = component.unsigned_abs();
    let result = if let Some(prod) = mag.checked_mul(factor) {
        prod.saturating_add(denom / 2) / denom
    } else {
        let shift = 32_u32;
        let m_s = mag >> shift;
        let d_s = (denom >> shift).max(1);
        m_s.saturating_mul(factor).saturating_add(d_s / 2) / d_s
    };
    let clamped = i128::try_from(result).unwrap_or(i128::MAX);
    sign.saturating_mul(clamped)
}

fn div_round_i128(num: i128, denom: i128) -> i128 {
    if denom == 0 {
        return 0;
    }
    let half = denom.abs() / 2;
    if num >= 0 {
        num.saturating_add(half) / denom
    } else {
        num.saturating_sub(half) / denom
    }
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn deduplicate_consecutive(points: &[NavPointMm]) -> Vec<NavPointMm> {
    let mut clean = Vec::with_capacity(points.len());
    for &point in points {
        push_if_distinct(&mut clean, point);
    }
    clean
}

fn push_if_distinct(out: &mut Vec<NavPointMm>, point: NavPointMm) {
    if out.last().copied() != Some(point) {
        out.push(point);
    }
}

fn downsample_preserving_endpoints(points: &[NavPointMm], cap: usize) -> Vec<NavPointMm> {
    let n = points.len();
    if n <= cap || cap < 2 {
        return points.to_vec();
    }
    if cap == 2 {
        return vec![points[0], points[n - 1]];
    }

    let mut sampled = Vec::with_capacity(cap);
    sampled.push(points[0]);
    let last_idx = n - 1;
    let denom = cap - 1;
    for i in 1..denom {
        let src_idx = (i.saturating_mul(last_idx)) / denom;
        sampled.push(points[src_idx]);
    }
    sampled.push(points[last_idx]);
    sampled
}

fn compute_total_length_mm(points: &[NavPointMm]) -> u64 {
    let mut total: u64 = 0;
    for pair in points.windows(2) {
        let dx = i128::from(pair[1].x_mm) - i128::from(pair[0].x_mm);
        let dz = i128::from(pair[1].z_mm) - i128::from(pair[0].z_mm);
        let seg = hypot_u128(dx, dz);
        let seg_u64 = u64::try_from(seg).unwrap_or(u64::MAX);
        total = total.saturating_add(seg_u64);
    }
    total
}

fn hypot_u128(dx: i128, dz: i128) -> u128 {
    let ax = dx.unsigned_abs();
    let az = dz.unsigned_abs();
    if ax == 0 {
        return az;
    }
    if az == 0 {
        return ax;
    }
    if let (Some(ax2), Some(az2)) = (ax.checked_mul(ax), az.checked_mul(az))
        && let Some(sum) = ax2.checked_add(az2)
    {
        return isqrt_u128(sum);
    }
    let sx = ax >> 1;
    let sz = az >> 1;
    let sum = sx.saturating_mul(sx).saturating_add(sz.saturating_mul(sz));
    isqrt_u128(sum).saturating_mul(2)
}

fn isqrt_u128(value: u128) -> u128 {
    if value < 2 {
        return value;
    }
    let shift = (128 - value.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + value / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isqrt_u128_exact_and_large_boundaries() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(4), 2);
        assert_eq!(isqrt_u128(15), 3);
        assert_eq!(isqrt_u128(16), 4);
        assert_eq!(isqrt_u128(10_000_000_000), 100_000);
        let root_max = isqrt_u128(u128::MAX);
        assert_eq!(root_max, u128::from(u64::MAX));
    }

    #[test]
    fn hypot_u128_handles_extreme_i64_coordinates_without_overflow() {
        let dist = hypot_u128(
            i128::from(i64::MAX) - i128::from(i64::MIN),
            i128::from(i64::MAX) - i128::from(i64::MIN),
        );
        assert!(dist > u128::from(u64::MAX));
        assert_eq!(hypot_u128(3_000, 4_000), 5_000);
    }

    #[test]
    fn deduplicate_consecutive_collapses_adjacent_duplicates() {
        let pts = [
            NavPointMm::new(0, 0),
            NavPointMm::new(0, 0),
            NavPointMm::new(100, 0),
            NavPointMm::new(100, 0),
            NavPointMm::new(100, 100),
        ];
        assert_eq!(
            deduplicate_consecutive(&pts),
            vec![
                NavPointMm::new(0, 0),
                NavPointMm::new(100, 0),
                NavPointMm::new(100, 100),
            ]
        );
    }
}
