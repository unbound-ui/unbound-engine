use std::cmp::Reverse;
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for [`HudOffscreenWaypointProjector::state_hash`].
pub const HUD_OFFSCREEN_WAYPOINT_PROJECTOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.hud_offscreen_waypoint_projector.v1";

/// PIE participant name for [`HudOffscreenWaypointProjector`].
pub const HUD_OFFSCREEN_WAYPOINT_PROJECTOR_PIE_PARTICIPANT_NAME: &str =
    "ui_hud_offscreen_waypoint_projector";

/// Default viewport width in pixels.
pub const DEFAULT_OFFSCREEN_VIEWPORT_WIDTH_PX: u32 = 1920;

/// Default viewport height in pixels.
pub const DEFAULT_OFFSCREEN_VIEWPORT_HEIGHT_PX: u32 = 1080;

/// Default safe margin inset from each viewport edge in pixels.
pub const DEFAULT_OFFSCREEN_SAFE_MARGIN_PX: u32 = 48;

/// Default along-edge clustering spacing threshold in pixels.
pub const DEFAULT_OFFSCREEN_CLUSTER_SPACING_PX: u32 = 40;

/// Default maximum number of visible waypoint indicators emitted per batch.
pub const DEFAULT_OFFSCREEN_MAX_VISIBLE_INDICATORS: usize = 16;

/// Basis-point unit length for normalized 2D direction vectors (`10_000 == 1.0`).
pub const OFFSCREEN_DIRECTION_BPS_SCALE: i32 = 10_000;

/// Stable identifier of a tracked waypoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WaypointId(pub u64);

/// Viewport edge onto which a waypoint indicator is projected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScreenEdge {
    Left,
    Right,
    Top,
    Bottom,
    #[default]
    OnScreen,
}

impl ScreenEdge {
    #[inline]
    const fn hash_discriminant(self) -> u32 {
        match self {
            Self::Left => 1,
            Self::Right => 2,
            Self::Top => 3,
            Self::Bottom => 4,
            Self::OnScreen => 5,
        }
    }
}

/// Static configuration for [`HudOffscreenWaypointProjector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OffscreenProjectorConfig {
    pub viewport_width_px: u32,
    pub viewport_height_px: u32,
    pub safe_margin_px: u32,
    pub cluster_spacing_px: u32,
    pub max_visible_indicators: usize,
}

impl Default for OffscreenProjectorConfig {
    fn default() -> Self {
        Self {
            viewport_width_px: DEFAULT_OFFSCREEN_VIEWPORT_WIDTH_PX,
            viewport_height_px: DEFAULT_OFFSCREEN_VIEWPORT_HEIGHT_PX,
            safe_margin_px: DEFAULT_OFFSCREEN_SAFE_MARGIN_PX,
            cluster_spacing_px: DEFAULT_OFFSCREEN_CLUSTER_SPACING_PX,
            max_visible_indicators: DEFAULT_OFFSCREEN_MAX_VISIBLE_INDICATORS,
        }
    }
}

impl OffscreenProjectorConfig {
    #[must_use]
    pub const fn new(
        viewport_width_px: u32,
        viewport_height_px: u32,
        safe_margin_px: u32,
        cluster_spacing_px: u32,
        max_visible_indicators: usize,
    ) -> Self {
        Self {
            viewport_width_px,
            viewport_height_px,
            safe_margin_px,
            cluster_spacing_px,
            max_visible_indicators,
        }
    }
}

/// Pure-integer projected screen-space sample of a world waypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WaypointScreenSample {
    pub id: WaypointId,
    pub projected_x_px: i64,
    pub projected_y_px: i64,
    pub behind_camera: bool,
    pub distance_mm: u64,
    pub priority: u16,
}

impl WaypointScreenSample {
    #[must_use]
    pub const fn new(
        id: WaypointId,
        projected_x_px: i64,
        projected_y_px: i64,
        behind_camera: bool,
        distance_mm: u64,
        priority: u16,
    ) -> Self {
        Self {
            id,
            projected_x_px,
            projected_y_px,
            behind_camera,
            distance_mm,
            priority,
        }
    }
}

/// Deterministic projected and clustered HUD waypoint indicator.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProjectedWaypointIndicator {
    pub primary_id: WaypointId,
    pub clustered_ids: Vec<WaypointId>,
    pub screen_x_px: i32,
    pub screen_y_px: i32,
    pub edge: ScreenEdge,
    pub dir_x_bps: i32,
    pub dir_y_bps: i32,
    pub min_distance_mm: u64,
}

#[derive(Debug, Clone, Copy)]
struct SafeBox {
    viewport_non_empty: bool,
    min_x: i128,
    max_x: i128,
    min_y: i128,
    max_y: i128,
    center_x: i128,
    center_y: i128,
}

impl SafeBox {
    #[inline]
    fn from_config(config: OffscreenProjectorConfig) -> Self {
        let w = i128::from(config.viewport_width_px);
        let h = i128::from(config.viewport_height_px);
        if w == 0 || h == 0 {
            return Self {
                viewport_non_empty: false,
                min_x: 0,
                max_x: 0,
                min_y: 0,
                max_y: 0,
                center_x: 0,
                center_y: 0,
            };
        }

        let m = i128::from(config.safe_margin_px);
        let center_x = w / 2;
        let center_y = h / 2;

        let (min_x, max_x) = if m.saturating_mul(2) >= w {
            (center_x, center_x)
        } else {
            (m, w - m)
        };

        let (min_y, max_y) = if m.saturating_mul(2) >= h {
            (center_y, center_y)
        } else {
            (m, h - m)
        };

        Self {
            viewport_non_empty: true,
            min_x,
            max_x,
            min_y,
            max_y,
            center_x,
            center_y,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ProjectedCandidate {
    id: WaypointId,
    screen_x_px: i32,
    screen_y_px: i32,
    edge: ScreenEdge,
    dir_x_bps: i32,
    dir_y_bps: i32,
    distance_mm: u64,
    priority: u16,
}

type IndicatorRankKey = (Reverse<u16>, u64, WaypointId);

impl ProjectedCandidate {
    #[inline]
    const fn rank_key(&self) -> IndicatorRankKey {
        (Reverse(self.priority), self.distance_mm, self.id)
    }

    #[inline]
    const fn along_edge_axis(&self) -> i32 {
        match self.edge {
            ScreenEdge::Left | ScreenEdge::Right => self.screen_y_px,
            ScreenEdge::Top | ScreenEdge::Bottom | ScreenEdge::OnScreen => self.screen_x_px,
        }
    }
}

#[derive(Debug, Clone)]
struct HudOffscreenWaypointProjectorPieSnapshot {
    config: OffscreenProjectorConfig,
    last_indicators: Vec<ProjectedWaypointIndicator>,
    total_projected_batches: u64,
}

/// Deterministic pure-integer HUD off-screen waypoint projector and same-edge clusterer.
#[derive(Debug, Clone)]
pub struct HudOffscreenWaypointProjector {
    config: OffscreenProjectorConfig,
    last_indicators: Vec<ProjectedWaypointIndicator>,
    total_projected_batches: u64,
    pie_snapshot: Option<HudOffscreenWaypointProjectorPieSnapshot>,
}

impl Default for HudOffscreenWaypointProjector {
    fn default() -> Self {
        Self::new(OffscreenProjectorConfig::default())
    }
}

impl HudOffscreenWaypointProjector {
    /// Creates a new projector with the given static configuration.
    #[must_use]
    pub fn new(config: OffscreenProjectorConfig) -> Self {
        Self {
            config,
            last_indicators: Vec::new(),
            total_projected_batches: 0,
            pie_snapshot: None,
        }
    }

    /// Returns the active projector configuration.
    #[must_use]
    pub const fn config(&self) -> OffscreenProjectorConfig {
        self.config
    }

    /// Updates the projector configuration for subsequent projection batches.
    pub fn update_config(&mut self, config: OffscreenProjectorConfig) {
        self.config = config;
    }

    /// Projects a batch of screen-space waypoint samples onto the viewport safe-box edges,
    /// clusters nearby indicators on the same edge deterministically, and truncates by priority.
    pub fn project_batch(
        &mut self,
        samples: &[WaypointScreenSample],
    ) -> Vec<ProjectedWaypointIndicator> {
        self.total_projected_batches = self.total_projected_batches.saturating_add(1);

        if samples.is_empty() || self.config.max_visible_indicators == 0 {
            self.last_indicators.clear();
            return Vec::new();
        }

        let safe_box = SafeBox::from_config(self.config);
        let mut on_screen: Vec<ProjectedCandidate> = Vec::new();
        let mut by_edge: BTreeMap<ScreenEdge, Vec<ProjectedCandidate>> = BTreeMap::new();

        for &sample in samples {
            let candidate = project_single_sample(sample, safe_box);
            if candidate.edge == ScreenEdge::OnScreen {
                on_screen.push(candidate);
            } else {
                by_edge.entry(candidate.edge).or_default().push(candidate);
            }
        }

        let mut ranked_indicators: Vec<(IndicatorRankKey, ProjectedWaypointIndicator)> =
            Vec::with_capacity(samples.len());

        for candidate in on_screen {
            let indicator = ProjectedWaypointIndicator {
                primary_id: candidate.id,
                clustered_ids: vec![candidate.id],
                screen_x_px: candidate.screen_x_px,
                screen_y_px: candidate.screen_y_px,
                edge: ScreenEdge::OnScreen,
                dir_x_bps: candidate.dir_x_bps,
                dir_y_bps: candidate.dir_y_bps,
                min_distance_mm: candidate.distance_mm,
            };
            ranked_indicators.push((candidate.rank_key(), indicator));
        }

        let cluster_spacing = u64::from(self.config.cluster_spacing_px);
        for (_edge, mut candidates) in by_edge {
            candidates.sort_by_key(|c| (c.along_edge_axis(), c.rank_key()));

            let mut cluster_start = 0usize;
            while cluster_start < candidates.len() {
                let mut cluster_end = cluster_start + 1;
                let mut last_axis = i64::from(candidates[cluster_start].along_edge_axis());

                while cluster_end < candidates.len() {
                    let next_axis = i64::from(candidates[cluster_end].along_edge_axis());
                    if next_axis.abs_diff(last_axis) <= cluster_spacing {
                        last_axis = next_axis;
                        cluster_end += 1;
                    } else {
                        break;
                    }
                }

                let group = &mut candidates[cluster_start..cluster_end];
                group.sort_by_key(ProjectedCandidate::rank_key);

                let primary = group[0];
                let min_distance_mm = group
                    .iter()
                    .map(|c| c.distance_mm)
                    .min()
                    .unwrap_or(primary.distance_mm);
                let clustered_ids = group.iter().map(|c| c.id).collect();

                let indicator = ProjectedWaypointIndicator {
                    primary_id: primary.id,
                    clustered_ids,
                    screen_x_px: primary.screen_x_px,
                    screen_y_px: primary.screen_y_px,
                    edge: primary.edge,
                    dir_x_bps: primary.dir_x_bps,
                    dir_y_bps: primary.dir_y_bps,
                    min_distance_mm,
                };
                ranked_indicators.push((
                    (Reverse(primary.priority), min_distance_mm, primary.id),
                    indicator,
                ));

                cluster_start = cluster_end;
            }
        }

        ranked_indicators.sort_by_key(|(rank, _)| *rank);
        ranked_indicators.truncate(self.config.max_visible_indicators);

        let result: Vec<ProjectedWaypointIndicator> = ranked_indicators
            .into_iter()
            .map(|(_, indicator)| indicator)
            .collect();
        self.last_indicators.clone_from(&result);
        result
    }

    /// Returns the indicator list computed by the most recent [`Self::project_batch`] call.
    #[must_use]
    pub fn last_indicators(&self) -> &[ProjectedWaypointIndicator] {
        &self.last_indicators
    }

    /// Computes a domain-separated deterministic BLAKE3 digest over configuration and cached state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(HUD_OFFSCREEN_WAYPOINT_PROJECTOR_STATE_HASH_DOMAIN);

        hasher.write_u32(self.config.viewport_width_px);
        hasher.write_u32(self.config.viewport_height_px);
        hasher.write_u32(self.config.safe_margin_px);
        hasher.write_u32(self.config.cluster_spacing_px);
        hasher.write_u64(self.config.max_visible_indicators as u64);

        hasher.write_u64(self.total_projected_batches);
        hasher.write_u64(self.last_indicators.len() as u64);

        for indicator in &self.last_indicators {
            hasher.write_u64(indicator.primary_id.0);
            hasher.write_u64(indicator.clustered_ids.len() as u64);
            for clustered_id in &indicator.clustered_ids {
                hasher.write_u64(clustered_id.0);
            }
            hasher.write_i32(indicator.screen_x_px);
            hasher.write_i32(indicator.screen_y_px);
            hasher.write_u32(indicator.edge.hash_discriminant());
            hasher.write_i32(indicator.dir_x_bps);
            hasher.write_i32(indicator.dir_y_bps);
            hasher.write_u64(indicator.min_distance_mm);
        }

        hasher.finalize()
    }

    /// Returns [`Self::state_hash`] formatted as lowercase hexadecimal.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Clears transient per-frame indicator cache and counters while preserving static config.
    pub fn reset_for_pie(&mut self) {
        self.last_indicators.clear();
        self.total_projected_batches = 0;
    }
}

impl PieParticipant for HudOffscreenWaypointProjector {
    fn participant_name(&self) -> &'static str {
        HUD_OFFSCREEN_WAYPOINT_PROJECTOR_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(HudOffscreenWaypointProjectorPieSnapshot {
            config: self.config,
            last_indicators: self.last_indicators.clone(),
            total_projected_batches: self.total_projected_batches,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.last_indicators = snapshot.last_indicators;
            self.total_projected_batches = snapshot.total_projected_batches;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn project_single_sample(sample: WaypointScreenSample, safe_box: SafeBox) -> ProjectedCandidate {
    let px = i128::from(sample.projected_x_px);
    let py = i128::from(sample.projected_y_px);

    let raw_dx = px - safe_box.center_x;
    let raw_dy = py - safe_box.center_y;

    if !sample.behind_camera
        && safe_box.viewport_non_empty
        && px >= safe_box.min_x
        && px <= safe_box.max_x
        && py >= safe_box.min_y
        && py <= safe_box.max_y
    {
        let (dir_x_bps, dir_y_bps) = normalize_direction_bps(raw_dx, raw_dy);
        return ProjectedCandidate {
            id: sample.id,
            screen_x_px: clamp_i128_to_i32(px),
            screen_y_px: clamp_i128_to_i32(py),
            edge: ScreenEdge::OnScreen,
            dir_x_bps,
            dir_y_bps,
            distance_mm: sample.distance_mm,
            priority: sample.priority,
        };
    }

    let (dx, dy) = if sample.behind_camera {
        (-raw_dx, -raw_dy)
    } else {
        (raw_dx, raw_dy)
    };

    if dx == 0 && dy == 0 {
        return ProjectedCandidate {
            id: sample.id,
            screen_x_px: clamp_i128_to_i32(safe_box.center_x),
            screen_y_px: clamp_i128_to_i32(safe_box.max_y),
            edge: ScreenEdge::Bottom,
            dir_x_bps: 0,
            dir_y_bps: OFFSCREEN_DIRECTION_BPS_SCALE,
            distance_mm: sample.distance_mm,
            priority: sample.priority,
        };
    }

    let (dir_x_bps, dir_y_bps) = normalize_direction_bps(dx, dy);
    let adx = dx.unsigned_abs();
    let ady = dy.unsigned_abs();

    let dist_x: u128 = if dx > 0 {
        (safe_box.max_x - safe_box.center_x).max(0) as u128
    } else {
        (safe_box.center_x - safe_box.min_x).max(0) as u128
    };
    let dist_y: u128 = if dy > 0 {
        (safe_box.max_y - safe_box.center_y).max(0) as u128
    } else {
        (safe_box.center_y - safe_box.min_y).max(0) as u128
    };

    let (hit_x, hit_y, edge) = if dist_x == 0 && dist_y == 0 {
        let edge = if adx >= ady {
            if dx > 0 {
                ScreenEdge::Right
            } else {
                ScreenEdge::Left
            }
        } else if dy > 0 {
            ScreenEdge::Bottom
        } else {
            ScreenEdge::Top
        };
        (safe_box.center_x, safe_box.center_y, edge)
    } else if adx == 0 {
        if dy > 0 {
            (safe_box.center_x, safe_box.max_y, ScreenEdge::Bottom)
        } else {
            (safe_box.center_x, safe_box.min_y, ScreenEdge::Top)
        }
    } else if ady == 0 {
        if dx > 0 {
            (safe_box.max_x, safe_box.center_y, ScreenEdge::Right)
        } else {
            (safe_box.min_x, safe_box.center_y, ScreenEdge::Left)
        }
    } else {
        // Compare t_x = dist_x / adx against t_y = dist_y / ady via exact u128 cross-multiplication.
        // dist_x, dist_y <= u32::MAX (< 2^32) and adx, ady <= 2^64, so products stay below 2^96.
        let lhs = dist_x.saturating_mul(ady);
        let rhs = dist_y.saturating_mul(adx);
        if lhs <= rhs {
            let (edge, hit_x) = if dx > 0 {
                (ScreenEdge::Right, safe_box.max_x)
            } else {
                (ScreenEdge::Left, safe_box.min_x)
            };
            let delta_y = div_round_i128(dy.saturating_mul(dist_x as i128), adx as i128);
            let hit_y = (safe_box.center_y + delta_y).clamp(safe_box.min_y, safe_box.max_y);
            (hit_x, hit_y, edge)
        } else {
            let (edge, hit_y) = if dy > 0 {
                (ScreenEdge::Bottom, safe_box.max_y)
            } else {
                (ScreenEdge::Top, safe_box.min_y)
            };
            let delta_x = div_round_i128(dx.saturating_mul(dist_y as i128), ady as i128);
            let hit_x = (safe_box.center_x + delta_x).clamp(safe_box.min_x, safe_box.max_x);
            (hit_x, hit_y, edge)
        }
    };

    ProjectedCandidate {
        id: sample.id,
        screen_x_px: clamp_i128_to_i32(hit_x),
        screen_y_px: clamp_i128_to_i32(hit_y),
        edge,
        dir_x_bps,
        dir_y_bps,
        distance_mm: sample.distance_mm,
        priority: sample.priority,
    }
}

#[inline]
fn clamp_i128_to_i32(value: i128) -> i32 {
    value.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32
}

#[inline]
fn div_round_i128(numerator: i128, denominator: i128) -> i128 {
    debug_assert!(denominator > 0);
    let half = denominator / 2;
    if numerator >= 0 {
        numerator.saturating_add(half) / denominator
    } else {
        let q = numerator.unsigned_abs().saturating_add(half as u128) / (denominator as u128);
        -(q as i128)
    }
}

fn normalize_direction_bps(dx: i128, dy: i128) -> (i32, i32) {
    if dx == 0 && dy == 0 {
        return (0, 0);
    }

    let mut ax = dx.unsigned_abs();
    let mut ay = dy.unsigned_abs();
    let max_comp = ax.max(ay);
    let target_high = 1u128 << 56;
    if max_comp > target_high {
        let right_shift = target_high.leading_zeros() - max_comp.leading_zeros();
        ax >>= right_shift;
        ay >>= right_shift;
    } else if max_comp < target_high {
        let left_shift = max_comp.leading_zeros() - target_high.leading_zeros();
        ax <<= left_shift;
        ay <<= left_shift;
    }

    let len_sq = ax.saturating_mul(ax).saturating_add(ay.saturating_mul(ay));
    let len = isqrt_u128(len_sq);
    if len == 0 {
        return (0, 0);
    }

    let scale = i128::from(OFFSCREEN_DIRECTION_BPS_SCALE);
    let sx = if dx < 0 { -(ax as i128) } else { ax as i128 };
    let sy = if dy < 0 { -(ay as i128) } else { ay as i128 };

    let dir_x = div_round_i128(sx.saturating_mul(scale), len as i128).clamp(-scale, scale) as i32;
    let dir_y = div_round_i128(sy.saturating_mul(scale), len as i128).clamp(-scale, scale) as i32;
    (dir_x, dir_y)
}

fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let bits = 128 - n.leading_zeros();
    let mut x = 1u128 << bits.div_ceil(2);
    loop {
        let next = (x + n / x) >> 1;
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
    fn isqrt_u128_matches_exact_boundaries() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(3), 1);
        assert_eq!(isqrt_u128(4), 2);
        assert_eq!(isqrt_u128(10_000 * 10_000), 10_000);
        let root = isqrt_u128(u128::MAX);
        assert_eq!(root, u128::from(u64::MAX));
    }

    #[test]
    fn normalize_direction_bps_handles_cardinals_diagonals_and_huge_values() {
        assert_eq!(normalize_direction_bps(0, 0), (0, 0));
        assert_eq!(normalize_direction_bps(100, 0), (10_000, 0));
        assert_eq!(normalize_direction_bps(-100, 0), (-10_000, 0));
        assert_eq!(normalize_direction_bps(0, 100), (0, 10_000));
        assert_eq!(normalize_direction_bps(100, 100), (7_071, 7_071));
        assert_eq!(
            normalize_direction_bps(i128::from(i64::MAX / 4), 0),
            (10_000, 0)
        );
    }

    #[test]
    fn unit_pie_reset_matches_fresh_instance_hash() {
        let config = OffscreenProjectorConfig::new(1280, 720, 40, 32, 8);
        let fresh = HudOffscreenWaypointProjector::new(config);
        let mut projector = HudOffscreenWaypointProjector::new(config);

        let _ = projector.project_batch(&[WaypointScreenSample::new(
            WaypointId(7),
            2400,
            360,
            false,
            15_000,
            10,
        )]);
        assert_ne!(projector.state_hash(), fresh.state_hash());

        projector.reset_for_pie();
        assert!(projector.last_indicators().is_empty());
        assert_eq!(projector.state_hash(), fresh.state_hash());
    }
}
