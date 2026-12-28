use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for [`CompassBearingMarkerProjector::state_hash`].
pub const COMPASS_BEARING_MARKER_PROJECTOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.compass_bearing_marker_projector.v1";

/// PIE participant name for [`CompassBearingMarkerProjector`].
pub const COMPASS_BEARING_MARKER_PROJECTOR_PIE_PARTICIPANT_NAME: &str =
    "ui_compass_bearing_marker_projector";

/// Full circle in millidegrees (`360.000°`).
pub const COMPASS_FULL_CIRCLE_MDEG: i64 = 360_000;

/// Half circle in millidegrees (`180.000°`).
pub const COMPASS_HALF_CIRCLE_MDEG: i64 = 180_000;

/// Quarter circle in millidegrees (`90.000°`).
pub const COMPASS_QUARTER_CIRCLE_MDEG: i64 = 90_000;

/// Default horizontal compass field of view in millidegrees (`120.000°`).
pub const DEFAULT_COMPASS_FOV_MDEG: u32 = 120_000;

/// Default compass bar pixel width.
pub const DEFAULT_COMPASS_BAR_WIDTH_PX: u32 = 640;

/// Default minimum horizontal spacing between adjacent clusters in pixels.
pub const DEFAULT_COMPASS_MIN_CLUSTER_GAP_PX: u32 = 24;

/// Default maximum visible marker range in millimeters (`500 m`).
pub const DEFAULT_COMPASS_MAX_VISIBLE_RANGE_MM: u64 = 500_000;

/// Default maximum number of rendered compass slots.
pub const DEFAULT_COMPASS_MAX_RENDERED_SLOTS: usize = 16;

const ATAN_SEGMENTS: u128 = 64;
const ATAN_SUB_SCALE: u128 = 65_536;

/// Precomputed `round(atan(i / 64) * 180_000 / pi)` for `i = 0..=64` (max linear interpolation
/// error ~1.13 millidegrees across the first octant, exact at 0° and 45°).
const ATAN_LUT_64_MDEG: [u32; 65] = [
    0, 895, 1_790, 2_684, 3_576, 4_467, 5_356, 6_242, 7_125, 8_005, 8_881, 9_752, 10_620, 11_482,
    12_339, 13_191, 14_036, 14_876, 15_709, 16_535, 17_354, 18_166, 18_970, 19_767, 20_556, 21_337,
    22_109, 22_874, 23_629, 24_376, 25_115, 25_844, 26_565, 27_277, 27_979, 28_673, 29_358, 30_033,
    30_700, 31_357, 32_005, 32_645, 33_275, 33_896, 34_509, 35_112, 35_707, 36_293, 36_870, 37_439,
    37_999, 38_550, 39_094, 39_629, 40_156, 40_675, 41_186, 41_689, 42_184, 42_672, 43_152, 43_625,
    44_091, 44_549, 45_000,
];

/// Stable identifier for a compass world marker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompassMarkerId(pub u64);

/// Error returned when constructing [`CompassBearingMarkerProjector`] with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompassError {
    /// Configuration violated domain invariants (`fov_mdeg == 0`, `fov_mdeg > 360_000`, or
    /// `bar_width_px == 0`).
    InvalidConfig,
}

impl fmt::Display for CompassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str(
                "invalid compass configuration: fov_mdeg must be in 1..=360_000 and bar_width_px must be > 0",
            ),
        }
    }
}

impl std::error::Error for CompassError {}

/// Static configuration for [`CompassBearingMarkerProjector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompassConfig {
    /// Horizontal field of view of the compass bar in millidegrees (`1..=360_000`).
    pub fov_mdeg: u32,
    /// Horizontal width of the compass bar in pixels (`> 0`).
    pub bar_width_px: u32,
    /// Minimum horizontal gap in pixels before adjacent projected markers cluster together.
    pub min_cluster_gap_px: u32,
    /// Maximum visible distance in millimeters (`0` disables distance culling).
    pub max_visible_range_mm: u64,
    /// Maximum number of clustered slots emitted by [`CompassBearingMarkerProjector::project`].
    pub max_rendered_slots: usize,
}

impl Default for CompassConfig {
    fn default() -> Self {
        Self {
            fov_mdeg: DEFAULT_COMPASS_FOV_MDEG,
            bar_width_px: DEFAULT_COMPASS_BAR_WIDTH_PX,
            min_cluster_gap_px: DEFAULT_COMPASS_MIN_CLUSTER_GAP_PX,
            max_visible_range_mm: DEFAULT_COMPASS_MAX_VISIBLE_RANGE_MM,
            max_rendered_slots: DEFAULT_COMPASS_MAX_RENDERED_SLOTS,
        }
    }
}

impl CompassConfig {
    /// Constructs a [`CompassConfig`] from explicit integer parameters.
    #[must_use]
    pub const fn new(
        fov_mdeg: u32,
        bar_width_px: u32,
        min_cluster_gap_px: u32,
        max_visible_range_mm: u64,
        max_rendered_slots: usize,
    ) -> Self {
        Self {
            fov_mdeg,
            bar_width_px,
            min_cluster_gap_px,
            max_visible_range_mm,
            max_rendered_slots,
        }
    }

    #[inline]
    const fn is_valid(self) -> bool {
        self.fov_mdeg > 0
            && self.fov_mdeg <= COMPASS_FULL_CIRCLE_MDEG as u32
            && self.bar_width_px > 0
    }
}

/// World-space landmark input registered in [`CompassBearingMarkerProjector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompassMarkerInput {
    pub id: CompassMarkerId,
    pub world_x_mm: i64,
    pub world_z_mm: i64,
    pub priority: u32,
    pub pin_to_edge: bool,
}

impl CompassMarkerInput {
    /// Constructs a [`CompassMarkerInput`].
    #[must_use]
    pub const fn new(
        id: CompassMarkerId,
        world_x_mm: i64,
        world_z_mm: i64,
        priority: u32,
        pin_to_edge: bool,
    ) -> Self {
        Self {
            id,
            world_x_mm,
            world_z_mm,
            priority,
            pin_to_edge,
        }
    }
}

/// Horizontal visibility or edge-pinning state of a projected compass slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompassEdgePin {
    InView,
    PinnedLeft,
    PinnedRight,
}

/// Deterministic projected and clustered compass bar slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProjectedCompassSlot {
    pub primary_id: CompassMarkerId,
    pub clustered_ids: Vec<CompassMarkerId>,
    pub bar_x_px: u32,
    pub signed_bearing_mdeg: i32,
    pub distance_mm: u64,
    pub pin_state: CompassEdgePin,
    pub highest_priority: u32,
}

#[derive(Debug, Clone, Copy)]
struct ProjectedCandidate {
    id: CompassMarkerId,
    bar_x_px: u32,
    signed_bearing_mdeg: i32,
    distance_mm: u64,
    pin_state: CompassEdgePin,
    priority: u32,
}

type CandidateRankKey = (Reverse<u32>, u64, CompassMarkerId);

impl ProjectedCandidate {
    #[inline]
    const fn rank_key(&self) -> CandidateRankKey {
        (Reverse(self.priority), self.distance_mm, self.id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompassPieSnapshot {
    config: CompassConfig,
    obs_x_mm: i64,
    obs_z_mm: i64,
    heading_mdeg: u32,
    markers: BTreeMap<CompassMarkerId, CompassMarkerInput>,
}

/// Deterministic pure-integer top-bar compass bearing projector and landmark clusterer.
///
/// Coordinate convention: `+Z` is North (`0` mdeg), `+X` is East (`90_000` mdeg),
/// `-Z` is South (`180_000` mdeg), and `-X` is West (`270_000` mdeg).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompassBearingMarkerProjector {
    config: CompassConfig,
    obs_x_mm: i64,
    obs_z_mm: i64,
    heading_mdeg: u32,
    markers: BTreeMap<CompassMarkerId, CompassMarkerInput>,
    pie_snapshot: Option<CompassPieSnapshot>,
}

impl CompassBearingMarkerProjector {
    /// Creates a new projector after validating [`CompassConfig`].
    pub fn new(config: CompassConfig) -> Result<Self, CompassError> {
        if !config.is_valid() {
            return Err(CompassError::InvalidConfig);
        }
        Ok(Self {
            config,
            obs_x_mm: 0,
            obs_z_mm: 0,
            heading_mdeg: 0,
            markers: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable compass configuration.
    #[must_use]
    pub const fn config(&self) -> CompassConfig {
        self.config
    }

    /// Returns the current observer world position `(obs_x_mm, obs_z_mm)`.
    #[must_use]
    pub const fn observer_position_mm(&self) -> (i64, i64) {
        (self.obs_x_mm, self.obs_z_mm)
    }

    /// Returns the current observer heading normalized to `[0, 360_000)` millidegrees.
    #[must_use]
    pub const fn observer_heading_mdeg(&self) -> u32 {
        self.heading_mdeg
    }

    /// Inserts a new marker or replaces an existing marker with the same [`CompassMarkerId`].
    pub fn upsert_marker(&mut self, marker: CompassMarkerInput) {
        self.markers.insert(marker.id, marker);
    }

    /// Removes a marker by [`CompassMarkerId`], returning `true` if it existed.
    pub fn remove_marker(&mut self, id: CompassMarkerId) -> bool {
        self.markers.remove(&id).is_some()
    }

    /// Sets the observer position in millimeters and heading in millidegrees (normalized via
    /// Euclidean modulo `360_000` for any `i64` including `i64::MIN` and `i64::MAX`).
    pub fn set_observer(&mut self, obs_x_mm: i64, obs_z_mm: i64, heading_mdeg: i64) {
        self.obs_x_mm = obs_x_mm;
        self.obs_z_mm = obs_z_mm;
        self.heading_mdeg = normalize_heading_mdeg(heading_mdeg);
    }

    /// Returns the number of currently registered markers.
    #[must_use]
    pub fn marker_count(&self) -> usize {
        self.markers.len()
    }

    /// Projects registered markers onto the horizontal compass bar, applies FOV culling and edge
    /// pinning, clusters overlapping slots within `min_cluster_gap_px`, and enforces
    /// `max_rendered_slots`.
    #[must_use]
    pub fn project(&self) -> Vec<ProjectedCompassSlot> {
        if self.markers.is_empty() || self.config.max_rendered_slots == 0 {
            return Vec::new();
        }

        let mut candidates: Vec<ProjectedCandidate> = Vec::with_capacity(self.markers.len());
        let fov = u64::from(self.config.fov_mdeg);
        let fov_i128 = i128::from(self.config.fov_mdeg);
        let bar_w_i128 = i128::from(self.config.bar_width_px);
        let denom = 2 * fov_i128;

        for marker in self.markers.values() {
            let dx = i128::from(marker.world_x_mm) - i128::from(self.obs_x_mm);
            let dz = i128::from(marker.world_z_mm) - i128::from(self.obs_z_mm);

            let (signed_bearing_mdeg, distance_mm) = if dx == 0 && dz == 0 {
                (0i32, 0u64)
            } else {
                let dist = distance_mm_u64(dx, dz);
                if self.config.max_visible_range_mm > 0 && dist > self.config.max_visible_range_mm {
                    continue;
                }
                let abs_bearing = atan2_mdeg(dx, dz);
                let rel_bearing = signed_relative_bearing_mdeg(abs_bearing, self.heading_mdeg);
                (rel_bearing, dist)
            };

            let abs_twice = i64::from(signed_bearing_mdeg).unsigned_abs() * 2;
            let (bar_x_px, pin_state) = if abs_twice <= fov {
                let shifted = 2 * i128::from(signed_bearing_mdeg) + fov_i128;
                let numer = shifted * bar_w_i128;
                let px = ((numer + denom / 2) / denom).clamp(0, bar_w_i128) as u32;
                (px, CompassEdgePin::InView)
            } else if marker.pin_to_edge {
                if signed_bearing_mdeg < 0 {
                    (0, CompassEdgePin::PinnedLeft)
                } else {
                    (self.config.bar_width_px, CompassEdgePin::PinnedRight)
                }
            } else {
                continue;
            };

            candidates.push(ProjectedCandidate {
                id: marker.id,
                bar_x_px,
                signed_bearing_mdeg,
                distance_mm,
                pin_state,
                priority: marker.priority,
            });
        }

        if candidates.is_empty() {
            return Vec::new();
        }

        candidates.sort_by_key(|c| (c.bar_x_px, c.rank_key()));

        let min_gap = self.config.min_cluster_gap_px;
        let mut slots: Vec<ProjectedCompassSlot> = Vec::with_capacity(candidates.len());

        let mut cluster_start = 0usize;
        while cluster_start < candidates.len() {
            let mut cluster_end = cluster_start + 1;
            let mut last_x = candidates[cluster_start].bar_x_px;

            while cluster_end < candidates.len() {
                let next_x = candidates[cluster_end].bar_x_px;
                if next_x.abs_diff(last_x) < min_gap {
                    last_x = next_x;
                    cluster_end += 1;
                } else {
                    break;
                }
            }

            let group = &mut candidates[cluster_start..cluster_end];
            group.sort_by_key(ProjectedCandidate::rank_key);

            let primary = group[0];
            let clustered_ids = group.iter().map(|c| c.id).collect();

            slots.push(ProjectedCompassSlot {
                primary_id: primary.id,
                clustered_ids,
                bar_x_px: primary.bar_x_px,
                signed_bearing_mdeg: primary.signed_bearing_mdeg,
                distance_mm: primary.distance_mm,
                pin_state: primary.pin_state,
                highest_priority: primary.priority,
            });

            cluster_start = cluster_end;
        }

        if slots.len() > self.config.max_rendered_slots {
            slots.sort_by_key(|s| (Reverse(s.highest_priority), s.distance_mm, s.primary_id));
            slots.truncate(self.config.max_rendered_slots);
            slots.sort_by_key(|s| {
                (
                    s.bar_x_px,
                    Reverse(s.highest_priority),
                    s.distance_mm,
                    s.primary_id,
                )
            });
        }

        slots
    }

    /// Computes a domain-separated deterministic BLAKE3 digest over configuration, observer pose,
    /// and all markers in ascending [`CompassMarkerId`] order (little-endian).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(COMPASS_BEARING_MARKER_PROJECTOR_STATE_HASH_DOMAIN);

        hasher.write_u32(self.config.fov_mdeg);
        hasher.write_u32(self.config.bar_width_px);
        hasher.write_u32(self.config.min_cluster_gap_px);
        hasher.write_u64(self.config.max_visible_range_mm);
        hasher.write_u64(self.config.max_rendered_slots as u64);

        hasher.write_i64(self.obs_x_mm);
        hasher.write_i64(self.obs_z_mm);
        hasher.write_u32(self.heading_mdeg);

        hasher.write_u64(self.markers.len() as u64);
        for marker in self.markers.values() {
            hasher.write_u64(marker.id.0);
            hasher.write_i64(marker.world_x_mm);
            hasher.write_i64(marker.world_z_mm);
            hasher.write_u32(marker.priority);
            hasher.write_bool(marker.pin_to_edge);
        }

        hasher.finalize()
    }

    /// Returns [`Self::state_hash`] formatted as lowercase hexadecimal.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Clears all markers and resets observer pose to origin `(0, 0)` facing North (`0` mdeg),
    /// preserving the static [`CompassConfig`].
    pub fn reset_for_pie(&mut self) {
        self.markers.clear();
        self.obs_x_mm = 0;
        self.obs_z_mm = 0;
        self.heading_mdeg = 0;
    }
}

impl PieParticipant for CompassBearingMarkerProjector {
    fn participant_name(&self) -> &'static str {
        COMPASS_BEARING_MARKER_PROJECTOR_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CompassPieSnapshot {
            config: self.config,
            obs_x_mm: self.obs_x_mm,
            obs_z_mm: self.obs_z_mm,
            heading_mdeg: self.heading_mdeg,
            markers: self.markers.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.obs_x_mm = snapshot.obs_x_mm;
            self.obs_z_mm = snapshot.obs_z_mm;
            self.heading_mdeg = snapshot.heading_mdeg;
            self.markers = snapshot.markers;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Normalizes any `i64` heading in millidegrees to `[0, 360_000)`.
#[inline]
#[must_use]
pub const fn normalize_heading_mdeg(heading_mdeg: i64) -> u32 {
    heading_mdeg.rem_euclid(COMPASS_FULL_CIRCLE_MDEG) as u32
}

/// Computes the signed shortest angular difference `(target - heading)` in `[-180_000, 180_000]`.
#[inline]
#[must_use]
pub const fn signed_relative_bearing_mdeg(target_bearing_mdeg: u32, heading_mdeg: u32) -> i32 {
    let mut delta = target_bearing_mdeg as i64 - heading_mdeg as i64;
    if delta > COMPASS_HALF_CIRCLE_MDEG {
        delta -= COMPASS_FULL_CIRCLE_MDEG;
    } else if delta < -COMPASS_HALF_CIRCLE_MDEG {
        delta += COMPASS_FULL_CIRCLE_MDEG;
    }
    delta as i32
}

/// Pure-integer clockwise compass bearing from `+Z` (North = `0`, East = `90_000`, South =
/// `180_000`, West = `270_000`) in `[0, 360_000)` millidegrees.
#[must_use]
pub fn atan2_mdeg(dx: i128, dz: i128) -> u32 {
    if dx == 0 && dz == 0 {
        return 0;
    }
    let adx = dx.unsigned_abs();
    let adz = dz.unsigned_abs();

    let q1 = if adx <= adz {
        atan_first_octant_mdeg(adx, adz)
    } else {
        (COMPASS_QUARTER_CIRCLE_MDEG as u32) - atan_first_octant_mdeg(adz, adx)
    };

    if dx >= 0 && dz >= 0 {
        q1
    } else if dx >= 0 && dz < 0 {
        (COMPASS_HALF_CIRCLE_MDEG as u32) - q1
    } else if dx < 0 && dz < 0 {
        (COMPASS_HALF_CIRCLE_MDEG as u32) + q1
    } else {
        ((COMPASS_FULL_CIRCLE_MDEG as u32) - q1) % (COMPASS_FULL_CIRCLE_MDEG as u32)
    }
}

/// Pure-integer piecewise-linear `atan(num / den)` in millidegrees for `0 <= num <= den`, `den > 0`.
fn atan_first_octant_mdeg(mut num: u128, mut den: u128) -> u32 {
    if num == 0 || den == 0 {
        return 0;
    }
    if num >= den {
        return 45_000;
    }

    // Ensure `num * (ATAN_SEGMENTS * ATAN_SUB_SCALE)` never overflows `u128`.
    // `ATAN_SEGMENTS * ATAN_SUB_SCALE = 2^22`, so shifting when `den >= 2^96` keeps huge margin.
    let shift_threshold = 1u128 << 96;
    if den >= shift_threshold {
        let shift = 128 - den.leading_zeros() - 95;
        num >>= shift;
        den >>= shift;
        if den == 0 {
            return 0;
        }
    }

    let total_scale = ATAN_SEGMENTS * ATAN_SUB_SCALE;
    let scaled = (num * total_scale + den / 2) / den;
    let idx = (scaled / ATAN_SUB_SCALE) as usize;
    if idx >= ATAN_LUT_64_MDEG.len() - 1 {
        return 45_000;
    }
    let frac = scaled % ATAN_SUB_SCALE;
    let a = u128::from(ATAN_LUT_64_MDEG[idx]);
    let b = u128::from(ATAN_LUT_64_MDEG[idx + 1]);
    let interp = a + ((b - a) * frac + ATAN_SUB_SCALE / 2) / ATAN_SUB_SCALE;
    interp as u32
}

/// Overflow-safe Euclidean distance in millimeters from `i128` deltas, saturating at `u64::MAX`.
fn distance_mm_u64(dx: i128, dz: i128) -> u64 {
    let adx = dx.unsigned_abs();
    let adz = dz.unsigned_abs();

    if let (Some(x2), Some(z2)) = (adx.checked_mul(adx), adz.checked_mul(adz))
        && let Some(sum) = x2.checked_add(z2)
    {
        return isqrt_u128(sum).min(u128::from(u64::MAX)) as u64;
    }

    // Fallback for extreme deltas near `i64::MAX - i64::MIN`: scale down by 2 to fit in `u128`.
    let hx = adx >> 1;
    let hz = adz >> 1;
    let sum = hx.saturating_mul(hx).saturating_add(hz.saturating_mul(hz));
    isqrt_u128(sum).saturating_mul(2).min(u128::from(u64::MAX)) as u64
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
    fn config_validation_rejects_invalid_fov_and_zero_width() {
        let zero_fov = CompassConfig::new(0, 640, 24, 500_000, 16);
        assert_eq!(
            CompassBearingMarkerProjector::new(zero_fov),
            Err(CompassError::InvalidConfig)
        );

        let over_fov = CompassConfig::new(360_001, 640, 24, 500_000, 16);
        assert_eq!(
            CompassBearingMarkerProjector::new(over_fov),
            Err(CompassError::InvalidConfig)
        );

        let zero_width = CompassConfig::new(120_000, 0, 24, 500_000, 16);
        assert_eq!(
            CompassBearingMarkerProjector::new(zero_width),
            Err(CompassError::InvalidConfig)
        );

        let valid_full = CompassConfig::new(360_000, 1, 0, 0, 1);
        assert!(CompassBearingMarkerProjector::new(valid_full).is_ok());
    }

    #[test]
    fn atan2_mdeg_matches_cardinals_and_diagonals_and_extremes() {
        assert_eq!(atan2_mdeg(0, 0), 0);
        assert_eq!(atan2_mdeg(0, 10_000), 0);
        assert_eq!(atan2_mdeg(10_000, 10_000), 45_000);
        assert_eq!(atan2_mdeg(10_000, 0), 90_000);
        assert_eq!(atan2_mdeg(10_000, -10_000), 135_000);
        assert_eq!(atan2_mdeg(0, -10_000), 180_000);
        assert_eq!(atan2_mdeg(-10_000, -10_000), 225_000);
        assert_eq!(atan2_mdeg(-10_000, 0), 270_000);
        assert_eq!(atan2_mdeg(-10_000, 10_000), 315_000);

        // 30 degrees clockwise from North: dx/dz = tan(30°) ~= 577_350 / 1_000_000
        let thirty = atan2_mdeg(577_350, 1_000_000);
        assert!(
            thirty.abs_diff(30_000) <= 5,
            "expected ~30_000 mdeg, got {thirty}"
        );

        // Extreme i64 deltas must not overflow or panic.
        let extreme_ne = atan2_mdeg(
            i128::from(i64::MAX) - i128::from(i64::MIN),
            i128::from(i64::MAX) - i128::from(i64::MIN),
        );
        assert_eq!(extreme_ne, 45_000);
    }

    #[test]
    fn heading_wraparound_and_signed_relative_bearing_never_panic() {
        assert_eq!(normalize_heading_mdeg(0), 0);
        assert_eq!(normalize_heading_mdeg(360_000), 0);
        assert_eq!(normalize_heading_mdeg(-1), 359_999);
        assert_eq!(normalize_heading_mdeg(-360_000), 0);
        assert!(normalize_heading_mdeg(i64::MIN) < 360_000);
        assert!(normalize_heading_mdeg(i64::MAX) < 360_000);

        assert_eq!(signed_relative_bearing_mdeg(5_000, 355_000), 10_000);
        assert_eq!(signed_relative_bearing_mdeg(355_000, 5_000), -10_000);
        assert_eq!(signed_relative_bearing_mdeg(180_000, 0), 180_000);
        assert_eq!(signed_relative_bearing_mdeg(0, 180_000), -180_000);
    }

    #[test]
    fn coincident_marker_projects_to_center_with_zero_distance() {
        let config = CompassConfig::new(120_000, 600, 20, 100_000, 8);
        let mut projector = CompassBearingMarkerProjector::new(config).expect("valid config");
        projector.set_observer(5_000, -3_000, 123_456);
        projector.upsert_marker(CompassMarkerInput::new(
            CompassMarkerId(1),
            5_000,
            -3_000,
            10,
            false,
        ));

        let slots = projector.project();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].primary_id, CompassMarkerId(1));
        assert_eq!(slots[0].bar_x_px, 300);
        assert_eq!(slots[0].signed_bearing_mdeg, 0);
        assert_eq!(slots[0].distance_mm, 0);
        assert_eq!(slots[0].pin_state, CompassEdgePin::InView);
    }

    #[test]
    fn unit_pie_reset_matches_fresh_instance_hash() {
        let config = CompassConfig::default();
        let fresh = CompassBearingMarkerProjector::new(config).expect("valid config");
        let mut projector = CompassBearingMarkerProjector::new(config).expect("valid config");

        projector.set_observer(12_000, -8_000, -45_000);
        projector.upsert_marker(CompassMarkerInput::new(
            CompassMarkerId(42),
            12_000,
            20_000,
            5,
            true,
        ));
        assert_eq!(projector.marker_count(), 1);
        assert_ne!(projector.state_hash(), fresh.state_hash());

        projector.reset_for_pie();
        assert_eq!(projector.marker_count(), 0);
        assert_eq!(projector.observer_position_mm(), (0, 0));
        assert_eq!(projector.observer_heading_mdeg(), 0);
        assert_eq!(projector.state_hash(), fresh.state_hash());
    }
}
