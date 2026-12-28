use std::cmp::{Ordering, Reverse};
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::types::canonical_f32;

/// Domain separation prefix for [`VirtualCursorSnapRouter::state_hash`].
pub const VIRTUAL_CURSOR_SNAP_HASH_DOMAIN: &str = "unbound.input.virtual_cursor_snap.v1";

pub const DEFAULT_VIEWPORT_WIDTH: f32 = 1920.0;
pub const DEFAULT_VIEWPORT_HEIGHT: f32 = 1080.0;
pub const DEFAULT_INNER_DEADZONE: f32 = 0.15;
pub const DEFAULT_OUTER_DEADZONE: f32 = 0.95;
pub const DEFAULT_RESPONSE_EXPONENT: f32 = 1.8;
pub const DEFAULT_MAX_SPEED_PX_PER_SEC: f32 = 900.0;
pub const DEFAULT_SNAP_RADIUS_PX: f32 = 48.0;
pub const DEFAULT_SNAP_SLOWDOWN_FACTOR: f32 = 0.45;
pub const DEFAULT_MAGNET_PULL_STRENGTH: f32 = 6.0;
pub const DEFAULT_DPAD_CONE_HALF_ANGLE_DEG: f32 = 45.0;

const MIN_RESPONSE_EXPONENT: f32 = 0.05;
const MAX_RESPONSE_EXPONENT: f32 = 16.0;
const MIN_DPAD_CONE_HALF_ANGLE_DEG: f32 = 1.0;
const MAX_DPAD_CONE_HALF_ANGLE_DEG: f32 = 89.0;
const DPAD_PRIMARY_EPSILON: f32 = 1e-4;
const DPAD_COS_EPSILON: f32 = 1e-6;
const DPAD_LATERAL_PENALTY_WEIGHT: f32 = 2.0;

/// Four-way cardinal navigation direction in screen space (`+X` right, `+Y` down).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CardinalDir {
    Up,
    Down,
    Left,
    Right,
}

impl CardinalDir {
    /// Returns the unit vector in screen-space coordinates (`+X` right, `+Y` down).
    #[must_use]
    pub const fn unit_vector(self) -> [f32; 2] {
        match self {
            Self::Up => [0.0, -1.0],
            Self::Down => [0.0, 1.0],
            Self::Left => [-1.0, 0.0],
            Self::Right => [1.0, 0.0],
        }
    }
}

/// Stable identifier for a snap target registered with [`VirtualCursorSnapRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SnapTargetId(pub u64);

/// Screen-space AABB target for cursor magnetic snap and D-Pad directional jumps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SnapTargetRect {
    pub id: SnapTargetId,
    pub min: [f32; 2],
    pub max: [f32; 2],
    pub priority: i16,
    pub enabled: bool,
}

impl SnapTargetRect {
    /// Constructs a snap target rectangle and normalizes non-finite or inverted bounds.
    #[must_use]
    pub fn new(
        id: SnapTargetId,
        min: [f32; 2],
        max: [f32; 2],
        priority: i16,
        enabled: bool,
    ) -> Self {
        Self {
            id,
            min,
            max,
            priority,
            enabled,
        }
        .normalized()
    }

    /// Returns a copy whose bounds are finite, canonicalized (`-0.0 -> 0.0`), and ordered (`min <= max`).
    #[must_use]
    pub fn normalized(&self) -> Self {
        let min_x = canonical_f32(self.min[0]);
        let min_y = canonical_f32(self.min[1]);
        let max_x = canonical_f32(self.max[0]);
        let max_y = canonical_f32(self.max[1]);

        let (nx0, nx1) = if min_x <= max_x {
            (min_x, max_x)
        } else {
            (max_x, min_x)
        };
        let (ny0, ny1) = if min_y <= max_y {
            (min_y, max_y)
        } else {
            (max_y, min_y)
        };

        Self {
            id: self.id,
            min: [canonical_f32(nx0), canonical_f32(ny0)],
            max: [canonical_f32(nx1), canonical_f32(ny1)],
            priority: self.priority,
            enabled: self.enabled,
        }
    }

    /// Returns the geometric center of the normalized AABB.
    #[must_use]
    pub fn center(&self) -> [f32; 2] {
        let norm = self.normalized();
        [
            canonical_f32(0.5 * (norm.min[0] + norm.max[0])),
            canonical_f32(0.5 * (norm.min[1] + norm.max[1])),
        ]
    }

    /// Returns `true` if `point` lies within or on the boundary of the normalized AABB.
    #[must_use]
    pub fn contains_point(&self, point: [f32; 2]) -> bool {
        if !point[0].is_finite() || !point[1].is_finite() {
            return false;
        }
        let norm = self.normalized();
        point[0] >= norm.min[0]
            && point[0] <= norm.max[0]
            && point[1] >= norm.min[1]
            && point[1] <= norm.max[1]
    }

    /// Returns the shortest Euclidean distance from `point` to the normalized AABB (`0.0` when inside).
    #[must_use]
    pub fn distance_to_point(&self, point: [f32; 2]) -> f32 {
        let px = canonical_f32(point[0]);
        let py = canonical_f32(point[1]);
        let norm = self.normalized();
        let cx = px.clamp(norm.min[0], norm.max[0]);
        let cy = py.clamp(norm.min[1], norm.max[1]);
        let dx = px - cx;
        let dy = py - cy;
        let dist = (dx * dx + dy * dy).sqrt();
        canonical_f32(dist)
    }
}

/// Configuration for [`VirtualCursorSnapRouter`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VirtualCursorConfig {
    pub viewport_size: [f32; 2],
    pub inner_deadzone: f32,
    pub outer_deadzone: f32,
    pub response_exponent: f32,
    pub max_speed_px_per_sec: f32,
    pub snap_radius_px: f32,
    pub snap_slowdown_factor: f32,
    pub magnet_pull_strength: f32,
    pub dpad_cone_half_angle_deg: f32,
}

impl Default for VirtualCursorConfig {
    fn default() -> Self {
        Self {
            viewport_size: [DEFAULT_VIEWPORT_WIDTH, DEFAULT_VIEWPORT_HEIGHT],
            inner_deadzone: DEFAULT_INNER_DEADZONE,
            outer_deadzone: DEFAULT_OUTER_DEADZONE,
            response_exponent: DEFAULT_RESPONSE_EXPONENT,
            max_speed_px_per_sec: DEFAULT_MAX_SPEED_PX_PER_SEC,
            snap_radius_px: DEFAULT_SNAP_RADIUS_PX,
            snap_slowdown_factor: DEFAULT_SNAP_SLOWDOWN_FACTOR,
            magnet_pull_strength: DEFAULT_MAGNET_PULL_STRENGTH,
            dpad_cone_half_angle_deg: DEFAULT_DPAD_CONE_HALF_ANGLE_DEG,
        }
    }
}

impl VirtualCursorConfig {
    /// Returns a sanitized copy with all non-finite or out-of-range parameters safely clamped.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let vw = sanitize_non_negative(self.viewport_size[0], 0.0);
        let vh = sanitize_non_negative(self.viewport_size[1], 0.0);

        let inner_deadzone = if self.inner_deadzone.is_finite() {
            canonical_f32(self.inner_deadzone.clamp(0.0, 1.0))
        } else {
            DEFAULT_INNER_DEADZONE
        };
        let outer_deadzone = if self.outer_deadzone.is_finite() {
            canonical_f32(self.outer_deadzone.clamp(0.0, 1.0))
        } else {
            DEFAULT_OUTER_DEADZONE
        };

        let response_exponent =
            if self.response_exponent.is_finite() && self.response_exponent > 0.0 {
                canonical_f32(
                    self.response_exponent
                        .clamp(MIN_RESPONSE_EXPONENT, MAX_RESPONSE_EXPONENT),
                )
            } else {
                1.0
            };

        let max_speed_px_per_sec = sanitize_non_negative(self.max_speed_px_per_sec, 0.0);
        let snap_radius_px = sanitize_non_negative(self.snap_radius_px, 0.0);

        let snap_slowdown_factor = if self.snap_slowdown_factor.is_finite() {
            canonical_f32(self.snap_slowdown_factor.clamp(0.0, 1.0))
        } else {
            1.0
        };

        let magnet_pull_strength = sanitize_non_negative(self.magnet_pull_strength, 0.0);

        let dpad_cone_half_angle_deg = if self.dpad_cone_half_angle_deg.is_finite() {
            canonical_f32(
                self.dpad_cone_half_angle_deg
                    .clamp(MIN_DPAD_CONE_HALF_ANGLE_DEG, MAX_DPAD_CONE_HALF_ANGLE_DEG),
            )
        } else {
            DEFAULT_DPAD_CONE_HALF_ANGLE_DEG
        };

        Self {
            viewport_size: [vw, vh],
            inner_deadzone,
            outer_deadzone,
            response_exponent,
            max_speed_px_per_sec,
            snap_radius_px,
            snap_slowdown_factor,
            magnet_pull_strength,
            dpad_cone_half_angle_deg,
        }
    }
}

/// Per-frame gamepad input sample fed into [`VirtualCursorSnapRouter::step`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CursorInputSample {
    pub stick: [f32; 2],
    pub dpad_dir: Option<CardinalDir>,
    pub dt_sec: f32,
}

/// Deterministic output produced for each [`VirtualCursorSnapRouter::step`] invocation.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct VirtualCursorFrameOutput {
    pub position: [f32; 2],
    pub velocity: [f32; 2],
    pub snapped_target: Option<SnapTargetId>,
    pub in_snap_slowdown_zone: bool,
    pub dpad_jumped: bool,
}

/// Evaluates radial deadzone remapping (`[inner_deadzone, outer_deadzone] -> [0, 1]`)
/// followed by power response curve (`t^response_exponent`) while preserving unit direction.
///
/// Non-finite inputs or degenerate deadzone intervals (`inner_deadzone >= outer_deadzone`)
/// safely return `[0.0, 0.0]`.
#[must_use]
pub fn evaluate_radial_stick_response(
    raw_stick: [f32; 2],
    inner_deadzone: f32,
    outer_deadzone: f32,
    response_exponent: f32,
) -> [f32; 2] {
    if !raw_stick[0].is_finite() || !raw_stick[1].is_finite() {
        return [0.0, 0.0];
    }
    if !inner_deadzone.is_finite() || !outer_deadzone.is_finite() {
        return [0.0, 0.0];
    }
    let inner = inner_deadzone.clamp(0.0, 1.0);
    let outer = outer_deadzone.clamp(0.0, 1.0);
    let span = outer - inner;
    if span <= 0.0 {
        return [0.0, 0.0];
    }

    let x = canonical_f32(raw_stick[0]);
    let y = canonical_f32(raw_stick[1]);
    let mag_sq = x * x + y * y;
    if !mag_sq.is_finite() || mag_sq <= 0.0 {
        return [0.0, 0.0];
    }
    let mag = mag_sq.sqrt();
    if !mag.is_finite() || mag <= inner {
        return [0.0, 0.0];
    }

    let dir_x = x / mag;
    let dir_y = y / mag;
    let normalized_mag = ((mag - inner) / span).clamp(0.0, 1.0);
    let exp = if response_exponent.is_finite() && response_exponent > 0.0 {
        response_exponent.clamp(MIN_RESPONSE_EXPONENT, MAX_RESPONSE_EXPONENT)
    } else {
        1.0
    };
    let curved_mag = normalized_mag.powf(exp);
    if !curved_mag.is_finite() {
        return [0.0, 0.0];
    }

    [
        canonical_f32(dir_x * curved_mag),
        canonical_f32(dir_y * curved_mag),
    ]
}

#[derive(Debug, Clone, Copy)]
struct VirtualCursorPieSnapshot {
    config: VirtualCursorConfig,
}

/// Deterministic gamepad virtual cursor router supporting radial deadzone curves,
/// AABB magnetic slowdown/pull snapping, and screen-space D-Pad cone jumps.
#[derive(Debug, Clone)]
pub struct VirtualCursorSnapRouter {
    config: VirtualCursorConfig,
    position: [f32; 2],
    velocity: [f32; 2],
    snapped_target: Option<SnapTargetId>,
    in_snap_slowdown_zone: bool,
    targets: BTreeMap<SnapTargetId, SnapTargetRect>,
    frame_index: u64,
    pie_snapshot: Option<VirtualCursorPieSnapshot>,
}

impl Default for VirtualCursorSnapRouter {
    fn default() -> Self {
        Self::new(VirtualCursorConfig::default())
    }
}

impl VirtualCursorSnapRouter {
    /// Creates a new router with cursor centered in the sanitized viewport.
    #[must_use]
    pub fn new(config: VirtualCursorConfig) -> Self {
        let sanitized = config.sanitized();
        let center = viewport_center(sanitized.viewport_size);
        Self {
            config: sanitized,
            position: center,
            velocity: [0.0, 0.0],
            snapped_target: None,
            in_snap_slowdown_zone: false,
            targets: BTreeMap::new(),
            frame_index: 0,
            pie_snapshot: None,
        }
    }

    /// Returns the active sanitized configuration.
    #[must_use]
    pub const fn config(&self) -> VirtualCursorConfig {
        self.config
    }

    /// Replaces the active configuration (sanitized) and re-clamps the cursor inside the viewport.
    pub fn set_config(&mut self, config: VirtualCursorConfig) {
        self.config = config.sanitized();
        self.position = clamp_to_viewport(self.position, self.config.viewport_size);
    }

    /// Updates only the viewport size (sanitized) and re-clamps the cursor inside the viewport.
    pub fn set_viewport_size(&mut self, viewport_size: [f32; 2]) {
        self.config.viewport_size = [
            sanitize_non_negative(viewport_size[0], 0.0),
            sanitize_non_negative(viewport_size[1], 0.0),
        ];
        self.position = clamp_to_viewport(self.position, self.config.viewport_size);
    }

    /// Returns the current canonicalized cursor coordinates in viewport pixels.
    #[must_use]
    pub const fn position(&self) -> [f32; 2] {
        self.position
    }

    /// Moves the cursor to `position`, replacing non-finite components with `0.0` and clamping to the viewport.
    pub fn set_position(&mut self, position: [f32; 2]) {
        let safe = [canonical_f32(position[0]), canonical_f32(position[1])];
        self.position = clamp_to_viewport(safe, self.config.viewport_size);
    }

    /// Returns the last computed logical cursor velocity in pixels per second.
    #[must_use]
    pub const fn velocity(&self) -> [f32; 2] {
        self.velocity
    }

    /// Returns the currently snapped target identifier, if any.
    #[must_use]
    pub const fn snapped_target(&self) -> Option<SnapTargetId> {
        self.snapped_target
    }

    /// Returns `true` when the cursor is currently inside a magnetic slowdown/snap zone.
    #[must_use]
    pub const fn in_snap_slowdown_zone(&self) -> bool {
        self.in_snap_slowdown_zone
    }

    /// Returns the number of processed frames since initialization or reset.
    #[must_use]
    pub const fn frame_index(&self) -> u64 {
        self.frame_index
    }

    /// Inserts or updates a snap target after normalizing its AABB bounds.
    pub fn upsert_target(&mut self, target: SnapTargetRect) {
        let normalized = target.normalized();
        self.targets.insert(normalized.id, normalized);
    }

    /// Removes a snap target by identifier and clears active snap state if it referenced that target.
    pub fn remove_target(&mut self, id: SnapTargetId) -> Option<SnapTargetRect> {
        let removed = self.targets.remove(&id);
        if self.snapped_target == Some(id) {
            self.snapped_target = None;
            self.in_snap_slowdown_zone = false;
        }
        removed
    }

    /// Removes all registered snap targets and clears active snap state.
    pub fn clear_targets(&mut self) {
        self.targets.clear();
        self.snapped_target = None;
        self.in_snap_slowdown_zone = false;
    }

    /// Returns a reference to a registered target by identifier.
    #[must_use]
    pub fn target(&self, id: SnapTargetId) -> Option<&SnapTargetRect> {
        self.targets.get(&id)
    }

    /// Returns the deterministic ordered map of registered snap targets.
    #[must_use]
    pub const fn targets(&self) -> &BTreeMap<SnapTargetId, SnapTargetRect> {
        &self.targets
    }

    /// Returns the count of registered snap targets.
    #[must_use]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    /// Resets runtime state back to initial conditions (centered cursor, cleared targets/velocity/frame index).
    pub fn reset(&mut self) {
        self.position = viewport_center(self.config.viewport_size);
        self.velocity = [0.0, 0.0];
        self.snapped_target = None;
        self.in_snap_slowdown_zone = false;
        self.targets.clear();
        self.frame_index = 0;
    }

    /// Advances the virtual cursor by one deterministic frame.
    pub fn step(&mut self, sample: CursorInputSample) -> VirtualCursorFrameOutput {
        self.position = clamp_to_viewport(self.position, self.config.viewport_size);

        if let Some(dir) = sample.dpad_dir
            && let Some(target) = self.find_best_dpad_target(dir)
        {
            let target_center = clamp_to_viewport(target.center(), self.config.viewport_size);
            self.position = target_center;
            self.velocity = [0.0, 0.0];
            self.snapped_target = Some(target.id);
            self.in_snap_slowdown_zone = true;
            self.frame_index = self.frame_index.saturating_add(1);
            return VirtualCursorFrameOutput {
                position: self.position,
                velocity: self.velocity,
                snapped_target: self.snapped_target,
                in_snap_slowdown_zone: self.in_snap_slowdown_zone,
                dpad_jumped: true,
            };
        }

        let dt = sanitize_non_negative(sample.dt_sec, 0.0);
        let stick_resp = evaluate_radial_stick_response(
            sample.stick,
            self.config.inner_deadzone,
            self.config.outer_deadzone,
            self.config.response_exponent,
        );

        let pre_snap = self.find_best_snap_target(self.position);
        let base_vel = [
            canonical_f32(stick_resp[0] * self.config.max_speed_px_per_sec),
            canonical_f32(stick_resp[1] * self.config.max_speed_px_per_sec),
        ];

        let (logical_vel, next_pos) = if let Some(target) = pre_snap {
            let slowed_vel = [
                canonical_f32(base_vel[0] * self.config.snap_slowdown_factor),
                canonical_f32(base_vel[1] * self.config.snap_slowdown_factor),
            ];
            if dt > 0.0 {
                let center = target.center();
                let to_center_x = center[0] - self.position[0];
                let to_center_y = center[1] - self.position[1];
                let pull_ratio = (self.config.magnet_pull_strength * dt).clamp(0.0, 1.0);
                let pull_dx = to_center_x * pull_ratio;
                let pull_dy = to_center_y * pull_ratio;
                let pull_vx = canonical_f32(pull_dx / dt);
                let pull_vy = canonical_f32(pull_dy / dt);
                let combined_vel = [
                    canonical_f32(slowed_vel[0] + pull_vx),
                    canonical_f32(slowed_vel[1] + pull_vy),
                ];
                let candidate_pos = [
                    self.position[0] + slowed_vel[0] * dt + pull_dx,
                    self.position[1] + slowed_vel[1] * dt + pull_dy,
                ];
                (combined_vel, candidate_pos)
            } else {
                ([0.0, 0.0], self.position)
            }
        } else if dt > 0.0 {
            let candidate_pos = [
                self.position[0] + base_vel[0] * dt,
                self.position[1] + base_vel[1] * dt,
            ];
            (base_vel, candidate_pos)
        } else {
            ([0.0, 0.0], self.position)
        };

        self.position = clamp_to_viewport(next_pos, self.config.viewport_size);
        self.velocity = [canonical_f32(logical_vel[0]), canonical_f32(logical_vel[1])];

        let post_snap = self.find_best_snap_target(self.position);
        self.snapped_target = post_snap.map(|t| t.id);
        self.in_snap_slowdown_zone = post_snap.is_some();
        self.frame_index = self.frame_index.saturating_add(1);

        VirtualCursorFrameOutput {
            position: self.position,
            velocity: self.velocity,
            snapped_target: self.snapped_target,
            in_snap_slowdown_zone: self.in_snap_slowdown_zone,
            dpad_jumped: false,
        }
    }

    /// Writes the domain-separated deterministic state representation into `hasher`.
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(VIRTUAL_CURSOR_SNAP_HASH_DOMAIN);
        hasher.write_f32(self.config.viewport_size[0]);
        hasher.write_f32(self.config.viewport_size[1]);
        hasher.write_f32(self.config.inner_deadzone);
        hasher.write_f32(self.config.outer_deadzone);
        hasher.write_f32(self.config.response_exponent);
        hasher.write_f32(self.config.max_speed_px_per_sec);
        hasher.write_f32(self.config.snap_radius_px);
        hasher.write_f32(self.config.snap_slowdown_factor);
        hasher.write_f32(self.config.magnet_pull_strength);
        hasher.write_f32(self.config.dpad_cone_half_angle_deg);

        hasher.write_u64(self.frame_index);
        hasher.write_f32(self.position[0]);
        hasher.write_f32(self.position[1]);
        hasher.write_f32(self.velocity[0]);
        hasher.write_f32(self.velocity[1]);

        match self.snapped_target {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_u64(id.0);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_bool(self.in_snap_slowdown_zone);

        hasher.write_u64(self.targets.len() as u64);
        for (&id, rect) in &self.targets {
            hasher.write_u64(id.0);
            hasher.write_f32(rect.min[0]);
            hasher.write_f32(rect.min[1]);
            hasher.write_f32(rect.max[0]);
            hasher.write_f32(rect.max[1]);
            hasher.write_i32(i32::from(rect.priority));
            hasher.write_bool(rect.enabled);
        }
    }

    /// Computes a domain-separated BLAKE3 digest of the full router state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn find_best_snap_target(&self, point: [f32; 2]) -> Option<SnapTargetRect> {
        let radius = self.config.snap_radius_px;
        let mut best: Option<(SnapTargetRect, f32)> = None;

        for target in self.targets.values() {
            if !target.enabled {
                continue;
            }
            let dist = target.distance_to_point(point);
            if dist > radius {
                continue;
            }

            let is_better = match best {
                None => true,
                Some((best_target, best_dist)) => {
                    compare_snap_candidates(target, dist, &best_target, best_dist) == Ordering::Less
                }
            };

            if is_better {
                best = Some((*target, dist));
            }
        }

        best.map(|(target, _)| target)
    }

    fn find_best_dpad_target(&self, dir: CardinalDir) -> Option<SnapTargetRect> {
        let axis = dir.unit_vector();
        let min_cos = self.config.dpad_cone_half_angle_deg.to_radians().cos();
        let mut best: Option<(SnapTargetRect, f32)> = None;

        for target in self.targets.values() {
            if !target.enabled {
                continue;
            }
            if self.snapped_target == Some(target.id) {
                continue;
            }

            let center = target.center();
            let dx = center[0] - self.position[0];
            let dy = center[1] - self.position[1];
            let primary = dx * axis[0] + dy * axis[1];
            if !primary.is_finite() || primary <= DPAD_PRIMARY_EPSILON {
                continue;
            }

            let dist = (dx * dx + dy * dy).sqrt();
            if !dist.is_finite() || dist <= DPAD_PRIMARY_EPSILON {
                continue;
            }

            let cos_angle = primary / dist;
            if cos_angle + DPAD_COS_EPSILON < min_cos {
                continue;
            }

            let lateral = (dx * axis[1] - dy * axis[0]).abs();
            let weighted_dist = canonical_f32(primary + DPAD_LATERAL_PENALTY_WEIGHT * lateral);

            let is_better = match best {
                None => true,
                Some((best_target, best_score)) => {
                    compare_dpad_candidates(target, weighted_dist, &best_target, best_score)
                        == Ordering::Less
                }
            };

            if is_better {
                best = Some((*target, weighted_dist));
            }
        }

        best.map(|(target, _)| target)
    }
}

impl PieParticipant for VirtualCursorSnapRouter {
    fn participant_name(&self) -> &'static str {
        "virtual_cursor_snap"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(VirtualCursorPieSnapshot {
            config: self.config,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(snapshot) = self.pie_snapshot {
            self.config = snapshot.config;
        }
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
        }
        self.reset();
    }

    fn state_hash(&self) -> [u8; 32] {
        VirtualCursorSnapRouter::state_hash(self)
    }
}

fn compare_snap_candidates(
    lhs: &SnapTargetRect,
    lhs_dist: f32,
    rhs: &SnapTargetRect,
    rhs_dist: f32,
) -> Ordering {
    Reverse(lhs.priority)
        .cmp(&Reverse(rhs.priority))
        .then_with(|| lhs_dist.total_cmp(&rhs_dist))
        .then_with(|| lhs.id.cmp(&rhs.id))
}

fn compare_dpad_candidates(
    lhs: &SnapTargetRect,
    lhs_weighted_dist: f32,
    rhs: &SnapTargetRect,
    rhs_weighted_dist: f32,
) -> Ordering {
    lhs_weighted_dist
        .total_cmp(&rhs_weighted_dist)
        .then_with(|| Reverse(lhs.priority).cmp(&Reverse(rhs.priority)))
        .then_with(|| lhs.id.cmp(&rhs.id))
}

fn sanitize_non_negative(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        canonical_f32(value)
    } else {
        canonical_f32(fallback)
    }
}

fn viewport_center(viewport_size: [f32; 2]) -> [f32; 2] {
    [
        canonical_f32(viewport_size[0] * 0.5),
        canonical_f32(viewport_size[1] * 0.5),
    ]
}

fn clamp_to_viewport(point: [f32; 2], viewport_size: [f32; 2]) -> [f32; 2] {
    let px = canonical_f32(point[0]);
    let py = canonical_f32(point[1]);
    let max_x = sanitize_non_negative(viewport_size[0], 0.0);
    let max_y = sanitize_non_negative(viewport_size[1], 0.0);
    [
        canonical_f32(px.clamp(0.0, max_x)),
        canonical_f32(py.clamp(0.0, max_y)),
    ]
}
