//! L3 pure-data debug visualization wireframe bridge (preserving L1 zero cross-dependency).
//!
//! Submits deterministic wireframe geometry from physics KCC, camera spring arm,
//! 3D NavMesh + `AnimationLink`, and integer 2D FlowField subsystems into
//! [`DebugWireframeQueue`]. Compatible with `--no-default-features` via
//! [`DebugVizBridgeToggles`], with optional conversion to/from
//! `unbound_engine_inspector::DebugVizToggles` when `debug-overlay` or `editor` is enabled.

use unbound_engine_core::Vec3;
use unbound_engine_nav::{FlowFieldGrid, GridCoord, NavMeshAsset};
use unbound_engine_physics::{KccConfig, KccState};
use unbound_engine_render::{DebugWireframeQueue, SpringArmState};

const KCC_GROUNDED_COLOR: [f32; 4] = [0.2, 0.95, 0.35, 1.0];
const KCC_SLIDING_COLOR: [f32; 4] = [1.0, 0.55, 0.15, 1.0];
const KCC_AIRBORNE_COLOR: [f32; 4] = [0.25, 0.75, 1.0, 1.0];
const KCC_NORMAL_COLOR: [f32; 4] = [0.95, 0.95, 0.2, 1.0];
const KCC_PLATFORM_DELTA_COLOR: [f32; 4] = [1.0, 0.25, 0.85, 1.0];

const SPRING_DESIRED_COLOR: [f32; 4] = [0.35, 0.75, 1.0, 0.75];
const SPRING_PROBE_COLOR: [f32; 4] = [0.2, 0.95, 0.45, 1.0];
const SPRING_OCCLUDED_COLOR: [f32; 4] = [1.0, 0.2, 0.2, 1.0];
const SPRING_HIT_MARKER_COLOR: [f32; 4] = [1.0, 0.35, 0.15, 1.0];

const NAVMESH_POLY_COLOR: [f32; 4] = [0.15, 0.85, 0.75, 1.0];
const NAVMESH_LINK_START_COLOR: [f32; 4] = [1.0, 0.8, 0.15, 1.0];
const NAVMESH_LINK_END_COLOR: [f32; 4] = [1.0, 0.45, 0.15, 1.0];
const NAVMESH_LINK_ARROW_COLOR: [f32; 4] = [1.0, 0.75, 0.1, 1.0];
const NAVMESH_LINK_REVERSE_ARROW_COLOR: [f32; 4] = [1.0, 0.55, 0.2, 1.0];

const FLOW_ARROW_COLOR: [f32; 4] = [0.2, 0.85, 1.0, 1.0];
const FLOW_GOAL_COLOR: [f32; 4] = [0.2, 1.0, 0.35, 1.0];
const FLOW_BLOCKED_COLOR: [f32; 4] = [1.0, 0.2, 0.2, 1.0];
const FLOW_UNREACHABLE_COLOR: [f32; 4] = [0.95, 0.55, 0.15, 1.0];

/// Pure-data debug visualization toggles for the L3 wireframe bridge.
///
/// Mirrors `unbound_engine_inspector::DebugVizToggles` without requiring the
/// optional `unbound-engine-inspector` dependency when `debug-overlay` and
/// `editor` features are disabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DebugVizBridgeToggles {
    /// Enables KCC capsule, ground normal arrow, and dynamic platform delta vector wireframes.
    pub physics_kcc: bool,
    /// Enables camera spring-arm desired segment, collision probe sphere, and occlusion hit marker.
    pub camera_arm: bool,
    /// Enables NavMesh polygon outlines and `AnimationLink` jump arrows.
    pub navmesh: bool,
    /// Enables sampled integer FlowField direction arrows and blocked/unreachable cell markers.
    pub flow_field: bool,
    /// Enables skinned mesh bounding volume visualization.
    pub skin_bounds: bool,
}

impl DebugVizBridgeToggles {
    /// Creates a toggle set with all debug visualization flags disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            physics_kcc: false,
            camera_arm: false,
            navmesh: false,
            flow_field: false,
            skin_bounds: false,
        }
    }

    /// Creates a toggle set with all debug visualization flags enabled.
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            physics_kcc: true,
            camera_arm: true,
            navmesh: true,
            flow_field: true,
            skin_bounds: true,
        }
    }

    /// Returns `true` if any visualization toggle is currently enabled.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.physics_kcc || self.camera_arm || self.navmesh || self.flow_field || self.skin_bounds
    }

    /// Resets all toggles back to `false` (PIE zero-leak guarantee).
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
impl From<unbound_engine_inspector::DebugVizToggles> for DebugVizBridgeToggles {
    fn from(toggles: unbound_engine_inspector::DebugVizToggles) -> Self {
        Self {
            physics_kcc: toggles.physics_kcc,
            camera_arm: toggles.camera_arm,
            navmesh: toggles.navmesh,
            flow_field: toggles.flow_field,
            skin_bounds: toggles.skin_bounds,
        }
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
impl From<DebugVizBridgeToggles> for unbound_engine_inspector::DebugVizToggles {
    fn from(toggles: DebugVizBridgeToggles) -> Self {
        Self {
            physics_kcc: toggles.physics_kcc,
            camera_arm: toggles.camera_arm,
            navmesh: toggles.navmesh,
            flow_field: toggles.flow_field,
            skin_bounds: toggles.skin_bounds,
        }
    }
}

/// Input parameters for emitting KCC debug wireframes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KccDebugVizParams {
    /// World-space center of the upright Y-axis KCC capsule.
    pub center: Vec3,
    /// Cylinder half-height of the KCC capsule (meters).
    pub half_height: f32,
    /// Hemisphere radius of the KCC capsule (meters).
    pub radius: f32,
    /// Optional world-space ground contact normal (defaults to `KccConfig::up` when grounded).
    pub ground_normal: Option<Vec3>,
}

/// Input parameters for emitting camera spring-arm debug wireframes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmDebugVizParams {
    /// World-space pivot anchor of the spring arm.
    pub anchor: Vec3,
    /// Direction vector from the anchor toward the camera (normalized internally).
    pub arm_direction: Vec3,
    /// Optional explicit occlusion hit distance along `arm_direction`.
    pub occlusion_hit_distance: Option<f32>,
}

/// Pure-data descriptor of a NavMesh `AnimationLink` for wireframe visualization.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavAnimationLinkViz {
    /// World-space start edge endpoints `(a, b)`.
    pub start_edge: (Vec3, Vec3),
    /// World-space end edge endpoints `(a, b)`.
    pub end_edge: (Vec3, Vec3),
    /// Whether agents may traverse the link in both directions.
    pub bidirectional: bool,
}

/// Configuration for sampled integer 2D FlowField debug wireframe emission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlowFieldDebugVizConfig {
    /// World-space Y elevation at which the XZ flow field wireframes are drawn.
    pub elevation_y: f32,
    /// Deterministic cell sampling stride (`1` = every cell, `2` = every 2nd cell, etc.).
    pub sample_stride: u32,
}

impl Default for FlowFieldDebugVizConfig {
    fn default() -> Self {
        Self {
            elevation_y: 0.05,
            sample_stride: 1,
        }
    }
}

/// Submits KCC debug wireframes (capsule, ground normal arrow, and dynamic platform delta vector).
///
/// Writes zero vertices when `toggles.physics_kcc` is `false` or when inputs are non-finite.
/// Returns the number of [`unbound_engine_render::LineVertex`] entries appended to `queue`.
pub fn emit_kcc_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &DebugVizBridgeToggles,
    params: &KccDebugVizParams,
    config: &KccConfig,
    state: &KccState,
) -> usize {
    if !toggles.physics_kcc || !queue.is_enabled() {
        return 0;
    }
    if !params.center.is_finite()
        || !params.half_height.is_finite()
        || params.half_height < 0.0
        || !params.radius.is_finite()
        || params.radius <= 1e-5
    {
        return 0;
    }

    let before = queue.vertices().len();
    let capsule_color = if state.is_sliding_down_slope {
        KCC_SLIDING_COLOR
    } else if state.grounded {
        KCC_GROUNDED_COLOR
    } else {
        KCC_AIRBORNE_COLOR
    };

    queue.capsule_wireframe(
        params.center,
        params.half_height,
        params.radius,
        capsule_color,
    );

    if state.grounded {
        let up = if config.up.is_finite() {
            config.up.try_normalize().unwrap_or(Vec3::Y)
        } else {
            Vec3::Y
        };
        let normal = params
            .ground_normal
            .filter(|n| n.is_finite())
            .and_then(|n| n.try_normalize())
            .unwrap_or(up);
        let foot = params.center - up * (params.half_height + params.radius);
        let normal_end = foot + normal * 0.75;
        if foot.is_finite() && normal_end.is_finite() {
            queue.arrow(foot, normal_end, 0.18, KCC_NORMAL_COLOR);
        }
    }

    let delta = state.last_platform_delta;
    if delta.is_finite() && delta.length_squared() > 1e-8 {
        let delta_end = params.center + delta;
        if delta_end.is_finite() {
            let head_len = (delta.length() * 0.25).clamp(0.08, 0.30);
            queue.arrow(params.center, delta_end, head_len, KCC_PLATFORM_DELTA_COLOR);
        }
    }

    queue.vertices().len().saturating_sub(before)
}

/// Submits camera spring-arm debug wireframes (desired arm segment, collision probe sphere,
/// and occlusion hit point marker).
///
/// Writes zero vertices when `toggles.camera_arm` is `false` or when inputs are non-finite.
/// Returns the number of [`unbound_engine_render::LineVertex`] entries appended to `queue`.
pub fn emit_spring_arm_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &DebugVizBridgeToggles,
    spring_arm: &SpringArmState,
    params: &SpringArmDebugVizParams,
) -> usize {
    if !toggles.camera_arm || !queue.is_enabled() {
        return 0;
    }
    if !params.anchor.is_finite() || !params.arm_direction.is_finite() {
        return 0;
    }
    let Some(dir) = params.arm_direction.try_normalize() else {
        return 0;
    };

    let cfg = spring_arm.config();
    let desired_len = cfg.desired_arm_len;
    let current_len = spring_arm.current_arm_len();
    if !desired_len.is_finite()
        || desired_len <= 1e-5
        || !current_len.is_finite()
        || current_len < 0.0
    {
        return 0;
    }

    let desired_tip = params.anchor + dir * desired_len;
    let actual_tip = params.anchor + dir * current_len;
    if !desired_tip.is_finite() || !actual_tip.is_finite() {
        return 0;
    }

    let before = queue.vertices().len();
    queue.line(params.anchor, desired_tip, SPRING_DESIRED_COLOR);
    queue.sphere_wireframe(actual_tip, cfg.probe_radius, 12, SPRING_PROBE_COLOR);

    let hit_dist = params
        .occlusion_hit_distance
        .filter(|d| d.is_finite() && *d >= 0.0 && *d <= desired_len)
        .or_else(|| (current_len + 1e-3 < desired_len).then_some(current_len));

    if let Some(hit_d) = hit_dist {
        let hit_point = params.anchor + dir * hit_d;
        if hit_point.is_finite() {
            queue.line(hit_point, desired_tip, SPRING_OCCLUDED_COLOR);
            let marker = (cfg.probe_radius * 0.6).clamp(0.08, 0.35);
            queue.line(
                hit_point - Vec3::X * marker,
                hit_point + Vec3::X * marker,
                SPRING_HIT_MARKER_COLOR,
            );
            queue.line(
                hit_point - Vec3::Y * marker,
                hit_point + Vec3::Y * marker,
                SPRING_HIT_MARKER_COLOR,
            );
            queue.line(
                hit_point - Vec3::Z * marker,
                hit_point + Vec3::Z * marker,
                SPRING_HIT_MARKER_COLOR,
            );
        }
    }

    queue.vertices().len().saturating_sub(before)
}

/// Submits NavMesh polygon boundary outlines and `AnimationLink` traversal arrows.
///
/// Writes zero vertices when `toggles.navmesh` is `false`.
/// Returns the number of [`unbound_engine_render::LineVertex`] entries appended to `queue`.
pub fn emit_navmesh_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &DebugVizBridgeToggles,
    navmesh: &NavMeshAsset,
    animation_links: &[NavAnimationLinkViz],
    y_lift: f32,
) -> usize {
    if !toggles.navmesh || !queue.is_enabled() {
        return 0;
    }

    let before = queue.vertices().len();
    let lift = if y_lift.is_finite() {
        Vec3::Y * y_lift
    } else {
        Vec3::ZERO
    };

    let mut poly_scratch: Vec<Vec3> = Vec::new();
    for poly in &navmesh.polygons {
        poly_scratch.clear();
        let mut valid = true;
        for &idx in poly {
            let Some(&vert) = navmesh.vertices.get(idx as usize) else {
                valid = false;
                break;
            };
            let lifted = vert + lift;
            if !lifted.is_finite() {
                valid = false;
                break;
            }
            poly_scratch.push(lifted);
        }
        if valid && poly_scratch.len() >= 3 {
            queue.polygon_outline(&poly_scratch, NAVMESH_POLY_COLOR);
        }
    }

    for link in animation_links {
        let (s0, s1) = link.start_edge;
        let (e0, e1) = link.end_edge;
        if !s0.is_finite() || !s1.is_finite() || !e0.is_finite() || !e1.is_finite() {
            continue;
        }
        let ls0 = s0 + lift;
        let ls1 = s1 + lift;
        let le0 = e0 + lift;
        let le1 = e1 + lift;
        if !ls0.is_finite() || !ls1.is_finite() || !le0.is_finite() || !le1.is_finite() {
            continue;
        }

        queue.line(ls0, ls1, NAVMESH_LINK_START_COLOR);
        queue.line(le0, le1, NAVMESH_LINK_END_COLOR);

        let start_mid = (ls0 + ls1) * 0.5;
        let end_mid = (le0 + le1) * 0.5;
        let span = (end_mid - start_mid).length();
        if span.is_finite() && span > 1e-5 {
            let head_len = (span * 0.2).clamp(0.12, 0.45);
            queue.arrow(start_mid, end_mid, head_len, NAVMESH_LINK_ARROW_COLOR);
            if link.bidirectional {
                let rev_offset = Vec3::Y * 0.08;
                queue.arrow(
                    end_mid + rev_offset,
                    start_mid + rev_offset,
                    head_len,
                    NAVMESH_LINK_REVERSE_ARROW_COLOR,
                );
            }
        }
    }

    queue.vertices().len().saturating_sub(before)
}

/// Submits sampled integer 2D FlowField direction arrows and blocked/unreachable cell markers.
///
/// Writes zero vertices when `toggles.flow_field` is `false`.
/// Returns the number of [`unbound_engine_render::LineVertex`] entries appended to `queue`.
pub fn emit_flow_field_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &DebugVizBridgeToggles,
    grid: &FlowFieldGrid,
    config: &FlowFieldDebugVizConfig,
) -> usize {
    if !toggles.flow_field || !queue.is_enabled() {
        return 0;
    }

    let cell_size = grid.cell_size();
    if !cell_size.is_finite() || cell_size <= 1e-5 {
        return 0;
    }
    let y = if config.elevation_y.is_finite() {
        config.elevation_y
    } else {
        0.0
    };
    let stride = config.sample_stride.max(1);

    let before = queue.vertices().len();
    let marker_half = cell_size * 0.32;
    let arrow_half_len = cell_size * 0.35;
    let arrow_head = (cell_size * 0.18).clamp(0.05, cell_size * 0.4);
    let goal_radius = cell_size * 0.28;

    let mut gy = 0_u32;
    while gy < grid.height() {
        let mut gx = 0_u32;
        while gx < grid.width() {
            let coord = GridCoord::new(gx, gy);
            if let Some(center_2d) = grid.grid_to_world_center(coord)
                && center_2d.is_finite()
            {
                let center = Vec3::new(center_2d.x, y, center_2d.y);
                let walkable = grid.is_walkable(coord);
                let reachable = grid.is_reachable(coord);

                if !walkable || !reachable {
                    let color = if !walkable {
                        FLOW_BLOCKED_COLOR
                    } else {
                        FLOW_UNREACHABLE_COLOR
                    };
                    queue.line(
                        center + Vec3::new(-marker_half, 0.0, -marker_half),
                        center + Vec3::new(marker_half, 0.0, marker_half),
                        color,
                    );
                    queue.line(
                        center + Vec3::new(-marker_half, 0.0, marker_half),
                        center + Vec3::new(marker_half, 0.0, -marker_half),
                        color,
                    );
                } else if let Some(dir) = grid.flow_dir(coord) {
                    if !dir.is_zero() {
                        let v2 = dir.to_vec2();
                        let dir_3d = Vec3::new(v2.x, 0.0, v2.y);
                        let start = center - dir_3d * (arrow_half_len * 0.5);
                        let end = center + dir_3d * arrow_half_len;
                        queue.arrow(start, end, arrow_head, FLOW_ARROW_COLOR);
                    } else {
                        let diamond = [
                            center + Vec3::new(goal_radius, 0.0, 0.0),
                            center + Vec3::new(0.0, 0.0, goal_radius),
                            center + Vec3::new(-goal_radius, 0.0, 0.0),
                            center + Vec3::new(0.0, 0.0, -goal_radius),
                        ];
                        queue.polygon_outline(&diamond, FLOW_GOAL_COLOR);
                    }
                }
            }
            gx = gx.saturating_add(stride);
        }
        gy = gy.saturating_add(stride);
    }

    queue.vertices().len().saturating_sub(before)
}
