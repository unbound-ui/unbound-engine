use unbound_engine_core::Vec3;
use unbound_engine_nav::{FlowFieldGrid, GridCoord, NavMeshAsset};
use unbound_engine_physics::{KccConfig, KccState};
use unbound_engine_render::{
    DdgiCascadeConfig, DebugWireframeQueue, RetainedR4RenderState, RetainedR5RenderState,
    Sh9VolumeDescInput, SpringArmState,
};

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

const SH9_VOLUME_BOUNDS_COLOR: [f32; 4] = [0.35, 0.9, 1.0, 1.0];
const SH9_VOLUME_BLEND_SHELL_COLOR: [f32; 4] = [0.25, 0.6, 0.95, 0.65];
const SH9_PROBE_MARKER_COLOR: [f32; 4] = [1.0, 0.85, 0.25, 1.0];

const DDGI_CASCADE_BOUNDS_COLOR: [f32; 4] = [0.45, 0.95, 0.55, 1.0];
const DDGI_PROBE_ORIGIN_COLOR: [f32; 4] = [1.0, 0.75, 0.2, 1.0];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DebugVizBridgeToggles {
    pub physics_kcc: bool,
    pub camera_arm: bool,
    pub navmesh: bool,
    pub flow_field: bool,
    pub skin_bounds: bool,
}

impl DebugVizBridgeToggles {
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

    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.physics_kcc || self.camera_arm || self.navmesh || self.flow_field || self.skin_bounds
    }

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KccDebugVizParams {
    pub center: Vec3,
    pub half_height: f32,
    pub radius: f32,
    pub ground_normal: Option<Vec3>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmDebugVizParams {
    pub anchor: Vec3,
    pub arm_direction: Vec3,
    pub occlusion_hit_distance: Option<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavAnimationLinkViz {
    pub start_edge: (Vec3, Vec3),
    pub end_edge: (Vec3, Vec3),
    pub bidirectional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlowFieldDebugVizConfig {
    pub elevation_y: f32,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct R4DebugVizToggles {
    pub sh9_volumes: bool,
    pub sh9_probe_grid: bool,
    pub sh9_blend_shell: bool,
}

impl R4DebugVizToggles {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sh9_volumes: false,
            sh9_probe_grid: false,
            sh9_blend_shell: false,
        }
    }

    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            sh9_volumes: true,
            sh9_probe_grid: true,
            sh9_blend_shell: true,
        }
    }

    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.sh9_volumes || self.sh9_probe_grid || self.sh9_blend_shell
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sh9DebugVizConfig {
    pub probe_marker_radius: f32,
    pub max_probes_per_volume: usize,
}

impl Default for Sh9DebugVizConfig {
    fn default() -> Self {
        Self {
            probe_marker_radius: 0.12,
            max_probes_per_volume: 512,
        }
    }
}

fn emit_aabb_wireframe(queue: &mut DebugWireframeQueue, min: Vec3, max: Vec3, color: [f32; 4]) {
    let corners = [
        Vec3::new(min.x, min.y, min.z),
        Vec3::new(max.x, min.y, min.z),
        Vec3::new(max.x, max.y, min.z),
        Vec3::new(min.x, max.y, min.z),
        Vec3::new(min.x, min.y, max.z),
        Vec3::new(max.x, min.y, max.z),
        Vec3::new(max.x, max.y, max.z),
        Vec3::new(min.x, max.y, max.z),
    ];
    let edges: [(usize, usize); 12] = [
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 0),
        (4, 5),
        (5, 6),
        (6, 7),
        (7, 4),
        (0, 4),
        (1, 5),
        (2, 6),
        (3, 7),
    ];
    for (a, b) in edges {
        queue.line(corners[a], corners[b], color);
    }
}

pub fn emit_sh9_volume_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &R4DebugVizToggles,
    volume: &Sh9VolumeDescInput,
    config: &Sh9DebugVizConfig,
) -> usize {
    if !toggles.any_enabled() || !queue.is_enabled() {
        return 0;
    }

    let min = Vec3::from_array(volume.aabb_min);
    let max = Vec3::from_array(volume.aabb_max);
    if !min.is_finite() || !max.is_finite() || min.x >= max.x || min.y >= max.y || min.z >= max.z {
        return 0;
    }

    let before = queue.vertices().len();
    if toggles.sh9_volumes {
        emit_aabb_wireframe(queue, min, max, SH9_VOLUME_BOUNDS_COLOR);
    }

    if toggles.sh9_blend_shell && volume.blend_distance.is_finite() && volume.blend_distance > 1e-4
    {
        let pad = Vec3::splat(volume.blend_distance);
        let outer_min = min - pad;
        let outer_max = max + pad;
        if outer_min.is_finite() && outer_max.is_finite() {
            emit_aabb_wireframe(queue, outer_min, outer_max, SH9_VOLUME_BLEND_SHELL_COLOR);
        }
    }

    if toggles.sh9_probe_grid && config.max_probes_per_volume > 0 {
        let nx = volume.grid_dims[0];
        let ny = volume.grid_dims[1];
        let nz = volume.grid_dims[2];
        let marker = if config.probe_marker_radius.is_finite() && config.probe_marker_radius > 1e-4
        {
            config.probe_marker_radius
        } else {
            0.12
        };
        if nx > 0 && ny > 0 && nz > 0 {
            let total = (nx as usize)
                .saturating_mul(ny as usize)
                .saturating_mul(nz as usize);
            let stride = total.div_ceil(config.max_probes_per_volume).max(1);
            let extent = max - min;
            let mut linear_idx = 0usize;
            for iz in 0..nz {
                let tz = if nz == 1 {
                    0.5
                } else {
                    iz as f32 / (nz - 1) as f32
                };
                for iy in 0..ny {
                    let ty = if ny == 1 {
                        0.5
                    } else {
                        iy as f32 / (ny - 1) as f32
                    };
                    for ix in 0..nx {
                        if linear_idx.is_multiple_of(stride) {
                            let tx = if nx == 1 {
                                0.5
                            } else {
                                ix as f32 / (nx - 1) as f32
                            };
                            let p = Vec3::new(
                                min.x + extent.x * tx,
                                min.y + extent.y * ty,
                                min.z + extent.z * tz,
                            );
                            if p.is_finite() {
                                queue.line(
                                    p - Vec3::X * marker,
                                    p + Vec3::X * marker,
                                    SH9_PROBE_MARKER_COLOR,
                                );
                                queue.line(
                                    p - Vec3::Y * marker,
                                    p + Vec3::Y * marker,
                                    SH9_PROBE_MARKER_COLOR,
                                );
                                queue.line(
                                    p - Vec3::Z * marker,
                                    p + Vec3::Z * marker,
                                    SH9_PROBE_MARKER_COLOR,
                                );
                            }
                        }
                        linear_idx = linear_idx.saturating_add(1);
                    }
                }
            }
        }
    }

    queue.vertices().len().saturating_sub(before)
}

pub fn emit_r4_state_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &R4DebugVizToggles,
    state: &RetainedR4RenderState,
    config: &Sh9DebugVizConfig,
) -> usize {
    if !toggles.any_enabled() || !queue.is_enabled() {
        return 0;
    }
    let mut emitted = 0usize;
    for volume in &state.sh9_volumes {
        emitted = emitted.saturating_add(emit_sh9_volume_debug_wireframe(
            queue, toggles, volume, config,
        ));
    }
    emitted
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct R5DebugVizToggles {
    pub ddgi_cascades: bool,
    pub ddgi_origins: bool,
}

impl R5DebugVizToggles {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ddgi_cascades: false,
            ddgi_origins: false,
        }
    }

    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            ddgi_cascades: true,
            ddgi_origins: true,
        }
    }

    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.ddgi_cascades || self.ddgi_origins
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DdgiDebugVizConfig {
    pub origin_marker_radius: f32,
}

impl Default for DdgiDebugVizConfig {
    fn default() -> Self {
        Self {
            origin_marker_radius: 0.2,
        }
    }
}

pub fn emit_ddgi_cascade_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &R5DebugVizToggles,
    cascade: &DdgiCascadeConfig,
    config: &DdgiDebugVizConfig,
) -> usize {
    if !toggles.any_enabled() || !queue.is_enabled() {
        return 0;
    }

    let origin = Vec3::from_array(cascade.origin_ws);
    let spacing = Vec3::from_array(cascade.probe_spacing_ws);
    if !origin.is_finite()
        || !spacing.is_finite()
        || spacing.x <= 0.0
        || spacing.y <= 0.0
        || spacing.z <= 0.0
    {
        return 0;
    }

    let nx = cascade.probe_counts[0];
    let ny = cascade.probe_counts[1];
    let nz = cascade.probe_counts[2];
    if nx == 0 || ny == 0 || nz == 0 {
        return 0;
    }

    let extent = Vec3::new(
        spacing.x * nx.saturating_sub(1).max(1) as f32,
        spacing.y * ny.saturating_sub(1).max(1) as f32,
        spacing.z * nz.saturating_sub(1).max(1) as f32,
    );
    let max = origin + extent;
    if !max.is_finite() {
        return 0;
    }

    let before = queue.vertices().len();
    if toggles.ddgi_cascades {
        emit_aabb_wireframe(queue, origin, max, DDGI_CASCADE_BOUNDS_COLOR);
    }
    if toggles.ddgi_origins {
        let marker =
            if config.origin_marker_radius.is_finite() && config.origin_marker_radius > 1e-4 {
                config.origin_marker_radius
            } else {
                0.2
            };
        queue.line(
            origin - Vec3::X * marker,
            origin + Vec3::X * marker,
            DDGI_PROBE_ORIGIN_COLOR,
        );
        queue.line(
            origin - Vec3::Y * marker,
            origin + Vec3::Y * marker,
            DDGI_PROBE_ORIGIN_COLOR,
        );
        queue.line(
            origin - Vec3::Z * marker,
            origin + Vec3::Z * marker,
            DDGI_PROBE_ORIGIN_COLOR,
        );
    }

    queue.vertices().len().saturating_sub(before)
}

pub fn emit_r5_state_debug_wireframe(
    queue: &mut DebugWireframeQueue,
    toggles: &R5DebugVizToggles,
    state: &RetainedR5RenderState,
    config: &DdgiDebugVizConfig,
) -> usize {
    if !toggles.any_enabled() || !queue.is_enabled() {
        return 0;
    }
    let Some(ddgi) = state.ddgi.as_ref().filter(|cfg| cfg.enabled) else {
        return 0;
    };
    let mut emitted = 0usize;
    for cascade in &ddgi.cascades {
        emitted = emitted.saturating_add(emit_ddgi_cascade_debug_wireframe(
            queue, toggles, cascade, config,
        ));
    }
    emitted
}
