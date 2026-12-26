use core::f64::consts::{PI, TAU};

use unbound_engine_core::{Blake3Hasher, Vec2, Vec3, hash_to_hex};

pub const DEFAULT_MINIMAP_WORLD_RADIUS: f32 = 100.0;

pub const MIN_MINIMAP_ZOOM: f32 = 1e-3;

pub const MAX_MINIMAP_ZOOM: f32 = 1e3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapShape {
    #[default]
    Rectangle,
    Circle,
}

impl MinimapShape {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Rectangle => 1,
            Self::Circle => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapRotationMode {
    #[default]
    NorthUp,
    HeadingUp,
}

impl MinimapRotationMode {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::NorthUp => 1,
            Self::HeadingUp => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapClampPolicy {
    #[default]
    ClampToEdge,
    HideOutOfBounds,
}

impl MinimapClampPolicy {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::ClampToEdge => 1,
            Self::HideOutOfBounds => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapViewport {
    pub origin: Vec2,
    pub size: Vec2,
    pub edge_padding: f32,
}

impl Default for MinimapViewport {
    fn default() -> Self {
        Self {
            origin: Vec2::new(1640.0, 24.0),
            size: Vec2::new(256.0, 256.0),
            edge_padding: 12.0,
        }
    }
}

impl MinimapViewport {
    #[must_use]
    pub fn new(origin: Vec2, size: Vec2) -> Self {
        Self {
            origin: sanitize_vec2(origin),
            size: Vec2::new(sanitize_non_neg(size.x), sanitize_non_neg(size.y)),
            edge_padding: 0.0,
        }
    }

    #[must_use]
    pub fn from_rect(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self::new(Vec2::new(x, y), Vec2::new(width, height))
    }

    #[must_use]
    pub fn with_edge_padding(mut self, padding: f32) -> Self {
        self.edge_padding = sanitize_non_neg(padding);
        self
    }

    #[must_use]
    pub fn sanitized_size(self) -> Vec2 {
        Vec2::new(sanitize_non_neg(self.size.x), sanitize_non_neg(self.size.y))
    }

    #[must_use]
    pub fn local_center(self) -> Vec2 {
        let size = self.sanitized_size();
        Vec2::new(clean_zero(size.x * 0.5), clean_zero(size.y * 0.5))
    }

    #[must_use]
    pub fn inner_half_extents(self) -> Vec2 {
        let center = self.local_center();
        let pad = sanitize_non_neg(self.edge_padding);
        Vec2::new(
            clean_zero((center.x - pad).max(0.0)),
            clean_zero((center.y - pad).max(0.0)),
        )
    }

    #[must_use]
    pub fn inner_radius(self) -> f32 {
        let half = self.inner_half_extents();
        clean_zero(half.x.min(half.y))
    }

    #[must_use]
    pub fn is_degenerate(self) -> bool {
        let half = self.inner_half_extents();
        half.x <= 0.0 || half.y <= 0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapConfig {
    pub viewport: MinimapViewport,
    pub shape: MinimapShape,
    pub rotation_mode: MinimapRotationMode,
    pub world_radius: f32,
    pub zoom: f32,
    pub invert_world_z: bool,
    pub clamp_policy: MinimapClampPolicy,
}

impl Default for MinimapConfig {
    fn default() -> Self {
        Self {
            viewport: MinimapViewport::default(),
            shape: MinimapShape::Rectangle,
            rotation_mode: MinimapRotationMode::NorthUp,
            world_radius: DEFAULT_MINIMAP_WORLD_RADIUS,
            zoom: 1.0,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        }
    }
}

impl MinimapConfig {
    #[must_use]
    pub fn effective_world_radius(self) -> f64 {
        let base_radius = if self.world_radius.is_finite() && self.world_radius > 1e-6 {
            f64::from(self.world_radius)
        } else {
            f64::from(DEFAULT_MINIMAP_WORLD_RADIUS)
        };
        let zoom = if self.zoom.is_finite() && self.zoom > 0.0 {
            f64::from(self.zoom.clamp(MIN_MINIMAP_ZOOM, MAX_MINIMAP_ZOOM))
        } else {
            1.0
        };
        let effective = base_radius / zoom;
        if effective.is_finite() && effective > 1e-6 {
            effective
        } else {
            f64::from(DEFAULT_MINIMAP_WORLD_RADIUS)
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MinimapObserver {
    pub world_position: Vec2,
    pub yaw_radians: f32,
}

impl MinimapObserver {
    #[must_use]
    pub const fn new(world_position: Vec2, yaw_radians: f32) -> Self {
        Self {
            world_position,
            yaw_radians,
        }
    }

    #[must_use]
    pub const fn from_world_xz(world_position: Vec3, yaw_radians: f32) -> Self {
        Self {
            world_position: Vec2::new(world_position.x, world_position.z),
            yaw_radians,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapMarkerInput {
    pub id: u64,
    pub layer: u16,
    pub priority: i32,
    pub world_position: Vec2,
    pub heading_radians: Option<f32>,
    pub clamp_to_edge: bool,
    pub always_visible: bool,
}

impl MinimapMarkerInput {
    #[must_use]
    pub const fn new(id: u64, world_position: Vec2) -> Self {
        Self {
            id,
            layer: 0,
            priority: 0,
            world_position,
            heading_radians: None,
            clamp_to_edge: true,
            always_visible: false,
        }
    }

    #[must_use]
    pub const fn from_world_xz(id: u64, world_position: Vec3) -> Self {
        Self::new(id, Vec2::new(world_position.x, world_position.z))
    }

    #[must_use]
    pub const fn with_layer(mut self, layer: u16) -> Self {
        self.layer = layer;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub const fn with_heading(mut self, heading_radians: f32) -> Self {
        self.heading_radians = Some(heading_radians);
        self
    }

    #[must_use]
    pub const fn with_clamp_to_edge(mut self, clamp_to_edge: bool) -> Self {
        self.clamp_to_edge = clamp_to_edge;
        self
    }

    #[must_use]
    pub const fn with_always_visible(mut self, always_visible: bool) -> Self {
        self.always_visible = always_visible;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProjectedMinimapMarker {
    pub id: u64,
    pub layer: u16,
    pub priority: i32,
    pub local_position: Vec2,
    pub screen_position: Vec2,
    pub normalized_offset: Vec2,
    pub distance_world: f32,
    pub clamped: bool,
    pub visible: bool,
    pub edge_indicator_angle: f32,
    pub marker_rotation_radians: f32,
}

impl ProjectedMinimapMarker {
    #[must_use]
    pub const fn is_finite(&self) -> bool {
        self.local_position.x.is_finite()
            && self.local_position.y.is_finite()
            && self.screen_position.x.is_finite()
            && self.screen_position.y.is_finite()
            && self.normalized_offset.x.is_finite()
            && self.normalized_offset.y.is_finite()
            && self.distance_world.is_finite()
            && self.edge_indicator_angle.is_finite()
            && self.marker_rotation_radians.is_finite()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MinimapProjector {
    config: MinimapConfig,
}

impl MinimapProjector {
    #[must_use]
    pub const fn new(config: MinimapConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> MinimapConfig {
        self.config
    }

    pub fn set_config(&mut self, config: MinimapConfig) {
        self.config = config;
    }

    #[must_use]
    pub fn project_marker(
        &self,
        observer: MinimapObserver,
        marker: MinimapMarkerInput,
    ) -> ProjectedMinimapMarker {
        let obs_pos = sanitize_vec2(observer.world_position);
        let mk_pos = sanitize_vec2(marker.world_position);
        let obs_yaw = normalize_angle_f64(sanitize_angle_f64(observer.yaw_radians));

        let dx = f64::from(mk_pos.x) - f64::from(obs_pos.x);
        let dz = f64::from(mk_pos.y) - f64::from(obs_pos.y);
        let raw_dist = dx.hypot(dz);
        let distance_world = if raw_dist.is_finite() {
            clean_zero(raw_dist.min(f64::from(f32::MAX)) as f32)
        } else {
            f32::MAX
        };

        let map_x = dx;
        let map_y = if self.config.invert_world_z { dz } else { -dz };

        let (rot_x, rot_y) = match self.config.rotation_mode {
            MinimapRotationMode::NorthUp => (map_x, map_y),
            MinimapRotationMode::HeadingUp => {
                let angle = -obs_yaw;
                let (sin_a, cos_a) = angle.sin_cos();
                (map_x * cos_a - map_y * sin_a, map_x * sin_a + map_y * cos_a)
            }
        };

        let edge_indicator_angle = if rot_x.abs() > 1e-12 || rot_y.abs() > 1e-12 {
            clean_zero(rot_y.atan2(rot_x) as f32)
        } else {
            0.0
        };

        let marker_rotation_radians = match marker.heading_radians {
            Some(heading) => {
                let h = sanitize_angle_f64(heading);
                let adjusted = match self.config.rotation_mode {
                    MinimapRotationMode::NorthUp => h,
                    MinimapRotationMode::HeadingUp => h - obs_yaw,
                };
                clean_zero(normalize_angle_f64(adjusted) as f32)
            }
            None => 0.0,
        };

        let effective_radius = self.config.effective_world_radius();
        let mut nx = rot_x / effective_radius;
        let mut ny = rot_y / effective_radius;
        if !nx.is_finite() {
            nx = 0.0;
        }
        if !ny.is_finite() {
            ny = 0.0;
        }

        let origin = sanitize_vec2(self.config.viewport.origin);
        let center = self.config.viewport.local_center();
        let half = self.config.viewport.inner_half_extents();

        if half.x <= 0.0 || half.y <= 0.0 {
            let out_of_bounds = nx.hypot(ny) > 1e-9;
            let clamped = out_of_bounds;
            let visible = if !out_of_bounds {
                true
            } else {
                match self.config.clamp_policy {
                    MinimapClampPolicy::ClampToEdge => {
                        marker.clamp_to_edge || marker.always_visible
                    }
                    MinimapClampPolicy::HideOutOfBounds => marker.always_visible,
                }
            };
            let screen = Vec2::new(
                clean_zero(sanitize_f32(origin.x + center.x)),
                clean_zero(sanitize_f32(origin.y + center.y)),
            );
            return ProjectedMinimapMarker {
                id: marker.id,
                layer: marker.layer,
                priority: marker.priority,
                local_position: center,
                screen_position: screen,
                normalized_offset: Vec2::ZERO,
                distance_world,
                clamped,
                visible,
                edge_indicator_angle,
                marker_rotation_radians,
            };
        }

        let (clamped, norm_x, norm_y) = match self.config.shape {
            MinimapShape::Circle => {
                let r = nx.hypot(ny);
                if r > 1.0 && r.is_finite() {
                    (true, nx / r, ny / r)
                } else if !r.is_finite() {
                    let (sin_a, cos_a) = f64::from(edge_indicator_angle).sin_cos();
                    (true, cos_a, sin_a)
                } else {
                    (false, nx, ny)
                }
            }
            MinimapShape::Rectangle => {
                let max_axis = nx.abs().max(ny.abs());
                if max_axis > 1.0 && max_axis.is_finite() {
                    (true, nx / max_axis, ny / max_axis)
                } else if !max_axis.is_finite() {
                    let (sin_a, cos_a) = f64::from(edge_indicator_angle).sin_cos();
                    let m = cos_a.abs().max(sin_a.abs()).max(1e-9);
                    (true, cos_a / m, sin_a / m)
                } else {
                    (false, nx, ny)
                }
            }
        };

        let visible = if !clamped {
            true
        } else {
            match self.config.clamp_policy {
                MinimapClampPolicy::ClampToEdge => marker.clamp_to_edge || marker.always_visible,
                MinimapClampPolicy::HideOutOfBounds => marker.always_visible,
            }
        };

        let (local_x, local_y) = match self.config.shape {
            MinimapShape::Circle => {
                let radius_px = f64::from(self.config.viewport.inner_radius());
                (
                    f64::from(center.x) + norm_x * radius_px,
                    f64::from(center.y) + norm_y * radius_px,
                )
            }
            MinimapShape::Rectangle => (
                f64::from(center.x) + norm_x * f64::from(half.x),
                f64::from(center.y) + norm_y * f64::from(half.y),
            ),
        };

        let local_position = Vec2::new(
            clean_zero(sanitize_f32(local_x as f32)),
            clean_zero(sanitize_f32(local_y as f32)),
        );
        let screen_position = Vec2::new(
            clean_zero(sanitize_f32(origin.x + local_position.x)),
            clean_zero(sanitize_f32(origin.y + local_position.y)),
        );
        let normalized_offset = Vec2::new(
            clean_zero(sanitize_f32(norm_x as f32)),
            clean_zero(sanitize_f32(norm_y as f32)),
        );

        ProjectedMinimapMarker {
            id: marker.id,
            layer: marker.layer,
            priority: marker.priority,
            local_position,
            screen_position,
            normalized_offset,
            distance_world,
            clamped,
            visible,
            edge_indicator_angle,
            marker_rotation_radians,
        }
    }

    pub fn project_batch(
        &self,
        observer: MinimapObserver,
        markers: &[MinimapMarkerInput],
        out: &mut Vec<ProjectedMinimapMarker>,
    ) {
        out.clear();
        if markers.is_empty() {
            return;
        }
        out.reserve(markers.len());
        for &marker in markers {
            out.push(self.project_marker(observer, marker));
        }
        out.sort_unstable_by_key(|entry| entry.id);
    }

    pub fn project_batch_with_hash(
        &self,
        observer: MinimapObserver,
        markers: &[MinimapMarkerInput],
        out: &mut Vec<ProjectedMinimapMarker>,
    ) -> [u8; 32] {
        self.project_batch(observer, markers, out);
        minimap_projection_hash(out)
    }

    #[must_use]
    pub fn config_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_vec2(sanitize_vec2(self.config.viewport.origin));
        hasher.write_vec2(self.config.viewport.sanitized_size());
        hasher.write_f32(sanitize_non_neg(self.config.viewport.edge_padding));
        hasher.write_u32(self.config.shape.hash_tag());
        hasher.write_u32(self.config.rotation_mode.hash_tag());
        hasher.write_f64(self.config.effective_world_radius());
        hasher.write_bool(self.config.invert_world_z);
        hasher.write_u32(self.config.clamp_policy.hash_tag());
        hasher.finalize()
    }
}

#[must_use]
pub fn minimap_projection_hash(markers: &[ProjectedMinimapMarker]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(markers.len() as u64);
    for marker in markers {
        hasher.write_u64(marker.id);
        hasher.write_u32(u32::from(marker.layer));
        hasher.write_i32(marker.priority);
        hasher.write_vec2(marker.local_position);
        hasher.write_vec2(marker.screen_position);
        hasher.write_vec2(marker.normalized_offset);
        hasher.write_f32(marker.distance_world);
        hasher.write_bool(marker.clamped);
        hasher.write_bool(marker.visible);
        hasher.write_f32(marker.edge_indicator_angle);
        hasher.write_f32(marker.marker_rotation_radians);
    }
    hasher.finalize()
}

#[must_use]
pub fn minimap_projection_hash_hex(markers: &[ProjectedMinimapMarker]) -> String {
    let digest = minimap_projection_hash(markers);
    hash_to_hex(&digest)
}

#[inline]
fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_non_neg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(clean_zero(sanitize_f32(v.x)), clean_zero(sanitize_f32(v.y)))
}

#[inline]
fn sanitize_angle_f64(angle: f32) -> f64 {
    if angle.is_finite() {
        f64::from(angle)
    } else {
        0.0
    }
}

#[inline]
fn normalize_angle_f64(angle: f64) -> f64 {
    if !angle.is_finite() {
        return 0.0;
    }
    let mut wrapped = (angle + PI).rem_euclid(TAU) - PI;
    if wrapped == -0.0 {
        wrapped = 0.0;
    }
    wrapped
}

#[inline]
fn clean_zero(v: f32) -> f32 {
    if v == 0.0 { 0.0 } else { v }
}

#[cfg(test)]
mod tests {
    use core::f32::consts::FRAC_PI_2;

    use super::*;

    #[test]
    fn rectangle_and_circle_clamping_preserve_bearing_and_bounds() {
        let viewport =
            MinimapViewport::from_rect(100.0, 50.0, 200.0, 200.0).with_edge_padding(10.0);
        let observer = MinimapObserver::new(Vec2::ZERO, 0.0);

        let rect_projector = MinimapProjector::new(MinimapConfig {
            viewport,
            shape: MinimapShape::Rectangle,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        let far_diag = rect_projector.project_marker(
            observer,
            MinimapMarkerInput::new(1, Vec2::new(200.0, 100.0)),
        );
        assert!(far_diag.clamped);
        assert!(far_diag.visible);
        assert!((far_diag.normalized_offset.x - 1.0).abs() < 1e-5);
        assert!((far_diag.normalized_offset.y - 0.5).abs() < 1e-5);
        assert!((far_diag.local_position.x - 190.0).abs() < 1e-4);
        assert!((far_diag.local_position.y - 145.0).abs() < 1e-4);

        let circle_projector = MinimapProjector::new(MinimapConfig {
            viewport,
            shape: MinimapShape::Circle,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        let far_circle = circle_projector.project_marker(
            observer,
            MinimapMarkerInput::new(2, Vec2::new(300.0, 400.0)),
        );
        assert!(far_circle.clamped);
        assert!(far_circle.visible);
        let r = far_circle.normalized_offset.length();
        assert!((r - 1.0).abs() < 1e-5);
        assert!((far_circle.normalized_offset.x - 0.6).abs() < 1e-5);
        assert!((far_circle.normalized_offset.y - 0.8).abs() < 1e-5);
    }

    #[test]
    fn heading_up_rotates_target_and_marker_heading() {
        let projector = MinimapProjector::new(MinimapConfig {
            viewport: MinimapViewport::from_rect(0.0, 0.0, 200.0, 200.0),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        let observer = MinimapObserver::new(Vec2::ZERO, FRAC_PI_2);
        let target = MinimapMarkerInput::new(7, Vec2::new(50.0, 0.0)).with_heading(FRAC_PI_2);
        let res = projector.project_marker(observer, target);
        assert!(!res.clamped);
        assert!(res.normalized_offset.x.abs() < 1e-5);
        assert!((res.normalized_offset.y - (-0.5)).abs() < 1e-5);
        assert!(res.marker_rotation_radians.abs() < 1e-5);
    }

    #[test]
    fn degenerate_viewport_zero_zoom_and_non_finite_inputs_zero_panic() {
        let projector = MinimapProjector::new(MinimapConfig {
            viewport: MinimapViewport::from_rect(f32::NAN, f32::INFINITY, 0.0, -10.0)
                .with_edge_padding(f32::NAN),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: 0.0,
            zoom: 0.0,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        });
        let observer = MinimapObserver::new(Vec2::new(f32::NAN, f32::NEG_INFINITY), f32::INFINITY);
        let marker = MinimapMarkerInput::new(9, Vec2::new(f32::INFINITY, f32::NAN))
            .with_heading(f32::NEG_INFINITY);
        let projected = projector.project_marker(observer, marker);
        assert!(projected.is_finite());
    }
}
