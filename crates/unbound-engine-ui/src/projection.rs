//! 3D-to-2D world anchor projection (`RenderExtract` stage), post-tonemap UI pass ordering
//! contract, and `1920x1080` screen adaptation (`Expand` / `Integer` scaling + Safe Area).

use unbound_engine_core::{Mat4, PreviousTransform, Transform, Vec2, Vec3, Vec4, World};

/// Built-in default reference UI resolution (`1920x1080`).
pub const REFERENCE_RESOLUTION: Vec2 = Vec2::new(1920.0, 1080.0);

/// Clip-space `w` threshold below which a projected world point is treated as behind the camera.
pub const BEHIND_CAMERA_W_EPSILON: f32 = 1e-6;

/// Minimum supported HiDPI display scale factor after deterministic sanitization.
pub const MIN_HIDPI_SCALE: f32 = 0.25;

/// Maximum supported HiDPI display scale factor after deterministic sanitization.
pub const MAX_HIDPI_SCALE: f32 = 16.0;

/// Sanitizes an arbitrary HiDPI display scale factor into a deterministic finite range.
///
/// Non-finite or non-positive values fall back to `1.0`; positive finite values clamp to
/// `[MIN_HIDPI_SCALE, MAX_HIDPI_SCALE]`.
#[must_use]
pub fn sanitize_hidpi_scale(scale: f32) -> f32 {
    if scale.is_finite() && scale > 0.0 {
        scale.clamp(MIN_HIDPI_SCALE, MAX_HIDPI_SCALE)
    } else {
        1.0
    }
}

/// Resolution scaling policy relative to [`REFERENCE_RESOLUTION`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ScalePolicy {
    /// Scales uniformly by `min(w / ref_w, h / ref_h)` and expands the non-limiting axis so the
    /// entire reference area stays visible without letterboxing.
    #[default]
    Expand,
    /// Uses pixel-aligned integer scale multiples `floor(min(w / ref_w, h / ref_h)).max(1.0)`
    /// centered inside the physical viewport.
    Integer,
}

/// Safe-area margin insets in logical reference coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SafeAreaInsets {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl SafeAreaInsets {
    /// Zero safe-area insets.
    pub const ZERO: Self = Self {
        left: 0.0,
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
    };

    /// Creates explicit four-sided safe-area insets (negative or non-finite values clamp to `0.0`).
    #[must_use]
    pub fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left: sanitize_non_neg(left),
            top: sanitize_non_neg(top),
            right: sanitize_non_neg(right),
            bottom: sanitize_non_neg(bottom),
        }
    }

    /// Creates uniform safe-area insets on all four sides.
    #[must_use]
    pub fn uniform(margin: f32) -> Self {
        let m = sanitize_non_neg(margin);
        Self {
            left: m,
            top: m,
            right: m,
            bottom: m,
        }
    }
}

/// Resolved logical canvas dimensions, pixel scale factor, and safe-area rectangle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenLayoutMetrics {
    /// Input physical/window viewport size in pixels.
    pub physical_viewport: Vec2,
    /// Reference design resolution (default `1920x1080`).
    pub reference_resolution: Vec2,
    /// Active UI scale factor converting logical UI units to physical pixels.
    pub scale_factor: f32,
    /// Resulting logical UI canvas dimensions.
    pub logical_canvas_size: Vec2,
    /// Physical pixel origin offset of the logical canvas (non-zero when `Integer` centers).
    pub canvas_offset_px: Vec2,
    /// Usable safe-area rectangle `[x, y, width, height]` inside logical canvas coordinates.
    pub safe_area_rect: [f32; 4],
}

impl ScreenLayoutMetrics {
    /// Converts a physical viewport pixel coordinate into logical UI canvas coordinates.
    ///
    /// Non-finite inputs or overflowing scale factors deterministically return `Vec2::ZERO`.
    #[must_use]
    pub fn physical_to_logical(&self, physical_pos: Vec2) -> Vec2 {
        if !physical_pos.is_finite() || !self.canvas_offset_px.is_finite() {
            return Vec2::ZERO;
        }
        let inv_scale = if self.scale_factor.is_finite() && self.scale_factor > 1e-6 {
            1.0 / self.scale_factor
        } else {
            1.0
        };
        let result = (physical_pos - self.canvas_offset_px) * inv_scale;
        if result.is_finite() {
            result
        } else {
            Vec2::ZERO
        }
    }

    /// Converts a logical UI canvas coordinate into physical viewport pixel coordinates.
    ///
    /// Non-finite inputs or overflowing scale factors deterministically return `Vec2::ZERO`.
    #[must_use]
    pub fn logical_to_physical(&self, logical_pos: Vec2) -> Vec2 {
        if !logical_pos.is_finite() || !self.canvas_offset_px.is_finite() {
            return Vec2::ZERO;
        }
        let scale = if self.scale_factor.is_finite() && self.scale_factor > 1e-6 {
            self.scale_factor
        } else {
            1.0
        };
        let result = logical_pos * scale + self.canvas_offset_px;
        if result.is_finite() {
            result
        } else {
            Vec2::ZERO
        }
    }

    /// Returns the top-left corner of the usable safe area in logical canvas coordinates.
    #[must_use]
    pub const fn safe_area_min(&self) -> Vec2 {
        Vec2::new(self.safe_area_rect[0], self.safe_area_rect[1])
    }

    /// Returns the bottom-right corner of the usable safe area in logical canvas coordinates.
    #[must_use]
    pub fn safe_area_max(&self) -> Vec2 {
        sanitized_safe_bounds(self.safe_area_rect).1
    }

    /// Returns `true` when `logical_pos` is finite and lies inside the usable safe area.
    #[must_use]
    pub fn contains_in_safe_area(&self, logical_pos: Vec2) -> bool {
        if !logical_pos.is_finite() {
            return false;
        }
        let (min, max) = sanitized_safe_bounds(self.safe_area_rect);
        if max.x <= min.x || max.y <= min.y {
            return false;
        }
        logical_pos.x >= min.x
            && logical_pos.x <= max.x
            && logical_pos.y >= min.y
            && logical_pos.y <= max.y
    }

    /// Clamps a logical UI coordinate inside the usable safe area with optional per-axis
    /// `padding` (e.g. half-width / half-height of an interaction prompt or floating label).
    ///
    /// If `padding` exceeds half of the safe-area span on an axis, centers cleanly on that axis.
    #[must_use]
    pub fn clamp_to_safe_area(&self, logical_pos: Vec2, padding: Vec2) -> Vec2 {
        let (min, max) = sanitized_safe_bounds(self.safe_area_rect);
        let pad_x = sanitize_non_neg(padding.x);
        let pad_y = sanitize_non_neg(padding.y);

        let min_x = min.x + pad_x;
        let max_x = max.x - pad_x;
        let min_y = min.y + pad_y;
        let max_y = max.y - pad_y;

        let x = if !logical_pos.x.is_finite() || min_x >= max_x {
            (min.x + max.x) * 0.5
        } else {
            logical_pos.x.clamp(min_x, max_x)
        };
        let y = if !logical_pos.y.is_finite() || min_y >= max_y {
            (min.y + max.y) * 0.5
        } else {
            logical_pos.y.clamp(min_y, max_y)
        };
        Vec2::new(x, y)
    }

    /// Clamps a logical UI coordinate inside the logical viewport inset by `margin`.
    ///
    /// Degenerate zero-size viewports, oversized margins, or non-finite inputs deterministically
    /// center on each affected axis with strictly finite output.
    #[must_use]
    pub fn clamp_to_viewport_margin(&self, logical_pos: Vec2, margin: Vec2) -> Vec2 {
        clamp_to_viewport_margin(logical_pos, self.logical_canvas_size, margin)
    }

    /// Maps normalized `[0.0, 1.0]` anchor coordinates into logical canvas coordinates inside the
    /// usable safe area (e.g. `(0.0, 0.0)` top-left, `(0.5, 1.0)` bottom-center).
    #[must_use]
    pub fn map_normalized_to_safe_area(&self, normalized: Vec2) -> Vec2 {
        let nx = if normalized.x.is_finite() {
            normalized.x.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let ny = if normalized.y.is_finite() {
            normalized.y.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let (min, max) = sanitized_safe_bounds(self.safe_area_rect);
        Vec2::new(min.x + (max.x - min.x) * nx, min.y + (max.y - min.y) * ny)
    }
}

/// Screen adaptation solver supporting `1920x1080` reference resolution, Safe Area, and
/// `Expand` / `Integer` scale policies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CanvasScaler {
    /// Target reference resolution (defaults to [`REFERENCE_RESOLUTION`]).
    pub reference_resolution: Vec2,
    /// Scaling strategy (`Expand` or `Integer`).
    pub policy: ScalePolicy,
    /// Safe-area insets applied inside the resolved logical canvas.
    pub safe_area: SafeAreaInsets,
}

impl Default for CanvasScaler {
    fn default() -> Self {
        Self::new(
            REFERENCE_RESOLUTION,
            ScalePolicy::Expand,
            SafeAreaInsets::ZERO,
        )
    }
}

impl CanvasScaler {
    /// Creates a [`CanvasScaler`] with custom reference resolution, policy, and safe area.
    #[must_use]
    pub fn new(reference_resolution: Vec2, policy: ScalePolicy, safe_area: SafeAreaInsets) -> Self {
        let ref_w = if reference_resolution.x.is_finite() && reference_resolution.x > 0.0 {
            reference_resolution.x
        } else {
            REFERENCE_RESOLUTION.x
        };
        let ref_h = if reference_resolution.y.is_finite() && reference_resolution.y > 0.0 {
            reference_resolution.y
        } else {
            REFERENCE_RESOLUTION.y
        };
        Self {
            reference_resolution: Vec2::new(ref_w, ref_h),
            policy,
            safe_area,
        }
    }

    /// Resolves logical canvas size, scale factor, centering offset, and safe-area rectangle
    /// for a given physical `viewport`.
    #[must_use]
    pub fn resolve(&self, viewport: Vec2) -> ScreenLayoutMetrics {
        let vw = if viewport.x.is_finite() && viewport.x > 0.0 {
            viewport.x
        } else {
            self.reference_resolution.x
        };
        let vh = if viewport.y.is_finite() && viewport.y > 0.0 {
            viewport.y
        } else {
            self.reference_resolution.y
        };
        let clean_viewport = Vec2::new(vw, vh);
        let raw_scale = (vw / self.reference_resolution.x).min(vh / self.reference_resolution.y);

        let (scale_factor, logical_canvas_size, canvas_offset_px) = match self.policy {
            ScalePolicy::Expand => {
                let scale = if raw_scale.is_finite() && raw_scale > 1e-6 {
                    raw_scale
                } else {
                    1.0
                };
                let logical = clean_viewport / scale;
                if logical.is_finite() && logical.x > 0.0 && logical.y > 0.0 {
                    (scale, logical, Vec2::ZERO)
                } else {
                    (1.0, self.reference_resolution, Vec2::ZERO)
                }
            }
            ScalePolicy::Integer => {
                let scale = if raw_scale.is_finite() && raw_scale >= 1.0 {
                    raw_scale.floor()
                } else {
                    1.0
                };
                let scaled_ref = self.reference_resolution * scale;
                if vw >= scaled_ref.x && vh >= scaled_ref.y {
                    let offset = ((clean_viewport - scaled_ref) * 0.5).floor();
                    (scale, self.reference_resolution, offset)
                } else {
                    (1.0, clean_viewport, Vec2::ZERO)
                }
            }
        };

        let left = sanitize_non_neg(self.safe_area.left).min(logical_canvas_size.x);
        let top = sanitize_non_neg(self.safe_area.top).min(logical_canvas_size.y);
        let right = sanitize_non_neg(self.safe_area.right);
        let bottom = sanitize_non_neg(self.safe_area.bottom);
        let safe_w = (logical_canvas_size.x - left - right).max(0.0);
        let safe_h = (logical_canvas_size.y - top - bottom).max(0.0);

        ScreenLayoutMetrics {
            physical_viewport: clean_viewport,
            reference_resolution: self.reference_resolution,
            scale_factor,
            logical_canvas_size,
            canvas_offset_px,
            safe_area_rect: [left, top, safe_w, safe_h],
        }
    }

    /// Resolves layout metrics from a logical window size and an arbitrary HiDPI scale factor
    /// (such as `1.25`, `1.5`, `1.75`, `2.25`, or malformed values).
    ///
    /// Non-finite or non-positive HiDPI scales fall back to `1.0`, and degenerate/overflowing
    /// window sizes safely fall back to `self.reference_resolution`.
    #[must_use]
    pub fn resolve_with_hidpi(
        &self,
        logical_window_size: Vec2,
        hidpi_scale: f32,
    ) -> ScreenLayoutMetrics {
        let clean_dpi = sanitize_hidpi_scale(hidpi_scale);
        let physical = if logical_window_size.x.is_finite()
            && logical_window_size.y.is_finite()
            && logical_window_size.x > 0.0
            && logical_window_size.y > 0.0
        {
            Vec2::new(
                logical_window_size.x * clean_dpi,
                logical_window_size.y * clean_dpi,
            )
        } else {
            Vec2::ZERO
        };
        self.resolve(physical)
    }
}

/// Render-graph ordering guarantee for the UI overlay pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiPassOrder {
    /// UI executes strictly after 3D scene rendering, post-processing, and tonemapping.
    #[default]
    PostTonemap,
}

/// Declarative render pass contract enforcing that UI composites after 3D tonemapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiRenderPassContract {
    /// Guaranteed pass order relative to 3D post-processing/tonemapping.
    pub pass_order: UiPassOrder,
    /// Whether UI uses premultiplied alpha blending in SDR UI space.
    pub premultiplied_alpha: bool,
    /// Prevents 3D bloom/exposure/tonemap passes from mutating UI colors.
    pub bypass_scene_tonemap: bool,
}

impl Default for UiRenderPassContract {
    fn default() -> Self {
        Self {
            pass_order: UiPassOrder::PostTonemap,
            premultiplied_alpha: true,
            bypass_scene_tonemap: true,
        }
    }
}

impl UiRenderPassContract {
    /// Returns `true` when the UI pass is guaranteed to execute strictly post-tonemapping.
    #[must_use]
    pub const fn is_post_tonemap(&self) -> bool {
        matches!(self.pass_order, UiPassOrder::PostTonemap) && self.bypass_scene_tonemap
    }
}

/// ECS component / descriptor attaching a 2D UI element to a 3D world position.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorldAnchor3D {
    /// Stable anchor identifier (e.g., entity or HUD slot ID).
    pub id: u64,
    /// World-space offset applied on top of the entity or base world position (e.g., head height).
    pub world_offset: Vec3,
    /// Optional explicit world position when projecting outside an ECS entity query.
    pub fallback_world_pos: Vec3,
}

impl WorldAnchor3D {
    /// Creates a [`WorldAnchor3D`] with a world-space vertical/3D offset.
    #[must_use]
    pub const fn new(id: u64, world_offset: Vec3) -> Self {
        Self {
            id,
            world_offset,
            fallback_world_pos: Vec3::ZERO,
        }
    }

    /// Creates a standalone [`WorldAnchor3D`] at an explicit world coordinate.
    #[must_use]
    pub const fn at_world_pos(id: u64, world_pos: Vec3, world_offset: Vec3) -> Self {
        Self {
            id,
            world_offset,
            fallback_world_pos: world_pos,
        }
    }
}

/// Result of projecting a 3D world anchor into 2D UI coordinates during `RenderExtract`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProjectedAnchor2D {
    /// Stable anchor identifier matching [`WorldAnchor3D::id`].
    pub id: u64,
    /// Projected 2D coordinates in logical canvas space (origin top-left, +X right, +Y down).
    pub screen_position: Vec2,
    /// Normalized device coordinates `[x, y, z]`.
    pub ndc: Vec3,
    /// Homogeneous clip-space `w` coordinate (`<= 0` indicates behind camera).
    pub clip_w: f32,
    /// `true` only when in front of the camera (`w > 0`) and finite.
    pub visible: bool,
    /// `true` when `clip_w <= 0` or projection produced non-finite values.
    pub behind_camera: bool,
    /// `true` when inside NDC bounds (`x, y in [-1, 1]`, Vulkan depth `z in [0, 1]`).
    pub in_viewport: bool,
}

impl ProjectedAnchor2D {
    /// Returns `true` when the anchor is both in front of the camera and inside the viewport NDC.
    #[must_use]
    pub const fn is_on_screen(&self) -> bool {
        self.visible && self.in_viewport
    }

    /// Returns `true` when the anchor is visible and falls inside the resolved safe area.
    #[must_use]
    pub fn is_in_safe_area(&self, metrics: &ScreenLayoutMetrics) -> bool {
        self.visible && metrics.contains_in_safe_area(self.screen_position)
    }

    /// Returns the logical position clamped inside `metrics`'s safe area with `padding`.
    #[must_use]
    pub fn clamped_to_safe_area(&self, metrics: &ScreenLayoutMetrics, padding: Vec2) -> Vec2 {
        metrics.clamp_to_safe_area(self.screen_position, padding)
    }

    /// Returns the logical position clamped inside `metrics`'s viewport inset by `margin`.
    #[must_use]
    pub fn clamp_to_viewport_margin(&self, metrics: &ScreenLayoutMetrics, margin: Vec2) -> Vec2 {
        metrics.clamp_to_viewport_margin(self.screen_position, margin)
    }

    /// Returns the projected position converted into physical viewport pixel coordinates.
    #[must_use]
    pub fn physical_position(&self, metrics: &ScreenLayoutMetrics) -> Vec2 {
        metrics.logical_to_physical(self.screen_position)
    }
}

/// Projected 3D anchor paired with safe-area clamped logical coordinates and physical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SafeAreaProjectedAnchor {
    /// Raw 3D-to-2D projection result in logical canvas space.
    pub projected: ProjectedAnchor2D,
    /// Logical UI coordinates clamped inside the resolved safe-area rectangle.
    pub safe_position: Vec2,
    /// Physical viewport pixel coordinates corresponding to `projected.screen_position`.
    pub physical_position: Vec2,
    /// `true` when `projected.visible` and `projected.screen_position` is inside the safe area.
    pub in_safe_area: bool,
}

/// Clamps a 2D UI coordinate inside `[margin, viewport_size - margin]` with strictly finite output.
///
/// Handles degenerate zero-size viewports, oversized margins, and non-finite coordinates without
/// producing `NaN` or panicking.
#[must_use]
pub fn clamp_to_viewport_margin(pos: Vec2, viewport_size: Vec2, margin: Vec2) -> Vec2 {
    let vw = sanitize_non_neg(viewport_size.x);
    let vh = sanitize_non_neg(viewport_size.y);
    let mx = sanitize_non_neg(margin.x);
    let my = sanitize_non_neg(margin.y);

    let min_x = mx;
    let max_x = vw - mx;
    let min_y = my;
    let max_y = vh - my;

    let x = if !pos.x.is_finite() || min_x >= max_x {
        vw * 0.5
    } else {
        pos.x.clamp(min_x, max_x)
    };
    let y = if !pos.y.is_finite() || min_y >= max_y {
        vh * 0.5
    } else {
        pos.y.clamp(min_y, max_y)
    };
    Vec2::new(x, y)
}

/// Interpolates a 3D world position between `prev` and `current` using `RenderExtract` `alpha`.
#[must_use]
pub fn interpolate_world_position(prev: Vec3, current: Vec3, alpha: f32) -> Vec3 {
    let prev_ok = prev.is_finite();
    let curr_ok = current.is_finite();
    if !prev_ok && !curr_ok {
        return Vec3::ZERO;
    }
    if !prev_ok {
        return current;
    }
    if !curr_ok {
        return prev;
    }
    let t = if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        1.0
    };
    if t <= 0.0 {
        return prev;
    }
    if t >= 1.0 {
        return current;
    }
    let lerped = prev.lerp(current, t);
    if lerped.is_finite() { lerped } else { current }
}

/// Projects a 3D world coordinate into 2D logical UI coordinates using a right-handed Vulkan
/// `view_proj` matrix (`glam::Mat4::perspective_rh` with `[0, 1]` depth).
///
/// Explicitly culls and hides points behind the camera (`clip.w <= BEHIND_CAMERA_W_EPSILON`),
/// degenerate zero-size viewports, non-finite world coordinates, or near-plane overflow cases so
/// all returned fields remain strictly finite with zero `NaN`.
#[must_use]
pub fn project_world_to_screen(
    id: u64,
    world_pos: Vec3,
    world_offset: Vec3,
    view_proj: Mat4,
    logical_canvas_size: Vec2,
) -> ProjectedAnchor2D {
    if !world_pos.is_finite() || !world_offset.is_finite() {
        return ProjectedAnchor2D {
            id,
            screen_position: Vec2::ZERO,
            ndc: Vec3::ZERO,
            clip_w: 0.0,
            visible: false,
            behind_camera: true,
            in_viewport: false,
        };
    }

    let target = world_pos + world_offset;
    if !target.is_finite() {
        return ProjectedAnchor2D {
            id,
            screen_position: Vec2::ZERO,
            ndc: Vec3::ZERO,
            clip_w: 0.0,
            visible: false,
            behind_camera: true,
            in_viewport: false,
        };
    }

    let clip = view_proj * Vec4::new(target.x, target.y, target.z, 1.0);
    let safe_clip_w = if clip.w.is_finite() { clip.w } else { 0.0 };
    let behind_or_invalid_clip = !clip.is_finite() || clip.w <= BEHIND_CAMERA_W_EPSILON;
    let invalid_viewport = !logical_canvas_size.is_finite()
        || logical_canvas_size.x <= 0.0
        || logical_canvas_size.y <= 0.0;

    if behind_or_invalid_clip || invalid_viewport {
        return ProjectedAnchor2D {
            id,
            screen_position: Vec2::ZERO,
            ndc: Vec3::ZERO,
            clip_w: safe_clip_w,
            visible: false,
            behind_camera: behind_or_invalid_clip,
            in_viewport: false,
        };
    }

    let inv_w = 1.0 / clip.w;
    let ndc = Vec3::new(clip.x * inv_w, clip.y * inv_w, clip.z * inv_w);
    let screen_x = (ndc.x * 0.5 + 0.5) * logical_canvas_size.x;
    let screen_y = (0.5 - ndc.y * 0.5) * logical_canvas_size.y;
    if !inv_w.is_finite() || !ndc.is_finite() || !screen_x.is_finite() || !screen_y.is_finite() {
        return ProjectedAnchor2D {
            id,
            screen_position: Vec2::ZERO,
            ndc: Vec3::ZERO,
            clip_w: safe_clip_w,
            visible: false,
            behind_camera: true,
            in_viewport: false,
        };
    }

    let in_viewport = ndc.x >= -1.0
        && ndc.x <= 1.0
        && ndc.y >= -1.0
        && ndc.y <= 1.0
        && ndc.z >= 0.0
        && ndc.z <= 1.0;

    ProjectedAnchor2D {
        id,
        screen_position: Vec2::new(screen_x, screen_y),
        ndc,
        clip_w: safe_clip_w,
        visible: true,
        behind_camera: false,
        in_viewport,
    }
}

/// Batch-projects a slice of standalone [`WorldAnchor3D`] descriptors using `metrics`, reusing
/// caller buffer `out` and sorting deterministically by `anchor.id`.
pub fn project_world_anchors_batch(
    anchors: &[WorldAnchor3D],
    view_proj: Mat4,
    metrics: &ScreenLayoutMetrics,
    out: &mut Vec<ProjectedAnchor2D>,
) {
    out.clear();
    out.reserve(anchors.len());
    for anchor in anchors {
        out.push(project_world_to_screen(
            anchor.id,
            anchor.fallback_world_pos,
            anchor.world_offset,
            view_proj,
            metrics.logical_canvas_size,
        ));
    }
    out.sort_by_key(|item| item.id);
}

/// Batch-projects standalone [`WorldAnchor3D`] descriptors and keeps only entries in front of the
/// camera (`visible == true`), reusing caller buffer `out` and sorting deterministically by `id`.
pub fn project_world_anchors_batch_visible(
    anchors: &[WorldAnchor3D],
    view_proj: Mat4,
    metrics: &ScreenLayoutMetrics,
    out: &mut Vec<ProjectedAnchor2D>,
) {
    out.clear();
    for anchor in anchors {
        let projected = project_world_to_screen(
            anchor.id,
            anchor.fallback_world_pos,
            anchor.world_offset,
            view_proj,
            metrics.logical_canvas_size,
        );
        if projected.visible {
            out.push(projected);
        }
    }
    out.sort_by_key(|item| item.id);
}

/// Maps a slice of [`ProjectedAnchor2D`] entries onto multi-resolution safe-area coordinates and
/// physical pixels, reusing caller buffer `out` in deterministic order.
pub fn map_anchors_to_safe_area(
    projected: &[ProjectedAnchor2D],
    metrics: &ScreenLayoutMetrics,
    padding: Vec2,
    out: &mut Vec<SafeAreaProjectedAnchor>,
) {
    out.clear();
    out.reserve(projected.len());
    for &item in projected {
        let safe_position = item.clamped_to_safe_area(metrics, padding);
        let physical_position = item.physical_position(metrics);
        let in_safe_area = item.is_in_safe_area(metrics);
        out.push(SafeAreaProjectedAnchor {
            projected: item,
            safe_position,
            physical_position,
            in_safe_area,
        });
    }
}

/// Extracts and projects all ECS entities carrying [`WorldAnchor3D`] and [`Transform`]
/// (optionally interpolated with [`PreviousTransform`] using `alpha`) during `RenderExtract`.
pub fn extract_ecs_world_anchors(
    world: &World,
    view_proj: Mat4,
    alpha: f32,
    logical_canvas_size: Vec2,
    out: &mut Vec<ProjectedAnchor2D>,
) {
    out.clear();
    for (anchor, transform, prev) in world
        .query::<(&WorldAnchor3D, &Transform, Option<&PreviousTransform>)>()
        .iter()
    {
        let world_pos = match prev {
            Some(prev_tf) => {
                interpolate_world_position(prev_tf.0.translation, transform.translation, alpha)
            }
            None => transform.translation,
        };
        out.push(project_world_to_screen(
            anchor.id,
            world_pos,
            anchor.world_offset,
            view_proj,
            logical_canvas_size,
        ));
    }
    out.sort_by_key(|item| item.id);
}

/// Convenience wrapper around [`extract_ecs_world_anchors`] accepting [`ScreenLayoutMetrics`].
pub fn extract_ecs_world_anchors_with_metrics(
    world: &World,
    view_proj: Mat4,
    alpha: f32,
    metrics: &ScreenLayoutMetrics,
    out: &mut Vec<ProjectedAnchor2D>,
) {
    extract_ecs_world_anchors(world, view_proj, alpha, metrics.logical_canvas_size, out);
}

fn sanitize_non_neg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

fn sanitized_safe_bounds(rect: [f32; 4]) -> (Vec2, Vec2) {
    let min_x = if rect[0].is_finite() { rect[0] } else { 0.0 };
    let min_y = if rect[1].is_finite() { rect[1] } else { 0.0 };
    let width = sanitize_non_neg(rect[2]);
    let height = sanitize_non_neg(rect[3]);
    let max_x = min_x + width;
    let max_y = min_y + height;
    if max_x.is_finite() && max_y.is_finite() {
        (Vec2::new(min_x, min_y), Vec2::new(max_x, max_y))
    } else {
        (Vec2::ZERO, Vec2::ZERO)
    }
}

/// Result of projecting a 3D world anchor into safe-area coordinates with deterministic
/// off-screen edge clamping and a directional indicator angle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EdgeIndicatorProjectedAnchor {
    /// Raw 3D-to-2D projection result in logical canvas space.
    pub projected: ProjectedAnchor2D,
    /// Logical UI coordinates: exact projected position when on-screen inside the padded safe
    /// area, or deterministically clamped onto the padded safe-area rectangle edge when off-screen.
    pub position: Vec2,
    /// Physical viewport pixel coordinates corresponding to `position`.
    pub physical_position: Vec2,
    /// Directional angle in radians (`atan2(dy, dx)` in screen space: `0` = right, `+PI/2` = down,
    /// `-PI/2` = up, `±PI` = left). Equals `0.0` when `is_offscreen == false`.
    pub edge_angle_rad: f32,
    /// `true` when the target lies outside the padded safe area, outside depth bounds, or behind
    /// the camera.
    pub is_offscreen: bool,
}

/// Projects a 3D [`WorldAnchor3D`] into logical safe-area coordinates across arbitrary aspect ratios
/// (`16:9`, `21:9`, `4:3`, etc.).
///
/// When the target is outside the padded safe-area rectangle, outside the frustum depth range, or
/// behind the camera (`clip.w <= BEHIND_CAMERA_W_EPSILON`), deterministically clamps the indicator
/// onto the padded safe-area rectangle edge and computes a finite `edge_angle_rad` with zero NaN.
#[must_use]
pub fn project_world_anchor_with_edge_indicator(
    anchor: WorldAnchor3D,
    view_proj: Mat4,
    metrics: &ScreenLayoutMetrics,
    padding: Vec2,
) -> EdgeIndicatorProjectedAnchor {
    let projected = project_world_to_screen(
        anchor.id,
        anchor.fallback_world_pos,
        anchor.world_offset,
        view_proj,
        metrics.logical_canvas_size,
    );

    let (safe_min, safe_max) = sanitized_safe_bounds(metrics.safe_area_rect);
    let pad_x = sanitize_non_neg(padding.x);
    let pad_y = sanitize_non_neg(padding.y);

    let center = Vec2::new(
        (safe_min.x + safe_max.x) * 0.5,
        (safe_min.y + safe_max.y) * 0.5,
    );
    let min_x = (safe_min.x + pad_x).min(center.x);
    let max_x = (safe_max.x - pad_x).max(center.x);
    let min_y = (safe_min.y + pad_y).min(center.y);
    let max_y = (safe_max.y - pad_y).max(center.y);
    let half_x = (max_x - min_x) * 0.5;
    let half_y = (max_y - min_y) * 0.5;

    let in_padded_safe_area = projected.visible
        && projected.ndc.z >= 0.0
        && projected.ndc.z <= 1.0
        && projected.screen_position.x >= min_x
        && projected.screen_position.x <= max_x
        && projected.screen_position.y >= min_y
        && projected.screen_position.y <= max_y;

    if in_padded_safe_area {
        return EdgeIndicatorProjectedAnchor {
            projected,
            position: projected.screen_position,
            physical_position: metrics.logical_to_physical(projected.screen_position),
            edge_angle_rad: 0.0,
            is_offscreen: false,
        };
    }

    let clip_fallback_dir = || -> Vec2 {
        if !anchor.fallback_world_pos.is_finite() || !anchor.world_offset.is_finite() {
            return Vec2::ZERO;
        }
        let target = anchor.fallback_world_pos + anchor.world_offset;
        if !target.is_finite()
            || !metrics.logical_canvas_size.is_finite()
            || metrics.logical_canvas_size.x <= 0.0
            || metrics.logical_canvas_size.y <= 0.0
        {
            return Vec2::ZERO;
        }
        let clip = view_proj * Vec4::new(target.x, target.y, target.z, 1.0);
        let clip_max = clip.x.abs().max(clip.y.abs());
        if clip.x.is_finite() && clip.y.is_finite() && clip_max.is_finite() && clip_max > 1e-6 {
            Vec2::new(
                (clip.x / clip_max) * metrics.logical_canvas_size.x * 0.5,
                (-clip.y / clip_max) * metrics.logical_canvas_size.y * 0.5,
            )
        } else {
            Vec2::ZERO
        }
    };

    let raw_dir = if projected.visible {
        let delta = projected.screen_position - center;
        if delta.is_finite() {
            delta
        } else {
            clip_fallback_dir()
        }
    } else {
        clip_fallback_dir()
    };

    let max_comp = raw_dir.x.abs().max(raw_dir.y.abs());
    let dir = if raw_dir.is_finite() && max_comp.is_finite() && max_comp > 1e-6 {
        Vec2::new(raw_dir.x / max_comp, raw_dir.y / max_comp)
    } else if projected.behind_camera {
        Vec2::new(0.0, 1.0)
    } else {
        Vec2::new(0.0, -1.0)
    };

    let position = if half_x <= 0.0 && half_y <= 0.0 {
        center
    } else {
        let tx = if dir.x.abs() > 1e-6 {
            half_x / dir.x.abs()
        } else {
            f32::INFINITY
        };
        let ty = if dir.y.abs() > 1e-6 {
            half_y / dir.y.abs()
        } else {
            f32::INFINITY
        };
        let t = tx.min(ty);
        if t.is_finite() {
            Vec2::new(
                (center.x + dir.x * t).clamp(min_x, max_x),
                (center.y + dir.y * t).clamp(min_y, max_y),
            )
        } else {
            center
        }
    };

    // 规范化 -0.0 避免 atan2 在左右边缘产生 ±PI 符号抖动。
    let canon_dx = if dir.x == 0.0 { 0.0 } else { dir.x };
    let canon_dy = if dir.y == 0.0 { 0.0 } else { dir.y };
    let edge_angle_rad = canon_dy.atan2(canon_dx);
    EdgeIndicatorProjectedAnchor {
        projected,
        position,
        physical_position: metrics.logical_to_physical(position),
        edge_angle_rad: if edge_angle_rad.is_finite() {
            edge_angle_rad
        } else {
            0.0
        },
        is_offscreen: true,
    }
}

/// 批量将 3D 世界锚点投影至安全区并计算离屏边缘指示器，复用调用方缓冲区并按 `anchor.id` 确定性排序。
pub fn project_world_anchors_with_edge_indicator_batch(
    anchors: &[WorldAnchor3D],
    view_proj: Mat4,
    metrics: &ScreenLayoutMetrics,
    padding: Vec2,
    out: &mut Vec<EdgeIndicatorProjectedAnchor>,
) {
    out.clear();
    out.reserve(anchors.len());
    for &anchor in anchors {
        out.push(project_world_anchor_with_edge_indicator(
            anchor, view_proj, metrics, padding,
        ));
    }
    out.sort_by_key(|item| item.projected.id);
}
