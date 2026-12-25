//! Deterministic CPU frustum light culling, distance/intensity scoring, strict
//! total-order sorting, and slot-budget truncation.
//!
//! 100% pure CPU, headless-testable, zero non-deterministic collections, and
//! bit-exact invariant to candidate input ordering. Non-finite or degenerate
//! inputs (`NaN`, `±Inf`, zero-length directions, non-positive range/intensity)
//! are sanitized or safely culled without panicking.

use std::cmp::Ordering;
use std::f32::consts::{FRAC_PI_2, FRAC_PI_4};

use unbound_3d_core::LightingConfig;
use unbound_3d_pipelines::passes::CsmShadowConfig;
use unbound_engine_core::{Vec3, canonical_f32_bits};

use crate::culling::ViewFrustumPlanes;
use crate::materials::sanitize_linear_color;

/// Default maximum number of active directional lights kept per frame.
pub const DEFAULT_MAX_DIRECTIONAL_LIGHTS: usize = 4;
/// Default maximum number of active local (point + spot) lights kept per frame.
pub const DEFAULT_MAX_LOCAL_LIGHTS: usize = 64;
/// Default maximum total active lights kept per frame.
pub const DEFAULT_MAX_TOTAL_LIGHTS: usize = 68;

const MIN_DIRECTION_LEN_SQ: f32 = 1e-10;
const MIN_CONE_ANGLE_RAD: f32 = 1e-4;
const MAX_LIGHT_INTENSITY: f32 = 1_000_000.0;
const MAX_LIGHT_RANGE: f32 = 100_000.0;
const DEFAULT_MIN_EFFECTIVE_INTENSITY: f32 = 1e-4;
const DEFAULT_MAX_CULL_DISTANCE: f32 = 500.0;

/// Supported analytical light types for CPU culling and budget sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum LightKind {
    /// Infinite-distance directional light (e.g., sun/moon).
    #[default]
    Directional = 0,
    /// Omnidirectional local point light bounded by `range`.
    Point = 1,
    /// Cone-shaped local spot light bounded by `range` and `outer_cone_angle_rad`.
    Spot = 2,
}

/// Configuration controlling light culling thresholds and active slot budgets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LightCullingConfig {
    /// Maximum number of directional lights retained after sorting.
    pub max_directional_lights: usize,
    /// Maximum number of local (point + spot) lights retained after sorting.
    pub max_local_lights: usize,
    /// Hard cap on total active lights (directional + local).
    pub max_total_lights: usize,
    /// Minimum luminance-weighted effective intensity required to keep a light.
    pub min_effective_intensity: f32,
    /// Maximum distance from the camera to a local light's outer reach; `0.0` disables distance cap.
    pub max_cull_distance: f32,
}

impl Default for LightCullingConfig {
    fn default() -> Self {
        Self {
            max_directional_lights: DEFAULT_MAX_DIRECTIONAL_LIGHTS,
            max_local_lights: DEFAULT_MAX_LOCAL_LIGHTS,
            max_total_lights: DEFAULT_MAX_TOTAL_LIGHTS,
            min_effective_intensity: DEFAULT_MIN_EFFECTIVE_INTENSITY,
            max_cull_distance: DEFAULT_MAX_CULL_DISTANCE,
        }
    }
}

impl LightCullingConfig {
    /// Sets the directional light slot budget.
    #[must_use]
    pub const fn with_max_directional_lights(mut self, count: usize) -> Self {
        self.max_directional_lights = count;
        self
    }

    /// Sets the local (point + spot) light slot budget.
    #[must_use]
    pub const fn with_max_local_lights(mut self, count: usize) -> Self {
        self.max_local_lights = count;
        self
    }

    /// Sets the hard cap on total active lights.
    #[must_use]
    pub const fn with_max_total_lights(mut self, count: usize) -> Self {
        self.max_total_lights = count;
        self
    }

    /// Sets the minimum effective intensity threshold.
    #[must_use]
    pub const fn with_min_effective_intensity(mut self, min_intensity: f32) -> Self {
        self.min_effective_intensity = min_intensity;
        self
    }

    /// Sets the maximum cull distance for local lights (`0.0` disables distance culling).
    #[must_use]
    pub const fn with_max_cull_distance(mut self, max_distance: f32) -> Self {
        self.max_cull_distance = max_distance;
        self
    }

    /// Returns a sanitized copy with all floating-point thresholds clamped to finite non-negative ranges.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let min_effective_intensity =
            if self.min_effective_intensity.is_finite() && self.min_effective_intensity >= 0.0 {
                self.min_effective_intensity
            } else {
                DEFAULT_MIN_EFFECTIVE_INTENSITY
            };
        let max_cull_distance =
            if self.max_cull_distance.is_finite() && self.max_cull_distance >= 0.0 {
                self.max_cull_distance
            } else {
                DEFAULT_MAX_CULL_DISTANCE
            };
        Self {
            max_directional_lights: self.max_directional_lights,
            max_local_lights: self.max_local_lights,
            max_total_lights: self.max_total_lights,
            min_effective_intensity,
            max_cull_distance,
        }
    }
}

/// Candidate light submitted to [`LightCullingPipeline`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LightInput {
    /// Stable unique light identifier used for strict total-order tie-breaking.
    pub light_id: u32,
    /// Analytical light type (`Directional`, `Point`, or `Spot`).
    pub kind: LightKind,
    /// World-space position (used by `Point` and `Spot`; ignored by `Directional`).
    pub position: Vec3,
    /// World-space travel direction (used by `Directional` and `Spot`; ignored by `Point`).
    pub direction: Vec3,
    /// Linear RGB color in `[0.0, 1.0]`.
    pub color: [f32; 3],
    /// Radiometric intensity multiplier (must be finite and positive).
    pub intensity: f32,
    /// Attenuation radius / reach in world units (used by `Point` and `Spot`).
    pub range: f32,
    /// Spot light inner cone half-angle in radians (clamped to `[0.0, outer_cone_angle_rad]`).
    pub inner_cone_angle_rad: f32,
    /// Spot light outer cone half-angle in radians (must be finite and positive, clamped to `PI / 2`).
    pub outer_cone_angle_rad: f32,
    /// Whether this light casts shadows.
    pub cast_shadows: bool,
    /// Coarse enable toggle.
    pub enabled: bool,
}

impl LightInput {
    /// Constructs an enabled directional light.
    #[must_use]
    pub const fn directional(
        light_id: u32,
        direction: Vec3,
        color: [f32; 3],
        intensity: f32,
    ) -> Self {
        Self {
            light_id,
            kind: LightKind::Directional,
            position: Vec3::ZERO,
            direction,
            color,
            intensity,
            range: 0.0,
            inner_cone_angle_rad: 0.0,
            outer_cone_angle_rad: 0.0,
            cast_shadows: true,
            enabled: true,
        }
    }

    /// Constructs an enabled point light.
    #[must_use]
    pub const fn point(
        light_id: u32,
        position: Vec3,
        range: f32,
        color: [f32; 3],
        intensity: f32,
    ) -> Self {
        Self {
            light_id,
            kind: LightKind::Point,
            position,
            direction: Vec3::NEG_Y,
            color,
            intensity,
            range,
            inner_cone_angle_rad: 0.0,
            outer_cone_angle_rad: 0.0,
            cast_shadows: false,
            enabled: true,
        }
    }

    /// Constructs an enabled spot light.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn spot(
        light_id: u32,
        position: Vec3,
        direction: Vec3,
        range: f32,
        inner_cone_angle_rad: f32,
        outer_cone_angle_rad: f32,
        color: [f32; 3],
        intensity: f32,
    ) -> Self {
        Self {
            light_id,
            kind: LightKind::Spot,
            position,
            direction,
            color,
            intensity,
            range,
            inner_cone_angle_rad,
            outer_cone_angle_rad,
            cast_shadows: false,
            enabled: true,
        }
    }

    /// Sets whether this light casts shadows.
    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.cast_shadows = cast_shadows;
        self
    }

    /// Sets the coarse enable flag.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Sanitized, culled, scored, and sorted light ready for shader slot upload.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CulledLight {
    /// Stable unique light identifier.
    pub light_id: u32,
    /// Analytical light type.
    pub kind: LightKind,
    /// Sanitized world-space position (`Vec3::ZERO` for directional lights).
    pub position: Vec3,
    /// Unit-length sanitized direction (`Vec3::NEG_Y` for point lights).
    pub direction: Vec3,
    /// Sanitized linear RGB color in `[0.0, 1.0]`.
    pub color: [f32; 3],
    /// Sanitized positive finite intensity.
    pub intensity: f32,
    /// Sanitized attenuation range (`0.0` for directional lights).
    pub range: f32,
    /// Sanitized spot inner cone half-angle in radians (`0.0` for non-spot lights).
    pub inner_cone_angle_rad: f32,
    /// Sanitized spot outer cone half-angle in radians (`0.0` for non-spot lights).
    pub outer_cone_angle_rad: f32,
    /// Distance from the camera (`0.0` for directional lights).
    pub distance_to_camera: f32,
    /// Deterministic importance score (higher sorts first).
    pub score: f32,
    /// Whether this light casts shadows.
    pub cast_shadows: bool,
}

impl CulledLight {
    /// 将方向光裁剪结果同步至上游 [`LightingConfig`] 主光字段。
    ///
    /// 方向约定对齐：`CulledLight::direction` 为光线传播方向（从光源指向场景），
    /// 而上游 `LightingConfig::key_light_direction` 为指向光源的方向向量，因此取反映射。
    /// 非方向光调用时保持 `base` 不变。
    #[must_use]
    pub fn apply_to_lighting_config(&self, mut base: LightingConfig) -> LightingConfig {
        if self.kind == LightKind::Directional {
            base.key_light_direction = (-self.direction).to_array();
            base.key_light_color = self.color;
            base.key_light_intensity = self.intensity;
        }
        base
    }
}

/// Per-frame diagnostic counters produced by [`LightCullingPipeline::cull_and_sort`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LightCullingStats {
    /// Total candidate lights submitted this frame.
    pub total_candidates: usize,
    /// Lights skipped because `enabled == false`.
    pub culled_by_disabled: usize,
    /// Lights rejected due to non-finite, zero, or degenerate parameters.
    pub culled_by_invalid_input: usize,
    /// Local lights rejected by the view frustum.
    pub culled_by_frustum: usize,
    /// Local lights rejected by `max_cull_distance`.
    pub culled_by_distance: usize,
    /// Visible lights dropped due to directional, local, or total slot budgets.
    pub culled_by_budget: usize,
    /// Retained directional lights.
    pub active_directional_lights: usize,
    /// Retained point lights.
    pub active_point_lights: usize,
    /// Retained spot lights.
    pub active_spot_lights: usize,
    /// Total retained active lights.
    pub active_total_lights: usize,
}

/// Deterministic CPU light culling and budget-sorting pipeline.
#[derive(Debug, Clone)]
pub struct LightCullingPipeline {
    config: LightCullingConfig,
    active_lights: Vec<CulledLight>,
    last_stats: LightCullingStats,
    frame_count: u64,
}

impl Default for LightCullingPipeline {
    fn default() -> Self {
        Self::new(LightCullingConfig::default())
    }
}

impl LightCullingPipeline {
    /// Creates a new light culling pipeline with sanitized configuration.
    #[must_use]
    pub fn new(config: LightCullingConfig) -> Self {
        Self {
            config: config.sanitized(),
            active_lights: Vec::new(),
            last_stats: LightCullingStats::default(),
            frame_count: 0,
        }
    }

    /// Returns the active sanitized configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> LightCullingConfig {
        self.config
    }

    /// Updates the culling configuration (sanitized immediately).
    pub fn set_config(&mut self, config: LightCullingConfig) {
        self.config = config.sanitized();
    }

    /// Returns the sorted, budget-truncated active lights from the most recent frame.
    #[inline]
    #[must_use]
    pub fn active_lights(&self) -> &[CulledLight] {
        &self.active_lights
    }

    /// Iterates over retained directional lights in deterministic priority order.
    pub fn directional_lights(&self) -> impl Iterator<Item = &CulledLight> {
        self.active_lights
            .iter()
            .filter(|light| light.kind == LightKind::Directional)
    }

    /// Iterates over retained local (point + spot) lights in deterministic priority order.
    pub fn local_lights(&self) -> impl Iterator<Item = &CulledLight> {
        self.active_lights
            .iter()
            .filter(|light| light.kind != LightKind::Directional)
    }

    /// 返回按确定性优先级排序后的主方向光（若存在）。
    #[must_use]
    pub fn primary_directional_light(&self) -> Option<&CulledLight> {
        self.directional_lights().next()
    }

    /// 返回按确定性优先级排序后且开启阴影投射的主方向光（若存在）。
    #[must_use]
    pub fn primary_shadow_caster(&self) -> Option<&CulledLight> {
        self.directional_lights().find(|light| light.cast_shadows)
    }

    /// 将当前帧裁剪排序后的主方向光接通至上游 [`LightingConfig`]。
    ///
    /// 若本帧无保留方向光，则原样返回 `base`。
    #[must_use]
    pub fn to_lighting_config(&self, base: LightingConfig) -> LightingConfig {
        self.primary_directional_light()
            .map_or(base, |light| light.apply_to_lighting_config(base))
    }

    /// 将当前帧开启阴影投射的主方向光方向同步至上游 `unbound-3d-pipelines` 的 [`CsmShadowConfig`]。
    ///
    /// 方向约定对齐：`CulledLight::direction` 与 `CsmShadowConfig::light_direction` 均为从光源指向场景。
    /// 若本帧无投射阴影的方向光，返回 `None`。
    #[must_use]
    pub fn to_csm_shadow_config(&self, mut base: CsmShadowConfig) -> Option<CsmShadowConfig> {
        let caster = self.primary_shadow_caster()?;
        base.light_direction = caster.direction.to_array();
        Some(base)
    }

    /// Returns the statistics from the most recent [`Self::cull_and_sort`] call.
    #[inline]
    #[must_use]
    pub const fn last_stats(&self) -> &LightCullingStats {
        &self.last_stats
    }

    /// Returns the total number of frames processed since creation or PIE reset.
    #[inline]
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }

    /// Executes deterministic frustum culling, distance/intensity scoring, strict total-order
    /// sorting, and budget truncation over `candidates`.
    ///
    /// Output is bit-exact invariant to candidate input ordering.
    pub fn cull_and_sort(
        &mut self,
        frustum: &ViewFrustumPlanes,
        camera_pos: Vec3,
        candidates: &[LightInput],
    ) -> LightCullingStats {
        self.active_lights.clear();
        self.frame_count = self.frame_count.saturating_add(1);

        let cfg = self.config.sanitized();
        let mut stats = LightCullingStats {
            total_candidates: candidates.len(),
            ..LightCullingStats::default()
        };

        if !camera_pos.is_finite() {
            stats.culled_by_invalid_input = candidates.len();
            self.last_stats = stats;
            return stats;
        }

        if !frustum.is_valid() {
            stats.culled_by_frustum = candidates.len();
            self.last_stats = stats;
            return stats;
        }

        let mut directional_pool = Vec::new();
        let mut local_pool = Vec::new();

        for input in candidates {
            if !input.enabled {
                stats.culled_by_disabled += 1;
                continue;
            }

            if !input.intensity.is_finite() || input.intensity <= 0.0 {
                stats.culled_by_invalid_input += 1;
                continue;
            }
            let intensity = input.intensity.min(MAX_LIGHT_INTENSITY);

            let color = sanitize_linear_color(input.color);
            let luminance = linear_luminance(color);
            let effective_intensity = intensity * luminance;
            if !effective_intensity.is_finite() || effective_intensity < cfg.min_effective_intensity
            {
                stats.culled_by_invalid_input += 1;
                continue;
            }

            match input.kind {
                LightKind::Directional => {
                    let Some(direction) = normalize_finite(input.direction) else {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    };
                    directional_pool.push(CulledLight {
                        light_id: input.light_id,
                        kind: LightKind::Directional,
                        position: Vec3::ZERO,
                        direction,
                        color,
                        intensity,
                        range: 0.0,
                        inner_cone_angle_rad: 0.0,
                        outer_cone_angle_rad: 0.0,
                        distance_to_camera: 0.0,
                        score: effective_intensity,
                        cast_shadows: input.cast_shadows,
                    });
                }
                LightKind::Point => {
                    if !input.position.is_finite() || !input.range.is_finite() || input.range <= 0.0
                    {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    }
                    let range = input.range.min(MAX_LIGHT_RANGE);
                    let distance = (input.position - camera_pos).length();
                    if !distance.is_finite() {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    }
                    if cfg.max_cull_distance > 0.0 && (distance - range) > cfg.max_cull_distance {
                        stats.culled_by_distance += 1;
                        continue;
                    }
                    if !frustum.intersects_sphere(input.position, range) {
                        stats.culled_by_frustum += 1;
                        continue;
                    }
                    let score = compute_local_light_score(effective_intensity, distance, range);
                    local_pool.push(CulledLight {
                        light_id: input.light_id,
                        kind: LightKind::Point,
                        position: input.position,
                        direction: Vec3::NEG_Y,
                        color,
                        intensity,
                        range,
                        inner_cone_angle_rad: 0.0,
                        outer_cone_angle_rad: 0.0,
                        distance_to_camera: distance,
                        score,
                        cast_shadows: input.cast_shadows,
                    });
                }
                LightKind::Spot => {
                    if !input.position.is_finite() || !input.range.is_finite() || input.range <= 0.0
                    {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    }
                    let Some(direction) = normalize_finite(input.direction) else {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    };
                    if !input.outer_cone_angle_rad.is_finite()
                        || input.outer_cone_angle_rad <= MIN_CONE_ANGLE_RAD
                    {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    }
                    let range = input.range.min(MAX_LIGHT_RANGE);
                    let outer = input
                        .outer_cone_angle_rad
                        .clamp(MIN_CONE_ANGLE_RAD, FRAC_PI_2);
                    let inner = if input.inner_cone_angle_rad.is_finite() {
                        input.inner_cone_angle_rad.clamp(0.0, outer)
                    } else {
                        0.0
                    };

                    let distance = (input.position - camera_pos).length();
                    if !distance.is_finite() {
                        stats.culled_by_invalid_input += 1;
                        continue;
                    }
                    if cfg.max_cull_distance > 0.0 && (distance - range) > cfg.max_cull_distance {
                        stats.culled_by_distance += 1;
                        continue;
                    }

                    let (sphere_center, sphere_radius) =
                        spot_bounding_sphere(input.position, direction, range, outer);
                    if !frustum.intersects_sphere(sphere_center, sphere_radius) {
                        stats.culled_by_frustum += 1;
                        continue;
                    }

                    let score = compute_local_light_score(effective_intensity, distance, range);
                    local_pool.push(CulledLight {
                        light_id: input.light_id,
                        kind: LightKind::Spot,
                        position: input.position,
                        direction,
                        color,
                        intensity,
                        range,
                        inner_cone_angle_rad: inner,
                        outer_cone_angle_rad: outer,
                        distance_to_camera: distance,
                        score,
                        cast_shadows: input.cast_shadows,
                    });
                }
            }
        }

        // Strict total-order sort: higher score first, then ascending stable `light_id`.
        directional_pool.sort_by(cmp_culled_lights);
        local_pool.sort_by(cmp_culled_lights);

        let dir_cap = cfg.max_directional_lights.min(cfg.max_total_lights);
        let kept_dir = directional_pool.len().min(dir_cap);
        stats.culled_by_budget += directional_pool.len().saturating_sub(kept_dir);

        let remaining_total = cfg.max_total_lights.saturating_sub(kept_dir);
        let local_cap = cfg.max_local_lights.min(remaining_total);
        let kept_local = local_pool.len().min(local_cap);
        stats.culled_by_budget += local_pool.len().saturating_sub(kept_local);

        self.active_lights.reserve(kept_dir + kept_local);
        self.active_lights
            .extend(directional_pool.into_iter().take(kept_dir));
        self.active_lights
            .extend(local_pool.into_iter().take(kept_local));

        for light in &self.active_lights {
            match light.kind {
                LightKind::Directional => stats.active_directional_lights += 1,
                LightKind::Point => stats.active_point_lights += 1,
                LightKind::Spot => stats.active_spot_lights += 1,
            }
        }
        stats.active_total_lights = self.active_lights.len();
        self.last_stats = stats;
        stats
    }

    /// Computes a deterministic 64-bit FNV-1a hash over active lights, stats, and frame counter.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.frame_count);
        fnv_u64(&mut h, self.last_stats.total_candidates as u64);
        fnv_u64(&mut h, self.last_stats.culled_by_disabled as u64);
        fnv_u64(&mut h, self.last_stats.culled_by_invalid_input as u64);
        fnv_u64(&mut h, self.last_stats.culled_by_frustum as u64);
        fnv_u64(&mut h, self.last_stats.culled_by_distance as u64);
        fnv_u64(&mut h, self.last_stats.culled_by_budget as u64);
        fnv_u64(&mut h, self.active_lights.len() as u64);
        for light in &self.active_lights {
            fnv_u64(&mut h, u64::from(light.light_id));
            fnv_u64(&mut h, light.kind as u64);
            fnv_vec3(&mut h, light.position);
            fnv_vec3(&mut h, light.direction);
            for ch in light.color {
                fnv_f32(&mut h, ch);
            }
            fnv_f32(&mut h, light.intensity);
            fnv_f32(&mut h, light.range);
            fnv_f32(&mut h, light.inner_cone_angle_rad);
            fnv_f32(&mut h, light.outer_cone_angle_rad);
            fnv_f32(&mut h, light.distance_to_camera);
            fnv_f32(&mut h, light.score);
            fnv_u64(&mut h, u64::from(light.cast_shadows));
        }
        h
    }

    /// Clears active lights, stats, and frame counter for PIE zero-residue isolation.
    pub fn reset_for_pie(&mut self) {
        self.active_lights.clear();
        self.last_stats = LightCullingStats::default();
        self.frame_count = 0;
    }
}

#[inline]
fn cmp_culled_lights(a: &CulledLight, b: &CulledLight) -> Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.light_id.cmp(&b.light_id))
        .then_with(|| a.kind.cmp(&b.kind))
}

#[inline]
fn linear_luminance(color: [f32; 3]) -> f32 {
    0.2126 * color[0] + 0.7152 * color[1] + 0.0722 * color[2]
}

#[inline]
fn compute_local_light_score(effective_intensity: f32, distance: f32, range: f32) -> f32 {
    let range_weight = 1.0 + range * 0.01;
    let denom = 1.0 + distance * distance;
    let score = (effective_intensity * range_weight) / denom;
    if score.is_finite() && score > 0.0 {
        score
    } else {
        0.0
    }
}

#[inline]
fn normalize_finite(v: Vec3) -> Option<Vec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= MIN_DIRECTION_LEN_SQ {
        return None;
    }
    let normalized = v * len_sq.sqrt().recip();
    if normalized.is_finite() {
        Some(normalized)
    } else {
        None
    }
}

/// Computes the tightest conservative bounding sphere enclosing a spot light cone.
#[inline]
fn spot_bounding_sphere(
    apex: Vec3,
    unit_dir: Vec3,
    range: f32,
    outer_half_angle_rad: f32,
) -> (Vec3, f32) {
    let (sin_a, cos_a) = outer_half_angle_rad.sin_cos();
    if outer_half_angle_rad > FRAC_PI_4 {
        let center = apex + unit_dir * (range * cos_a);
        let radius = range * sin_a;
        (center, radius)
    } else {
        let radius = range / (2.0 * cos_a);
        let center = apex + unit_dir * radius;
        (center, radius)
    }
}

#[inline]
fn fnv_u64(hash: &mut u64, value: u64) {
    for b in value.to_le_bytes() {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

#[inline]
fn fnv_f32(hash: &mut u64, value: f32) {
    fnv_u64(hash, u64::from(canonical_f32_bits(value)));
}

#[inline]
fn fnv_vec3(hash: &mut u64, v: Vec3) {
    fnv_f32(hash, v.x);
    fnv_f32(hash, v.y);
    fnv_f32(hash, v.z);
}
