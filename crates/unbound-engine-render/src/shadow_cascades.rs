//! Deterministic CPU Cascaded Shadow Map (CSM) frustum splitting and texel-snapped
//! light-space projection matrices.
//!
//! Uses Zhang et al.'s Practical Split Scheme blended between uniform and logarithmic
//! depth partitions, right-handed `[0, 1]` depth orthographic projections (matching
//! Vulkan 1.3 / `unbound-3d`), world-anchored texel snapping to eliminate shadow
//! swimming under camera translation, and defensive guards for degenerate cameras,
//! inverted/invalid near-far planes, and non-finite inputs.

use std::f32::consts::{FRAC_PI_4, PI};

use unbound_3d_core::{CameraProjection, CameraState, RenderLayerMask};
use unbound_3d_pipelines::passes::csm_shadow::MAX_CSM_CASCADES;
use unbound_3d_pipelines::passes::{
    CsmCascadeInfo, CsmCascadePlan, CsmShadowConfig, CsmShadowPart, compute_csm_cascades,
};
use unbound_3d_render::RenderResult;
use unbound_engine_core::{Mat4, Vec3, Vec4, canonical_f32_bits};

use crate::culling::ViewFrustumPlanes;

/// 最大支持的阴影级联数量（与上游 `unbound-3d-pipelines` `MAX_CSM_CASCADES` 单一真值对齐）。
pub const MAX_SHADOW_CASCADES: usize = MAX_CSM_CASCADES as usize;

const MIN_NEAR_PLANE: f32 = 0.01;
const MAX_NEAR_PLANE: f32 = 10_000.0;
const MIN_DEPTH_SPAN: f32 = 0.05;
const MIN_FOV_Y_RAD: f32 = 0.05;
const MAX_FOV_Y_RAD: f32 = PI - 0.05;
const MIN_ASPECT: f32 = 0.05;
const MAX_ASPECT: f32 = 20.0;
const MIN_SHADOW_RESOLUTION: u32 = 64;
const MAX_SHADOW_RESOLUTION: u32 = 16_384;
const DEFAULT_LIGHT_DIR: Vec3 = Vec3::new(-0.353_553_38, -0.866_025_4, -0.353_553_38);
const RADIUS_QUANTUM_INV: f32 = 16.0;

/// Configuration for Cascaded Shadow Map (CSM) splitting and texel stabilization.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CsmConfig {
    /// Number of cascades in `[1, MAX_SHADOW_CASCADES]` (default `4`).
    pub cascade_count: usize,
    /// Practical Split Scheme blend factor in `[0.0, 1.0]` (`0.0` = uniform, `1.0` = logarithmic).
    pub lambda: f32,
    /// Shadow map resolution in texels along each axis (clamped to `[64, 16384]`).
    pub shadow_map_resolution: u32,
    /// Maximum shadow draw distance from the camera; clamps camera far plane when smaller.
    pub max_shadow_distance: f32,
    /// Extra pull-back distance along `-light_dir` to capture off-frustum shadow casters.
    pub z_extension_back: f32,
    /// Enables light-space texel grid snapping to prevent shadow edge swimming.
    pub stabilize_texels: bool,
}

impl Default for CsmConfig {
    fn default() -> Self {
        Self {
            cascade_count: MAX_SHADOW_CASCADES,
            lambda: 0.75,
            shadow_map_resolution: 2048,
            max_shadow_distance: 120.0,
            z_extension_back: 25.0,
            stabilize_texels: true,
        }
    }
}

impl CsmConfig {
    /// Sets the number of cascades (sanitized to `[1, MAX_SHADOW_CASCADES]`).
    #[must_use]
    pub const fn with_cascade_count(mut self, count: usize) -> Self {
        self.cascade_count = count;
        self
    }

    /// Sets the Practical Split Scheme lambda in `[0.0, 1.0]`.
    #[must_use]
    pub const fn with_lambda(mut self, lambda: f32) -> Self {
        self.lambda = lambda;
        self
    }

    /// Sets the shadow map resolution in texels.
    #[must_use]
    pub const fn with_resolution(mut self, resolution: u32) -> Self {
        self.shadow_map_resolution = resolution;
        self
    }

    /// Sets the maximum shadow distance from the camera.
    #[must_use]
    pub const fn with_max_shadow_distance(mut self, distance: f32) -> Self {
        self.max_shadow_distance = distance;
        self
    }

    /// Sets the back-extension distance along `-light_dir` for upstream casters.
    #[must_use]
    pub const fn with_z_extension_back(mut self, extension: f32) -> Self {
        self.z_extension_back = extension;
        self
    }

    /// Enables or disables texel snapping stabilization.
    #[must_use]
    pub const fn with_stabilize_texels(mut self, stabilize: bool) -> Self {
        self.stabilize_texels = stabilize;
        self
    }

    /// Returns a sanitized copy with all fields clamped to safe finite ranges.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let cascade_count = self.cascade_count.clamp(1, MAX_SHADOW_CASCADES);
        let lambda = if self.lambda.is_finite() {
            self.lambda.clamp(0.0, 1.0)
        } else {
            0.75
        };
        let shadow_map_resolution = self
            .shadow_map_resolution
            .clamp(MIN_SHADOW_RESOLUTION, MAX_SHADOW_RESOLUTION);
        let max_shadow_distance =
            if self.max_shadow_distance.is_finite() && self.max_shadow_distance > MIN_DEPTH_SPAN {
                self.max_shadow_distance
            } else {
                120.0
            };
        let z_extension_back = if self.z_extension_back.is_finite() && self.z_extension_back >= 0.0
        {
            self.z_extension_back
        } else {
            25.0
        };
        Self {
            cascade_count,
            lambda,
            shadow_map_resolution,
            max_shadow_distance,
            z_extension_back,
            stabilize_texels: self.stabilize_texels,
        }
    }

    /// 转换为上游 `unbound-3d-pipelines` 的 [`CsmShadowConfig`]，接通可插拔 CSM 阴影零件库。
    #[must_use]
    pub fn to_upstream_shadow_config(
        &self,
        camera: &CsmCameraInput,
        light_direction: Vec3,
        layer_mask: RenderLayerMask,
    ) -> CsmShadowConfig {
        let cfg = self.sanitized();
        let cam = SanitizedCamera::from_input(*camera, cfg.max_shadow_distance);
        let dir = normalize_or_fallback(light_direction, DEFAULT_LIGHT_DIR);
        let mut upstream = CsmShadowConfig::standard(dir.to_array(), layer_mask);
        upstream.cascade_count = cfg.cascade_count as u32;
        upstream.resolution = cfg.shadow_map_resolution;
        upstream.split_lambda = cfg.lambda;
        upstream.near_plane = cam.near;
        upstream.far_plane = cam.far;
        upstream.scene_radius = (cam.far * 0.5).max(1.0);
        upstream
    }

    /// 从上游 `unbound-3d-pipelines` 的 [`CsmShadowConfig`] 反向对齐构造引擎侧 [`CsmConfig`]。
    #[must_use]
    pub fn from_upstream_shadow_config(config: &CsmShadowConfig) -> Self {
        Self {
            cascade_count: config.cascade_count as usize,
            lambda: config.split_lambda,
            shadow_map_resolution: config.resolution,
            max_shadow_distance: config.far_plane,
            ..Self::default()
        }
        .sanitized()
    }
}

/// Camera description consumed by CSM cascade computation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CsmCameraInput {
    /// Camera world-space position.
    pub position: Vec3,
    /// Camera world-space forward direction.
    pub forward: Vec3,
    /// Camera world-space up hint.
    pub up: Vec3,
    /// Vertical field of view in radians (used for perspective cameras).
    pub fov_y_rad: f32,
    /// Viewport aspect ratio (`width / height`).
    pub aspect: f32,
    /// Near clip plane distance.
    pub near: f32,
    /// Far clip plane distance.
    pub far: f32,
    /// Optional orthographic half-height; when `Some`, frustum slices use orthographic bounds.
    pub ortho_half_height: Option<f32>,
}

impl Default for CsmCameraInput {
    fn default() -> Self {
        Self {
            position: Vec3::new(0.0, 5.0, 10.0),
            forward: Vec3::new(0.0, -0.4, -0.9).normalize(),
            up: Vec3::Y,
            fov_y_rad: FRAC_PI_4,
            aspect: 16.0 / 9.0,
            near: 0.1,
            far: 200.0,
            ortho_half_height: None,
        }
    }
}

impl CsmCameraInput {
    /// Constructs a perspective camera input for CSM calculation.
    #[must_use]
    pub const fn perspective(
        position: Vec3,
        forward: Vec3,
        up: Vec3,
        fov_y_rad: f32,
        aspect: f32,
        near: f32,
        far: f32,
    ) -> Self {
        Self {
            position,
            forward,
            up,
            fov_y_rad,
            aspect,
            near,
            far,
            ortho_half_height: None,
        }
    }

    /// Converts an [`unbound_3d_core::CameraState`] and viewport aspect ratio into a [`CsmCameraInput`].
    #[must_use]
    pub fn from_camera_state(state: &CameraState, aspect: f32) -> Self {
        let position = Vec3::from_array(state.position);
        let target = Vec3::from_array(state.target);
        let forward = target - position;
        let up = Vec3::from_array(state.up);
        let (fov_y_rad, ortho_half_height) = match state.projection {
            CameraProjection::Perspective { fov_y_rad } => (fov_y_rad, None),
            CameraProjection::Orthographic { half_height } => (FRAC_PI_4, Some(half_height)),
        };
        Self {
            position,
            forward,
            up,
            fov_y_rad,
            aspect,
            near: state.near,
            far: state.far,
            ortho_half_height,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SanitizedCamera {
    position: Vec3,
    right: Vec3,
    up: Vec3,
    forward: Vec3,
    fov_y_rad: f32,
    aspect: f32,
    near: f32,
    far: f32,
    ortho_half_height: Option<f32>,
}

impl SanitizedCamera {
    fn from_input(input: CsmCameraInput, max_shadow_distance: f32) -> Self {
        let position = if input.position.is_finite() {
            input.position
        } else {
            Vec3::ZERO
        };

        let forward = normalize_or_fallback(input.forward, -Vec3::Z);
        let up_hint = normalize_or_fallback(input.up, Vec3::Y);
        let (right, up) = build_orthonormal_basis(forward, up_hint);

        let fov_y_rad = if input.fov_y_rad.is_finite() {
            input.fov_y_rad.clamp(MIN_FOV_Y_RAD, MAX_FOV_Y_RAD)
        } else {
            FRAC_PI_4
        };

        let aspect = if input.aspect.is_finite() && input.aspect > 0.0 {
            input.aspect.clamp(MIN_ASPECT, MAX_ASPECT)
        } else {
            16.0 / 9.0
        };

        let (near, far) = sanitize_near_far(input.near, input.far, max_shadow_distance);

        let ortho_half_height = input.ortho_half_height.map(|h| {
            if h.is_finite() && h > 0.01 {
                h.min(10_000.0)
            } else {
                10.0
            }
        });

        Self {
            position,
            right,
            up,
            forward,
            fov_y_rad,
            aspect,
            near,
            far,
            ortho_half_height,
        }
    }

    fn slice_corners(&self, split_near: f32, split_far: f32) -> [Vec3; 8] {
        let (near_half_h, near_half_w, far_half_h, far_half_w) =
            if let Some(half_h) = self.ortho_half_height {
                let half_w = half_h * self.aspect;
                (half_h, half_w, half_h, half_w)
            } else {
                let tan_half_fov = (self.fov_y_rad * 0.5).tan();
                let nh = split_near * tan_half_fov;
                let nw = nh * self.aspect;
                let fh = split_far * tan_half_fov;
                let fw = fh * self.aspect;
                (nh, nw, fh, fw)
            };

        let near_center = self.position + self.forward * split_near;
        let far_center = self.position + self.forward * split_far;

        let n_rx = self.right * near_half_w;
        let n_uy = self.up * near_half_h;
        let f_rx = self.right * far_half_w;
        let f_uy = self.up * far_half_h;

        [
            near_center - n_rx - n_uy,
            near_center + n_rx - n_uy,
            near_center + n_rx + n_uy,
            near_center - n_rx + n_uy,
            far_center - f_rx - f_uy,
            far_center + f_rx - f_uy,
            far_center + f_rx + f_uy,
            far_center - f_rx + f_uy,
        ]
    }
}

/// Computes `cascade_count + 1` strictly increasing split depths using the Practical Split Scheme.
///
/// Blends logarithmic and uniform splits via `lambda` (`0.0` = pure uniform, `1.0` = pure
/// logarithmic). Non-finite or inverted `(near, far)` inputs are safely guarded so the returned
/// slice is always finite and strictly monotonic.
#[must_use]
pub fn compute_practical_splits(
    near: f32,
    far: f32,
    cascade_count: usize,
    lambda: f32,
) -> Vec<f32> {
    let count = cascade_count.clamp(1, MAX_SHADOW_CASCADES);
    let safe_lambda = if lambda.is_finite() {
        lambda.clamp(0.0, 1.0)
    } else {
        0.75
    };
    let (safe_near, safe_far) = sanitize_near_far(near, far, f32::INFINITY);

    let mut splits = Vec::with_capacity(count + 1);
    splits.push(safe_near);

    let ratio = safe_far / safe_near;
    let range = safe_far - safe_near;

    for i in 1..count {
        let p = (i as f32) / (count as f32);
        let log_split = safe_near * ratio.powf(p);
        let uni_split = safe_near + range * p;
        let blended = safe_lambda * log_split + (1.0 - safe_lambda) * uni_split;
        let prev = *splits.last().unwrap_or(&safe_near);
        let min_next = prev + (range * 1e-4).max(1e-4);
        let max_next = safe_far - (range * 1e-4).max(1e-4) * ((count - i) as f32);
        let guarded = if blended.is_finite() {
            blended.clamp(min_next, max_next.max(min_next))
        } else {
            uni_split.clamp(min_next, max_next.max(min_next))
        };
        splits.push(guarded);
    }

    splits.push(safe_far);
    splits
}

/// Precomputed data for a single directional shadow cascade.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShadowCascade {
    /// Zero-based cascade index (`0` = closest to camera).
    pub index: usize,
    /// View-space near depth of this cascade slice.
    pub split_near: f32,
    /// View-space far depth of this cascade slice.
    pub split_far: f32,
    /// Right-handed light-space view matrix.
    pub view: Mat4,
    /// Right-handed `[0, 1]` depth orthographic projection matrix.
    pub proj: Mat4,
    /// Combined light-space view-projection matrix (`proj * view`).
    pub view_proj: Mat4,
    /// Extracted normalized light-space frustum planes for shadow caster culling.
    pub frustum: ViewFrustumPlanes,
    /// World-space bounding sphere center (before snapping).
    pub bounding_center: Vec3,
    /// Quantized world-space bounding sphere radius.
    pub bounding_radius: f32,
    /// World units covered by a single shadow map texel (`2 * radius / resolution`).
    pub texel_world_size: f32,
    /// Snapped light-space XY origin in world units.
    pub snapped_light_origin: [f32; 2],
}

impl ShadowCascade {
    /// Returns `true` when all matrices, vectors, scalars, and frustum planes are finite and valid.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.split_near.is_finite()
            && self.split_far.is_finite()
            && self.split_far > self.split_near
            && self.view.is_finite()
            && self.proj.is_finite()
            && self.view_proj.is_finite()
            && self.frustum.is_valid()
            && self.bounding_center.is_finite()
            && self.bounding_radius.is_finite()
            && self.bounding_radius > 0.0
            && self.texel_world_size.is_finite()
            && self.texel_world_size > 0.0
            && self.snapped_light_origin[0].is_finite()
            && self.snapped_light_origin[1].is_finite()
    }

    /// Projects a world-space point into continuous shadow-map texel coordinates `[0, resolution]`.
    #[must_use]
    pub fn project_world_to_texel(
        &self,
        world_point: Vec3,
        shadow_map_resolution: u32,
    ) -> [f32; 2] {
        let res = shadow_map_resolution.clamp(MIN_SHADOW_RESOLUTION, MAX_SHADOW_RESOLUTION) as f32;
        let clip = self.view_proj * Vec4::new(world_point.x, world_point.y, world_point.z, 1.0);
        let inv_w = if clip.w.is_finite() && clip.w.abs() > 1e-8 {
            clip.w.recip()
        } else {
            1.0
        };
        let ndc_x = clip.x * inv_w;
        let ndc_y = clip.y * inv_w;
        [(ndc_x * 0.5 + 0.5) * res, (ndc_y * 0.5 + 0.5) * res]
    }

    /// 转换为上游 `unbound-3d-pipelines` 的单级联元数据 [`CsmCascadeInfo`]。
    #[must_use]
    pub fn to_upstream_info(&self) -> CsmCascadeInfo {
        CsmCascadeInfo {
            index: self.index as u32,
            split_near: self.split_near,
            split_far: self.split_far,
            light_view_proj: self.view_proj.to_cols_array_2d(),
        }
    }
}

/// Complete deterministic Cascaded Shadow Map (CSM) cascade set.
///
/// Can be computed per frame or stored in `unbound_engine_core::Resources` and cleanly
/// cleared by [`crate::reset_render_resources_for_pie`].
#[derive(Debug, Clone, PartialEq)]
pub struct CsmCascadeSet {
    cascades: Vec<ShadowCascade>,
    split_depths: Vec<f32>,
    light_direction: Vec3,
    config: CsmConfig,
    revision: u64,
}

impl Default for CsmCascadeSet {
    fn default() -> Self {
        Self::new()
    }
}

impl CsmCascadeSet {
    /// Creates an empty CSM cascade set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cascades: Vec::new(),
            split_depths: Vec::new(),
            light_direction: DEFAULT_LIGHT_DIR,
            config: CsmConfig::default(),
            revision: 0,
        }
    }

    /// Computes a full set of directional shadow cascades for `camera`, `light_dir`, and `config`.
    #[must_use]
    pub fn compute(camera: CsmCameraInput, light_dir: Vec3, config: CsmConfig) -> Self {
        let mut set = Self::new();
        set.update(camera, light_dir, config);
        set
    }

    /// Recomputes cascades in place and increments the deterministic revision counter.
    pub fn update(&mut self, camera: CsmCameraInput, light_dir: Vec3, config: CsmConfig) {
        let cfg = config.sanitized();
        let cam = SanitizedCamera::from_input(camera, cfg.max_shadow_distance);
        let norm_light_dir = normalize_or_fallback(light_dir, DEFAULT_LIGHT_DIR);
        let light_up_hint = if norm_light_dir.dot(Vec3::Y).abs() > 0.99 {
            Vec3::Z
        } else {
            Vec3::Y
        };
        let (light_right, light_up) = build_orthonormal_basis(norm_light_dir, light_up_hint);

        let split_depths =
            compute_practical_splits(cam.near, cam.far, cfg.cascade_count, cfg.lambda);

        let mut cascades = Vec::with_capacity(cfg.cascade_count);
        let res_f32 = cfg.shadow_map_resolution as f32;

        for idx in 0..cfg.cascade_count {
            let split_near = split_depths[idx];
            let split_far = split_depths[idx + 1];
            let corners = cam.slice_corners(split_near, split_far);

            let mut center = Vec3::ZERO;
            for c in &corners {
                center += *c;
            }
            center *= 0.125;

            let mut raw_radius = 0.0_f32;
            for c in &corners {
                let d = (*c - center).length();
                if d.is_finite() && d > raw_radius {
                    raw_radius = d;
                }
            }
            // Quantize radius upward to a fixed step so translation never causes
            // floating-point radius drift (keeps texel_world_size strictly invariant).
            let bounding_radius =
                ((raw_radius.max(0.25) * RADIUS_QUANTUM_INV).ceil() / RADIUS_QUANTUM_INV).max(0.25);

            let texel_world_size = (2.0 * bounding_radius) / res_f32;

            let lx = center.dot(light_right);
            let ly = center.dot(light_up);
            let (snapped_lx, snapped_ly) = if cfg.stabilize_texels {
                (
                    (lx / texel_world_size).floor() * texel_world_size,
                    (ly / texel_world_size).floor() * texel_world_size,
                )
            } else {
                (lx, ly)
            };

            let snapped_center =
                center + light_right * (snapped_lx - lx) + light_up * (snapped_ly - ly);

            let back_offset = bounding_radius + cfg.z_extension_back;
            let eye = snapped_center - norm_light_dir * back_offset;
            let view = look_at_rh_basis(eye, light_right, light_up, norm_light_dir);

            let ortho_near = 0.0_f32;
            let ortho_far = 2.0 * bounding_radius + cfg.z_extension_back;
            let proj = orthographic_rh_zo(
                -bounding_radius,
                bounding_radius,
                -bounding_radius,
                bounding_radius,
                ortho_near,
                ortho_far,
            );
            let view_proj = proj * view;
            let frustum = ViewFrustumPlanes::from_view_proj(view_proj);

            cascades.push(ShadowCascade {
                index: idx,
                split_near,
                split_far,
                view,
                proj,
                view_proj,
                frustum,
                bounding_center: center,
                bounding_radius,
                texel_world_size,
                snapped_light_origin: [snapped_lx, snapped_ly],
            });
        }

        self.cascades = cascades;
        self.split_depths = split_depths;
        self.light_direction = norm_light_dir;
        self.config = cfg;
        self.revision = self.revision.wrapping_add(1);
    }

    /// Returns computed shadow cascades in near-to-far order.
    #[inline]
    #[must_use]
    pub fn cascades(&self) -> &[ShadowCascade] {
        &self.cascades
    }

    /// Returns the `cascade_count + 1` split depths.
    #[inline]
    #[must_use]
    pub fn split_depths(&self) -> &[f32] {
        &self.split_depths
    }

    /// Returns the normalized directional light vector.
    #[inline]
    #[must_use]
    pub const fn light_direction(&self) -> Vec3 {
        self.light_direction
    }

    /// Returns the sanitized configuration used for the latest cascade build.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> CsmConfig {
        self.config
    }

    /// Returns the monotonic update revision counter.
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns `true` if no cascades have been computed or after PIE reset.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cascades.is_empty()
    }

    /// Returns `true` when every cascade has finite matrices, valid frustum planes,
    /// and strictly increasing split ranges.
    #[must_use]
    pub fn all_finite(&self) -> bool {
        if self.cascades.is_empty() {
            return false;
        }
        let mut prev_far = 0.0_f32;
        for (i, c) in self.cascades.iter().enumerate() {
            if !c.is_finite() {
                return false;
            }
            if i > 0 && c.split_near < prev_far - 1e-6 {
                return false;
            }
            prev_far = c.split_far;
        }
        true
    }

    /// Selects the cascade index covering positive `view_depth`, or `None` if outside range.
    #[must_use]
    pub fn cascade_for_view_depth(&self, view_depth: f32) -> Option<usize> {
        if !view_depth.is_finite() || self.cascades.is_empty() {
            return None;
        }
        let first_near = self.cascades[0].split_near;
        if view_depth < first_near {
            return None;
        }
        for c in &self.cascades {
            if view_depth <= c.split_far {
                return Some(c.index);
            }
        }
        None
    }

    /// Computes a deterministic 64-bit FNV-1a hash of all cascade splits and matrices.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.cascades.len() as u64);
        fnv_f32(&mut h, self.light_direction.x);
        fnv_f32(&mut h, self.light_direction.y);
        fnv_f32(&mut h, self.light_direction.z);
        for c in &self.cascades {
            fnv_u64(&mut h, c.index as u64);
            fnv_f32(&mut h, c.split_near);
            fnv_f32(&mut h, c.split_far);
            fnv_f32(&mut h, c.bounding_radius);
            fnv_f32(&mut h, c.texel_world_size);
            fnv_f32(&mut h, c.snapped_light_origin[0]);
            fnv_f32(&mut h, c.snapped_light_origin[1]);
            for elem in c.view_proj.to_cols_array() {
                fnv_f32(&mut h, elem);
            }
        }
        h
    }

    /// 导出为上游 `unbound-3d-pipelines` 的 [`CsmCascadePlan`]，消除跨层重复建模。
    #[must_use]
    pub fn to_upstream_cascade_plan(&self) -> CsmCascadePlan {
        CsmCascadePlan {
            cascades: self
                .cascades
                .iter()
                .map(ShadowCascade::to_upstream_info)
                .collect(),
        }
    }

    /// 直接委托上游 `unbound-3d-pipelines` 计算标准 [`CsmCascadePlan`]。
    pub fn compute_upstream_plan(
        config: &CsmShadowConfig,
        camera: &CameraState,
    ) -> RenderResult<CsmCascadePlan> {
        compute_csm_cascades(config, camera)
    }

    /// 基于当前级联配置与方向光构造可直接 `attach` 至任意 `StrategyFramePlan` 的上游 [`CsmShadowPart`]。
    pub fn build_upstream_shadow_part(
        &self,
        camera: &CsmCameraInput,
        layer_mask: RenderLayerMask,
    ) -> RenderResult<CsmShadowPart> {
        let upstream_cfg =
            self.config
                .to_upstream_shadow_config(camera, self.light_direction, layer_mask);
        CsmShadowPart::new(upstream_cfg)
    }

    /// Clears all computed cascades and resets revision/state to defaults for PIE isolation.
    pub fn reset_for_pie(&mut self) {
        self.cascades.clear();
        self.split_depths.clear();
        self.light_direction = DEFAULT_LIGHT_DIR;
        self.config = CsmConfig::default();
        self.revision = 0;
    }
}

fn sanitize_near_far(near: f32, far: f32, max_shadow_distance: f32) -> (f32, f32) {
    let safe_near = if near.is_finite() && near > 0.0 {
        near.clamp(MIN_NEAR_PLANE, MAX_NEAR_PLANE)
    } else {
        0.1
    };

    let raw_far = if far.is_finite() && far > safe_near + MIN_DEPTH_SPAN {
        far
    } else {
        safe_near + 100.0
    };

    let capped_far = if max_shadow_distance.is_finite() && max_shadow_distance > MIN_DEPTH_SPAN {
        raw_far.min(max_shadow_distance.max(safe_near + MIN_DEPTH_SPAN))
    } else {
        raw_far
    };

    (safe_near, capped_far.max(safe_near + MIN_DEPTH_SPAN))
}

fn normalize_or_fallback(v: Vec3, fallback: Vec3) -> Vec3 {
    if !v.is_finite() {
        return fallback;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= 1e-10 {
        return fallback;
    }
    let n = v * len_sq.sqrt().recip();
    if n.is_finite() { n } else { fallback }
}

fn build_orthonormal_basis(forward: Vec3, up_hint: Vec3) -> (Vec3, Vec3) {
    let mut right = forward.cross(up_hint);
    if !right.is_finite() || right.length_squared() <= 1e-8 {
        let alt_up = if forward.dot(Vec3::Y).abs() < 0.9 {
            Vec3::Y
        } else {
            Vec3::Z
        };
        right = forward.cross(alt_up);
    }
    let right = normalize_or_fallback(right, Vec3::X);
    let up = normalize_or_fallback(right.cross(forward), Vec3::Y);
    (right, up)
}

/// Right-handed view matrix built directly from an orthonormal `(right, up, forward)` basis.
fn look_at_rh_basis(eye: Vec3, right: Vec3, up: Vec3, forward: Vec3) -> Mat4 {
    Mat4::from_cols(
        Vec4::new(right.x, up.x, -forward.x, 0.0),
        Vec4::new(right.y, up.y, -forward.y, 0.0),
        Vec4::new(right.z, up.z, -forward.z, 0.0),
        Vec4::new(-right.dot(eye), -up.dot(eye), forward.dot(eye), 1.0),
    )
}

/// Right-handed `[0, 1]` depth orthographic projection matrix (Vulkan 1.3 / `unbound-3d`).
fn orthographic_rh_zo(left: f32, right: f32, bottom: f32, top: f32, near: f32, far: f32) -> Mat4 {
    let rcp_w = 1.0 / (right - left);
    let rcp_h = 1.0 / (top - bottom);
    let rcp_d = 1.0 / (near - far);
    Mat4::from_cols(
        Vec4::new(2.0 * rcp_w, 0.0, 0.0, 0.0),
        Vec4::new(0.0, 2.0 * rcp_h, 0.0, 0.0),
        Vec4::new(0.0, 0.0, rcp_d, 0.0),
        Vec4::new(
            -(right + left) * rcp_w,
            -(top + bottom) * rcp_h,
            near * rcp_d,
            1.0,
        ),
    )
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
