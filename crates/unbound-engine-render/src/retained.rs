use std::collections::{BTreeMap, BTreeSet};

use unbound_3d_core::{
    AntiAliasingConfig, AntiAliasingMode, BoundsMode, GtaoConfig, HeightFogConfig, LightingConfig,
    Mat3x4, MaterialHandle, PointLightDesc, RenderLayerMask, SpotLightDesc,
};
use unbound_3d_host::Viewport3DHostController;
use unbound_3d_pipelines::{
    TransparentRefractionMaterialParams,
    passes::{BloomTonemapConfig, CsmShadowConfig, SkyAtmosphereConfig},
};
use unbound_3d_render::{MeshId, SceneInstance, batching::RenderPassBucket};
use unbound_engine_core::{
    Blake3Hasher, DirtyDomain, DirtySet, Entity, EntityFlags, GlobalTransform, Mat4, Parent,
    PieParticipant, PreviousTransform, Transform, Vec3, World,
};

use crate::visibility::{RenderLayer, RenderVisibility, VisibilityPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderMesh {
    pub mesh_id: MeshId,
}

impl RenderMesh {
    #[inline]
    #[must_use]
    pub const fn new(mesh_id: MeshId) -> Self {
        Self { mesh_id }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderMaterialOverride {
    pub base_color_tint: [f32; 4],
    pub roughness_scale: f32,
    pub metallic_offset: f32,
    pub emissive_scale: f32,
    pub pass_bucket: RenderPassBucket,
    pub transmission: f32,
    pub ior: f32,
    pub thickness: f32,
}

impl Default for RenderMaterialOverride {
    fn default() -> Self {
        Self {
            base_color_tint: [1.0, 1.0, 1.0, 1.0],
            roughness_scale: 1.0,
            metallic_offset: 0.0,
            emissive_scale: 1.0,
            pass_bucket: RenderPassBucket::Opaque,
            transmission: 0.0,
            ior: 1.5,
            thickness: 0.0,
        }
    }
}

impl RenderMaterialOverride {
    #[must_use]
    pub const fn with_tint(mut self, tint: [f32; 4]) -> Self {
        self.base_color_tint = tint;
        self
    }

    #[must_use]
    pub const fn with_params(
        mut self,
        roughness_scale: f32,
        metallic_offset: f32,
        emissive_scale: f32,
    ) -> Self {
        self.roughness_scale = roughness_scale;
        self.metallic_offset = metallic_offset;
        self.emissive_scale = emissive_scale;
        self
    }

    #[must_use]
    pub const fn with_pass_bucket(mut self, pass_bucket: RenderPassBucket) -> Self {
        self.pass_bucket = pass_bucket;
        self
    }

    #[must_use]
    pub const fn with_refraction(mut self, transmission: f32, ior: f32, thickness: f32) -> Self {
        self.transmission = transmission;
        self.ior = ior;
        self.thickness = thickness;
        self
    }

    #[must_use]
    pub const fn with_transmission(mut self, transmission: f32) -> Self {
        self.transmission = transmission;
        self
    }

    #[must_use]
    pub const fn with_ior(mut self, ior: f32) -> Self {
        self.ior = ior;
        self
    }

    #[must_use]
    pub const fn with_thickness(mut self, thickness: f32) -> Self {
        self.thickness = thickness;
        self
    }

    #[must_use]
    pub fn to_transparent_refraction_params(&self) -> TransparentRefractionMaterialParams {
        TransparentRefractionMaterialParams {
            base_color: self.base_color_tint,
            transmission: self.transmission,
            ior: self.ior,
            thickness: self.thickness,
        }
        .sanitized()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RenderSkinning {
    pub skin_palette_offset: Option<u32>,
    pub bounds_mode: BoundsMode,
}

impl RenderSkinning {
    #[must_use]
    pub const fn new(skin_palette_offset: Option<u32>, bounds_mode: BoundsMode) -> Self {
        Self {
            skin_palette_offset,
            bounds_mode,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DirectionalLightComponent {
    pub direction: [f32; 3],
    pub color: [f32; 3],
    pub intensity: f32,
    pub cast_shadows: bool,
    pub enabled: bool,
    pub use_transform_direction: bool,
    pub priority: i32,
    pub csm_config: Option<CsmShadowConfig>,
}

impl Default for DirectionalLightComponent {
    fn default() -> Self {
        let direction = [-0.35, -0.85, -0.40];
        Self {
            direction,
            color: [1.0, 0.98, 0.94],
            intensity: 3.0,
            cast_shadows: true,
            enabled: true,
            use_transform_direction: false,
            priority: 0,
            csm_config: Some(CsmShadowConfig::standard(
                direction,
                RenderLayerMask::DEFAULT,
            )),
        }
    }
}

impl DirectionalLightComponent {
    #[must_use]
    pub fn new(direction: [f32; 3], color: [f32; 3], intensity: f32) -> Self {
        Self {
            direction,
            color,
            intensity,
            cast_shadows: true,
            enabled: true,
            use_transform_direction: false,
            priority: 0,
            csm_config: Some(CsmShadowConfig::standard(
                direction,
                RenderLayerMask::DEFAULT,
            )),
        }
    }

    #[must_use]
    pub fn with_csm_config(mut self, csm_config: CsmShadowConfig) -> Self {
        self.csm_config = Some(csm_config);
        self
    }

    #[must_use]
    pub fn without_csm(mut self) -> Self {
        self.csm_config = None;
        self
    }

    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.cast_shadows = cast_shadows;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_transform_direction(mut self, use_transform_direction: bool) -> Self {
        self.use_transform_direction = use_transform_direction;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PointLightComponent {
    pub desc: PointLightDesc,
    pub sync_transform_position: bool,
}

impl Default for PointLightComponent {
    fn default() -> Self {
        Self {
            desc: PointLightDesc::default(),
            sync_transform_position: true,
        }
    }
}

impl PointLightComponent {
    #[must_use]
    pub const fn new(desc: PointLightDesc) -> Self {
        Self {
            desc,
            sync_transform_position: true,
        }
    }

    #[must_use]
    pub const fn from_params(
        position: [f32; 3],
        color: [f32; 3],
        intensity: f32,
        range: f32,
    ) -> Self {
        Self::new(PointLightDesc::new(position, color, intensity, range))
    }

    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.desc.cast_shadows = cast_shadows;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.desc.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_sync_transform_position(mut self, sync: bool) -> Self {
        self.sync_transform_position = sync;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpotLightComponent {
    pub desc: SpotLightDesc,
    pub sync_transform: bool,
}

impl Default for SpotLightComponent {
    fn default() -> Self {
        Self {
            desc: SpotLightDesc::default(),
            sync_transform: true,
        }
    }
}

impl SpotLightComponent {
    #[must_use]
    pub const fn new(desc: SpotLightDesc) -> Self {
        Self {
            desc,
            sync_transform: true,
        }
    }

    #[must_use]
    pub const fn from_params(
        position: [f32; 3],
        direction: [f32; 3],
        color: [f32; 3],
        intensity: f32,
        range: f32,
        inner_cone_angle_rad: f32,
        outer_cone_angle_rad: f32,
    ) -> Self {
        Self::new(SpotLightDesc::new(
            position,
            direction,
            color,
            intensity,
            range,
            inner_cone_angle_rad,
            outer_cone_angle_rad,
        ))
    }

    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.desc.cast_shadows = cast_shadows;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.desc.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_sync_transform(mut self, sync: bool) -> Self {
        self.sync_transform = sync;
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SkyAtmosphereComponent {
    pub enabled: bool,
    pub priority: i32,
    pub config: SkyAtmosphereConfig,
}

impl Default for SkyAtmosphereComponent {
    fn default() -> Self {
        Self::noon()
    }
}

impl SkyAtmosphereComponent {
    #[must_use]
    pub const fn new(config: SkyAtmosphereConfig) -> Self {
        Self {
            enabled: true,
            priority: 0,
            config,
        }
    }

    #[must_use]
    pub fn noon() -> Self {
        Self::new(SkyAtmosphereConfig::noon())
    }

    #[must_use]
    pub fn sunset() -> Self {
        Self::new(SkyAtmosphereConfig::sunset())
    }

    #[must_use]
    pub fn from_sun_direction(sun_direction: [f32; 3]) -> Self {
        Self::new(SkyAtmosphereConfig::from_sun_direction(sun_direction))
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BloomSettingsComponent {
    pub priority: i32,
    pub config: BloomTonemapConfig,
}

impl Default for BloomSettingsComponent {
    fn default() -> Self {
        Self::with_bloom(1.0, 0.35, 1.0)
    }
}

impl BloomSettingsComponent {
    #[must_use]
    pub const fn new(config: BloomTonemapConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    #[must_use]
    pub fn with_bloom(threshold: f32, intensity: f32, exposure: f32) -> Self {
        Self::new(BloomTonemapConfig::with_bloom(
            threshold, intensity, exposure,
        ))
    }

    #[must_use]
    pub fn tonemap_only(exposure: f32) -> Self {
        Self::new(BloomTonemapConfig::tonemap_only(exposure))
    }

    #[must_use]
    pub const fn with_bloom_enabled(mut self, enabled: bool) -> Self {
        self.config.bloom_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RetainedR1RenderState {
    pub directional_lights: Vec<DirectionalLightComponent>,
    pub primary_csm: Option<CsmShadowConfig>,
    pub point_lights: Vec<PointLightDesc>,
    pub spot_lights: Vec<SpotLightDesc>,
    pub sky_atmosphere: Option<SkyAtmosphereConfig>,
    pub bloom_tonemap: Option<BloomTonemapConfig>,
    pub lighting_revision: u64,
    pub sky_revision: u64,
    pub bloom_revision: u64,
}

impl RetainedR1RenderState {
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.directional_lights.is_empty()
            && self.primary_csm.is_none()
            && self.point_lights.is_empty()
            && self.spot_lights.is_empty()
            && self.sky_atmosphere.is_none()
            && self.bloom_tonemap.is_none()
    }

    #[must_use]
    pub fn derive_lighting_config(&self, base: LightingConfig) -> LightingConfig {
        let mut cfg = base;
        if let Some(primary) = self.directional_lights.iter().find(|l| l.enabled) {
            let dir = Vec3::from_array(primary.direction);
            if dir.is_finite() && dir.length_squared() > 1e-10 {
                cfg.key_light_direction = (-dir.normalize()).to_array();
            }
            if primary.color.iter().all(|c| c.is_finite() && *c >= 0.0) {
                cfg.key_light_color = primary.color;
            }
            if primary.intensity.is_finite() && primary.intensity >= 0.0 {
                cfg.key_light_intensity = primary.intensity;
            }
        }
        if let Some(ref bloom) = self.bloom_tonemap
            && bloom.exposure.is_finite()
            && bloom.exposure > 0.0
        {
            cfg.exposure = bloom.exposure;
        }
        cfg
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GtaoSettingsComponent {
    pub priority: i32,
    pub config: GtaoConfig,
}

pub type GtaoSettings = GtaoSettingsComponent;

impl GtaoSettingsComponent {
    #[must_use]
    pub const fn new(config: GtaoConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    #[must_use]
    pub fn enabled() -> Self {
        Self::new(GtaoConfig {
            enabled: true,
            ..GtaoConfig::default()
        })
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::new(GtaoConfig {
            enabled: false,
            ..GtaoConfig::default()
        })
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.config.layer_mask = layer_mask;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HeightFogSettingsComponent {
    pub priority: i32,
    pub config: HeightFogConfig,
}

pub type HeightFogSettings = HeightFogSettingsComponent;

impl HeightFogSettingsComponent {
    #[must_use]
    pub const fn new(config: HeightFogConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    #[must_use]
    pub fn enabled() -> Self {
        Self::new(HeightFogConfig {
            enabled: true,
            ..HeightFogConfig::default()
        })
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::new(HeightFogConfig {
            enabled: false,
            ..HeightFogConfig::default()
        })
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.config.layer_mask = layer_mask;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AntiAliasingSettingsComponent {
    pub priority: i32,
    pub config: AntiAliasingConfig,
}

pub type AntiAliasingSettings = AntiAliasingSettingsComponent;

impl AntiAliasingSettingsComponent {
    #[must_use]
    pub const fn new(config: AntiAliasingConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    #[must_use]
    pub fn off() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Off,
            ..AntiAliasingConfig::default()
        })
    }

    #[must_use]
    pub fn fxaa() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Fxaa,
            ..AntiAliasingConfig::default()
        })
    }

    #[must_use]
    pub fn smaa() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Smaa,
            ..AntiAliasingConfig::default()
        })
    }

    #[must_use]
    pub const fn with_mode(mut self, mode: AntiAliasingMode) -> Self {
        self.config.mode = mode;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetainedR2RenderState {
    pub gtao: Option<GtaoConfig>,
    pub height_fog: Option<HeightFogConfig>,
    pub anti_aliasing: Option<AntiAliasingConfig>,
    pub camera_layer_mask: RenderLayerMask,
    pub gtao_revision: u64,
    pub height_fog_revision: u64,
    pub anti_aliasing_revision: u64,
    pub camera_layer_mask_revision: u64,
}

impl Default for RetainedR2RenderState {
    fn default() -> Self {
        Self {
            gtao: None,
            height_fog: None,
            anti_aliasing: None,
            camera_layer_mask: RenderLayerMask::DEFAULT,
            gtao_revision: 0,
            height_fog_revision: 0,
            anti_aliasing_revision: 0,
            camera_layer_mask_revision: 0,
        }
    }
}

impl RetainedR2RenderState {
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gtao.is_none()
            && self.height_fog.is_none()
            && self.anti_aliasing.is_none()
            && self.camera_layer_mask == RenderLayerMask::DEFAULT
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SkinMatrixPalette {
    matrices: Vec<Mat3x4>,
    revision: u64,
}

impl SkinMatrixPalette {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            matrices: Vec::new(),
            revision: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[inline]
    #[must_use]
    pub fn matrices(&self) -> &[Mat3x4] {
        &self.matrices
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.matrices.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matrices.is_empty()
    }

    pub fn clear(&mut self) {
        if !self.matrices.is_empty() {
            self.matrices.clear();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.matrices.clear();
        self.revision = 0;
    }

    pub fn set_matrices(&mut self, matrices: Vec<Mat3x4>) {
        self.matrices = matrices;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn push_palette(&mut self, joints: &[Mat3x4]) -> u32 {
        let offset = self.matrices.len() as u32;
        self.matrices.extend_from_slice(joints);
        self.revision = self.revision.wrapping_add(1);
        offset
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderExtractStats {
    pub frame_index: u64,
    pub dirty_entities_considered: usize,
    pub synced_entities: usize,
    pub inserted_instances: usize,
    pub updated_instances: usize,
    pub removed_instances: usize,
    pub interpolated_entities: usize,
    pub retained_total_instances: usize,
    pub visible_submitted_instances: usize,
    pub active_mesh_batches: usize,
    pub policy_resync_triggered: bool,
    pub host_instances_pushed: bool,
    pub r1_lighting_synced: usize,
    pub r1_sky_synced: usize,
    pub r1_bloom_synced: usize,
    pub host_r1_pushed: bool,
    pub r2_gtao_synced: usize,
    pub r2_height_fog_synced: usize,
    pub r2_anti_aliasing_synced: usize,
    pub host_r2_pushed: bool,
}

#[derive(Debug, Clone, Copy)]
struct RetainedEntry {
    instance_id: u32,
    layers: RenderLayer,
    group_id: Option<u32>,
    local_visible: bool,
    refraction_params: TransparentRefractionMaterialParams,
    instance: SceneInstance,
}

#[derive(Debug, Clone)]
struct RetainedPieSnapshot {
    entries: BTreeMap<Entity, RetainedEntry>,
    directional_lights: BTreeMap<Entity, DirectionalLightComponent>,
    point_lights: BTreeMap<Entity, PointLightDesc>,
    spot_lights: BTreeMap<Entity, SpotLightDesc>,
    sky_atmospheres: BTreeMap<Entity, SkyAtmosphereComponent>,
    bloom_settings: BTreeMap<Entity, BloomSettingsComponent>,
    gtao_settings: BTreeMap<Entity, GtaoSettingsComponent>,
    height_fog_settings: BTreeMap<Entity, HeightFogSettingsComponent>,
    anti_aliasing_settings: BTreeMap<Entity, AntiAliasingSettingsComponent>,
    camera_layer_mask: RenderLayerMask,
    next_instance_id: u32,
    frame_index: u64,
    last_policy_revision: u64,
    instances_revision: u64,
    lighting_revision: u64,
    sky_revision: u64,
    bloom_revision: u64,
    gtao_revision: u64,
    height_fog_revision: u64,
    anti_aliasing_revision: u64,
    camera_layer_mask_revision: u64,
    last_pushed_instances_revision: u64,
    last_pushed_skin_revision: u64,
    last_pushed_lighting_revision: u64,
    last_pushed_sky_revision: u64,
    last_pushed_bloom_revision: u64,
    last_stats: RenderExtractStats,
}

#[derive(Debug)]
pub struct RetainedRenderWorld {
    entries: BTreeMap<Entity, RetainedEntry>,
    directional_lights: BTreeMap<Entity, DirectionalLightComponent>,
    point_lights: BTreeMap<Entity, PointLightDesc>,
    spot_lights: BTreeMap<Entity, SpotLightDesc>,
    sky_atmospheres: BTreeMap<Entity, SkyAtmosphereComponent>,
    bloom_settings: BTreeMap<Entity, BloomSettingsComponent>,
    gtao_settings: BTreeMap<Entity, GtaoSettingsComponent>,
    height_fog_settings: BTreeMap<Entity, HeightFogSettingsComponent>,
    anti_aliasing_settings: BTreeMap<Entity, AntiAliasingSettingsComponent>,
    camera_layer_mask: RenderLayerMask,
    next_instance_id: u32,
    frame_index: u64,
    last_policy_revision: u64,
    instances_revision: u64,
    lighting_revision: u64,
    sky_revision: u64,
    bloom_revision: u64,
    gtao_revision: u64,
    height_fog_revision: u64,
    anti_aliasing_revision: u64,
    camera_layer_mask_revision: u64,
    last_pushed_instances_revision: u64,
    last_pushed_skin_revision: u64,
    last_pushed_lighting_revision: u64,
    last_pushed_sky_revision: u64,
    last_pushed_bloom_revision: u64,
    last_stats: RenderExtractStats,
    pie_snapshot: Option<Box<RetainedPieSnapshot>>,
}

impl Clone for RetainedRenderWorld {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            directional_lights: self.directional_lights.clone(),
            point_lights: self.point_lights.clone(),
            spot_lights: self.spot_lights.clone(),
            sky_atmospheres: self.sky_atmospheres.clone(),
            bloom_settings: self.bloom_settings.clone(),
            gtao_settings: self.gtao_settings.clone(),
            height_fog_settings: self.height_fog_settings.clone(),
            anti_aliasing_settings: self.anti_aliasing_settings.clone(),
            camera_layer_mask: self.camera_layer_mask,
            next_instance_id: self.next_instance_id,
            frame_index: self.frame_index,
            last_policy_revision: self.last_policy_revision,
            instances_revision: self.instances_revision,
            lighting_revision: self.lighting_revision,
            sky_revision: self.sky_revision,
            bloom_revision: self.bloom_revision,
            gtao_revision: self.gtao_revision,
            height_fog_revision: self.height_fog_revision,
            anti_aliasing_revision: self.anti_aliasing_revision,
            camera_layer_mask_revision: self.camera_layer_mask_revision,
            last_pushed_instances_revision: self.last_pushed_instances_revision,
            last_pushed_skin_revision: self.last_pushed_skin_revision,
            last_pushed_lighting_revision: self.last_pushed_lighting_revision,
            last_pushed_sky_revision: self.last_pushed_sky_revision,
            last_pushed_bloom_revision: self.last_pushed_bloom_revision,
            last_stats: self.last_stats,
            pie_snapshot: None,
        }
    }
}

impl Default for RetainedRenderWorld {
    fn default() -> Self {
        Self::new()
    }
}

impl RetainedRenderWorld {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            directional_lights: BTreeMap::new(),
            point_lights: BTreeMap::new(),
            spot_lights: BTreeMap::new(),
            sky_atmospheres: BTreeMap::new(),
            bloom_settings: BTreeMap::new(),
            gtao_settings: BTreeMap::new(),
            height_fog_settings: BTreeMap::new(),
            anti_aliasing_settings: BTreeMap::new(),
            camera_layer_mask: RenderLayerMask::DEFAULT,
            next_instance_id: 1,
            frame_index: 0,
            last_policy_revision: 0,
            instances_revision: 0,
            lighting_revision: 0,
            sky_revision: 0,
            bloom_revision: 0,
            gtao_revision: 0,
            height_fog_revision: 0,
            anti_aliasing_revision: 0,
            camera_layer_mask_revision: 0,
            last_pushed_instances_revision: 0,
            last_pushed_skin_revision: 0,
            last_pushed_lighting_revision: 0,
            last_pushed_sky_revision: 0,
            last_pushed_bloom_revision: 0,
            last_stats: RenderExtractStats {
                frame_index: 0,
                dirty_entities_considered: 0,
                synced_entities: 0,
                inserted_instances: 0,
                updated_instances: 0,
                removed_instances: 0,
                interpolated_entities: 0,
                retained_total_instances: 0,
                visible_submitted_instances: 0,
                active_mesh_batches: 0,
                policy_resync_triggered: false,
                host_instances_pushed: false,
                r1_lighting_synced: 0,
                r1_sky_synced: 0,
                r1_bloom_synced: 0,
                host_r1_pushed: false,
                r2_gtao_synced: 0,
                r2_height_fog_synced: 0,
                r2_anti_aliasing_synced: 0,
                host_r2_pushed: false,
            },
            pie_snapshot: None,
        }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    #[must_use]
    pub const fn instances_revision(&self) -> u64 {
        self.instances_revision
    }

    #[inline]
    #[must_use]
    pub const fn lighting_revision(&self) -> u64 {
        self.lighting_revision
    }

    #[inline]
    #[must_use]
    pub const fn sky_revision(&self) -> u64 {
        self.sky_revision
    }

    #[inline]
    #[must_use]
    pub const fn bloom_revision(&self) -> u64 {
        self.bloom_revision
    }

    #[inline]
    #[must_use]
    pub const fn gtao_revision(&self) -> u64 {
        self.gtao_revision
    }

    #[inline]
    #[must_use]
    pub const fn height_fog_revision(&self) -> u64 {
        self.height_fog_revision
    }

    #[inline]
    #[must_use]
    pub const fn anti_aliasing_revision(&self) -> u64 {
        self.anti_aliasing_revision
    }

    #[inline]
    #[must_use]
    pub const fn camera_layer_mask_revision(&self) -> u64 {
        self.camera_layer_mask_revision
    }

    #[inline]
    #[must_use]
    pub const fn camera_layer_mask(&self) -> RenderLayerMask {
        self.camera_layer_mask
    }

    pub fn sync_primary_camera_layer_mask(&mut self, mask: RenderLayerMask) -> bool {
        if self.camera_layer_mask != mask {
            self.camera_layer_mask = mask;
            self.camera_layer_mask_revision = self.camera_layer_mask_revision.wrapping_add(1);
            true
        } else {
            false
        }
    }

    #[inline]
    #[must_use]
    pub fn is_r2_empty(&self) -> bool {
        self.gtao_settings.is_empty()
            && self.height_fog_settings.is_empty()
            && self.anti_aliasing_settings.is_empty()
            && self.camera_layer_mask == RenderLayerMask::DEFAULT
    }

    #[inline]
    #[must_use]
    pub fn directional_light_count(&self) -> usize {
        self.directional_lights.len()
    }

    #[inline]
    #[must_use]
    pub fn point_light_count(&self) -> usize {
        self.point_lights.len()
    }

    #[inline]
    #[must_use]
    pub fn spot_light_count(&self) -> usize {
        self.spot_lights.len()
    }

    #[inline]
    #[must_use]
    pub fn is_r1_empty(&self) -> bool {
        self.directional_lights.is_empty()
            && self.point_lights.is_empty()
            && self.spot_lights.is_empty()
            && self.sky_atmospheres.is_empty()
            && self.bloom_settings.is_empty()
    }

    #[inline]
    #[must_use]
    pub const fn last_stats(&self) -> &RenderExtractStats {
        &self.last_stats
    }

    #[must_use]
    pub fn active_primary_csm(&self) -> Option<CsmShadowConfig> {
        let mut sorted: Vec<(Entity, &DirectionalLightComponent)> = self
            .directional_lights
            .iter()
            .filter(|(_, l)| l.enabled && l.cast_shadows)
            .map(|(&e, l)| (e, l))
            .collect();
        sorted.sort_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)));
        sorted
            .into_iter()
            .find_map(|(_, light)| light.csm_config.clone())
    }

    #[must_use]
    pub fn active_sky_atmosphere(&self) -> Option<&SkyAtmosphereConfig> {
        self.sky_atmospheres
            .iter()
            .filter(|(_, sky)| sky.enabled)
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, sky)| &sky.config)
    }

    #[must_use]
    pub fn active_bloom_tonemap(&self) -> Option<&BloomTonemapConfig> {
        self.bloom_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, bloom)| &bloom.config)
    }

    #[must_use]
    pub fn point_lights_snapshot(&self) -> Vec<PointLightDesc> {
        self.point_lights.values().copied().collect()
    }

    #[must_use]
    pub fn spot_lights_snapshot(&self) -> Vec<SpotLightDesc> {
        self.spot_lights.values().copied().collect()
    }

    #[must_use]
    pub fn r1_render_state(&self) -> RetainedR1RenderState {
        let mut dir_entries: Vec<(Entity, &DirectionalLightComponent)> = self
            .directional_lights
            .iter()
            .map(|(&e, l)| (e, l))
            .collect();
        dir_entries
            .sort_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)));
        let directional_lights = dir_entries.into_iter().map(|(_, l)| l.clone()).collect();
        RetainedR1RenderState {
            directional_lights,
            primary_csm: self.active_primary_csm(),
            point_lights: self.point_lights_snapshot(),
            spot_lights: self.spot_lights_snapshot(),
            sky_atmosphere: self.active_sky_atmosphere().cloned(),
            bloom_tonemap: self.active_bloom_tonemap().cloned(),
            lighting_revision: self.lighting_revision,
            sky_revision: self.sky_revision,
            bloom_revision: self.bloom_revision,
        }
    }

    pub(crate) fn set_host_r1_pushed(&mut self, pushed: bool) {
        self.last_stats.host_r1_pushed = pushed;
    }

    #[must_use]
    pub fn active_gtao(&self) -> Option<&GtaoConfig> {
        self.gtao_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, gtao)| &gtao.config)
    }

    #[must_use]
    pub fn active_height_fog(&self) -> Option<&HeightFogConfig> {
        self.height_fog_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, fog)| &fog.config)
    }

    #[must_use]
    pub fn active_anti_aliasing(&self) -> Option<&AntiAliasingConfig> {
        self.anti_aliasing_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, aa)| &aa.config)
    }

    #[must_use]
    pub fn r2_render_state(&self) -> RetainedR2RenderState {
        RetainedR2RenderState {
            gtao: self.active_gtao().copied(),
            height_fog: self.active_height_fog().copied(),
            anti_aliasing: self.active_anti_aliasing().copied(),
            camera_layer_mask: self.camera_layer_mask,
            gtao_revision: self.gtao_revision,
            height_fog_revision: self.height_fog_revision,
            anti_aliasing_revision: self.anti_aliasing_revision,
            camera_layer_mask_revision: self.camera_layer_mask_revision,
        }
    }

    pub(crate) fn set_host_r2_pushed(&mut self, pushed: bool) {
        self.last_stats.host_r2_pushed = pushed;
    }

    #[must_use]
    pub fn transparent_material_params_of(
        &self,
        entity: Entity,
    ) -> Option<TransparentRefractionMaterialParams> {
        self.entries
            .get(&entity)
            .map(|entry| entry.refraction_params)
    }

    #[must_use]
    pub fn has_transparent_instances(&self) -> bool {
        self.entries.values().any(|entry| {
            entry.instance.visible && entry.instance.pass_bucket == RenderPassBucket::Transparent
        })
    }

    #[must_use]
    pub fn transparent_instance_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                entry.instance.visible
                    && entry.instance.pass_bucket == RenderPassBucket::Transparent
            })
            .count()
    }

    #[must_use]
    pub fn instance_of(&self, entity: Entity) -> Option<&SceneInstance> {
        self.entries.get(&entity).map(|entry| &entry.instance)
    }

    #[must_use]
    pub fn layer_mask_of(&self, entity: Entity) -> Option<RenderLayerMask> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.layer_mask)
    }

    #[must_use]
    pub fn material_handle_of(&self, entity: Entity) -> Option<MaterialHandle> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.material_handle)
    }

    #[must_use]
    pub fn snapshot_instances(&self) -> Vec<SceneInstance> {
        self.entries.values().map(|entry| entry.instance).collect()
    }

    #[must_use]
    pub fn visible_instances(&self) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible)
            .map(|entry| entry.instance)
            .collect()
    }

    #[must_use]
    pub fn visible_instances_in_layer(&self, mask: RenderLayerMask) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible && entry.instance.layer_mask.intersects(mask))
            .map(|entry| entry.instance)
            .collect()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.next_instance_id);
        hasher.write_u64(self.instances_revision);
        hasher.write_u64(self.lighting_revision);
        hasher.write_u64(self.sky_revision);
        hasher.write_u64(self.bloom_revision);
        hasher.write_u64(self.gtao_revision);
        hasher.write_u64(self.height_fog_revision);
        hasher.write_u64(self.anti_aliasing_revision);
        hasher.write_u64(self.camera_layer_mask_revision);
        hasher.write_u64(self.camera_layer_mask.raw());
        hasher.write_u64(self.last_policy_revision);
        hasher.write_u64(self.entries.len() as u64);

        for (&entity, entry) in &self.entries {
            hasher.write_u64(entity.to_bits().get());
            hasher.write_u32(entry.instance_id);
            hasher.write_u32(entry.layers.bits());
            match entry.group_id {
                Some(gid) => {
                    hasher.write_bool(true);
                    hasher.write_u32(gid);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_bool(entry.local_visible);

            let inst = &entry.instance;
            hasher.write_u32(inst.instance_id);
            hasher.write_u32(inst.mesh_id.raw());
            for col in &inst.model_matrix {
                for &v in col {
                    hasher.write_f32(v);
                }
            }
            match inst.prev_model_matrix {
                Some(prev_mat) => {
                    hasher.write_bool(true);
                    for col in &prev_mat {
                        for &v in col {
                            hasher.write_f32(v);
                        }
                    }
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u32(inst.pass_bucket as u32);
            for &v in &entry.refraction_params.base_color {
                hasher.write_f32(v);
            }
            hasher.write_f32(entry.refraction_params.transmission);
            hasher.write_f32(entry.refraction_params.ior);
            hasher.write_f32(entry.refraction_params.thickness);
            for &v in &inst.base_color_tint {
                hasher.write_f32(v);
            }
            for &v in &inst.material_params {
                hasher.write_f32(v);
            }
            hasher.write_bool(inst.cast_shadow);
            hasher.write_bool(inst.visible);
            hasher.write_u64(inst.layer_mask.raw());
            hasher.write_u32(inst.material_handle.raw());
            match inst.skin_palette_offset {
                Some(offset) => {
                    hasher.write_bool(true);
                    hasher.write_u32(offset);
                }
                None => hasher.write_bool(false),
            }
            match inst.bounds_mode {
                BoundsMode::ConservativeStatic { padding } => {
                    hasher.write_u32(0);
                    hasher.write_f32(padding);
                }
                BoundsMode::PerJointUnion { world_bounds } => {
                    hasher.write_u32(1);
                    match world_bounds {
                        Some(aabb) => {
                            hasher.write_bool(true);
                            for &v in &aabb.min {
                                hasher.write_f32(v);
                            }
                            for &v in &aabb.max {
                                hasher.write_f32(v);
                            }
                        }
                        None => hasher.write_bool(false),
                    }
                }
                BoundsMode::Disabled => {
                    hasher.write_u32(2);
                }
            }
        }

        hash_r1_state(
            &mut hasher,
            &self.directional_lights,
            &self.point_lights,
            &self.spot_lights,
            &self.sky_atmospheres,
            &self.bloom_settings,
        );
        hash_r2_state(
            &mut hasher,
            &self.gtao_settings,
            &self.height_fog_settings,
            &self.anti_aliasing_settings,
        );

        hasher.finalize()
    }

    pub fn clear(&mut self) {
        if !self.entries.is_empty() {
            self.entries.clear();
            self.instances_revision = self.instances_revision.wrapping_add(1);
        }
        if !self.directional_lights.is_empty()
            || !self.point_lights.is_empty()
            || !self.spot_lights.is_empty()
        {
            self.directional_lights.clear();
            self.point_lights.clear();
            self.spot_lights.clear();
            self.lighting_revision = self.lighting_revision.wrapping_add(1);
        }
        if !self.sky_atmospheres.is_empty() {
            self.sky_atmospheres.clear();
            self.sky_revision = self.sky_revision.wrapping_add(1);
        }
        if !self.bloom_settings.is_empty() {
            self.bloom_settings.clear();
            self.bloom_revision = self.bloom_revision.wrapping_add(1);
        }
        if !self.gtao_settings.is_empty() {
            self.gtao_settings.clear();
            self.gtao_revision = self.gtao_revision.wrapping_add(1);
        }
        if !self.height_fog_settings.is_empty() {
            self.height_fog_settings.clear();
            self.height_fog_revision = self.height_fog_revision.wrapping_add(1);
        }
        if !self.anti_aliasing_settings.is_empty() {
            self.anti_aliasing_settings.clear();
            self.anti_aliasing_revision = self.anti_aliasing_revision.wrapping_add(1);
        }
        if self.camera_layer_mask != RenderLayerMask::DEFAULT {
            self.camera_layer_mask = RenderLayerMask::DEFAULT;
            self.camera_layer_mask_revision = self.camera_layer_mask_revision.wrapping_add(1);
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.entries.clear();
        self.directional_lights.clear();
        self.point_lights.clear();
        self.spot_lights.clear();
        self.sky_atmospheres.clear();
        self.bloom_settings.clear();
        self.gtao_settings.clear();
        self.height_fog_settings.clear();
        self.anti_aliasing_settings.clear();
        self.camera_layer_mask = RenderLayerMask::DEFAULT;
        self.next_instance_id = 1;
        self.frame_index = 0;
        self.last_policy_revision = 0;
        self.instances_revision = 0;
        self.lighting_revision = 0;
        self.sky_revision = 0;
        self.bloom_revision = 0;
        self.gtao_revision = 0;
        self.height_fog_revision = 0;
        self.anti_aliasing_revision = 0;
        self.camera_layer_mask_revision = 0;
        self.last_pushed_instances_revision = 0;
        self.last_pushed_skin_revision = 0;
        self.last_pushed_lighting_revision = 0;
        self.last_pushed_sky_revision = 0;
        self.last_pushed_bloom_revision = 0;
        self.last_stats = RenderExtractStats::default();
    }

    pub fn reset_for_pie_with_host(&mut self, controller: &Viewport3DHostController) {
        self.reset_for_pie();
        controller.clear_instances();
        controller.clear_skin_matrices();
        controller.set_camera(None);
        controller.set_lighting(LightingConfig::default());
    }

    pub fn extract_dirty(
        &mut self,
        world: &World,
        dirty: &mut DirtySet,
        policy: &VisibilityPolicy,
        alpha: f32,
    ) -> RenderExtractStats {
        self.frame_index = self.frame_index.saturating_add(1);
        let safe_alpha = if alpha.is_finite() {
            alpha.clamp(0.0, 1.0)
        } else {
            1.0
        };

        let mut dirty_entities = BTreeSet::new();
        dirty_entities.extend(dirty.take(DirtyDomain::Transform));
        dirty_entities.extend(dirty.take(DirtyDomain::Render));

        let mut stats = RenderExtractStats {
            frame_index: self.frame_index,
            dirty_entities_considered: dirty_entities.len(),
            ..RenderExtractStats::default()
        };

        let mut mutated_instances = false;
        let mut mutated_lighting = false;
        let mut mutated_sky = false;
        let mut mutated_bloom = false;
        let mut mutated_gtao = false;
        let mut mutated_height_fog = false;
        let mut mutated_anti_aliasing = false;

        for entity in dirty_entities {
            if !world.is_alive(entity) {
                if self.entries.remove(&entity).is_some() {
                    stats.removed_instances = stats.removed_instances.saturating_add(1);
                    stats.synced_entities = stats.synced_entities.saturating_add(1);
                    mutated_instances = true;
                }
                if self.directional_lights.remove(&entity).is_some() {
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
                if self.point_lights.remove(&entity).is_some() {
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
                if self.spot_lights.remove(&entity).is_some() {
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
                if self.sky_atmospheres.remove(&entity).is_some() {
                    stats.r1_sky_synced = stats.r1_sky_synced.saturating_add(1);
                    mutated_sky = true;
                }
                if self.bloom_settings.remove(&entity).is_some() {
                    stats.r1_bloom_synced = stats.r1_bloom_synced.saturating_add(1);
                    mutated_bloom = true;
                }
                if self.gtao_settings.remove(&entity).is_some() {
                    stats.r2_gtao_synced = stats.r2_gtao_synced.saturating_add(1);
                    mutated_gtao = true;
                }
                if self.height_fog_settings.remove(&entity).is_some() {
                    stats.r2_height_fog_synced = stats.r2_height_fog_synced.saturating_add(1);
                    mutated_height_fog = true;
                }
                if self.anti_aliasing_settings.remove(&entity).is_some() {
                    stats.r2_anti_aliasing_synced = stats.r2_anti_aliasing_synced.saturating_add(1);
                    mutated_anti_aliasing = true;
                }
                continue;
            }

            let has_transform = world.get::<GlobalTransform>(entity).is_ok()
                || world.get::<Transform>(entity).is_ok();
            let (model_matrix, used_interpolation) = if has_transform {
                resolve_entity_model_matrix(world, entity, safe_alpha)
            } else {
                (Mat4::IDENTITY, false)
            };

            if let Ok(mesh_ref) = world.get::<RenderMesh>(entity) {
                let mesh_id = mesh_ref.mesh_id;
                drop(mesh_ref);

                if used_interpolation {
                    stats.interpolated_entities = stats.interpolated_entities.saturating_add(1);
                }

                let mat = world
                    .get::<RenderMaterialOverride>(entity)
                    .map(|r| *r)
                    .unwrap_or_default();
                let vis = world
                    .get::<RenderVisibility>(entity)
                    .map(|r| *r)
                    .unwrap_or_default();
                let flag_visible = world
                    .get::<EntityFlags>(entity)
                    .map(|flags| flags.contains(EntityFlags::VISIBLE))
                    .unwrap_or(true);
                let skin = world
                    .get::<RenderSkinning>(entity)
                    .map(|r| *r)
                    .unwrap_or_default();
                let layer_mask = world
                    .get::<RenderLayerMask>(entity)
                    .map(|r| *r)
                    .unwrap_or_else(|_| RenderLayerMask::from_raw(u64::from(vis.layers.bits())));
                let material_handle = world
                    .get::<MaterialHandle>(entity)
                    .map(|r| *r)
                    .unwrap_or(MaterialHandle::INVALID);

                let local_visible = vis.visible && flag_visible;
                let effective_visible = policy.evaluate(local_visible, vis.layers, vis.group_id);

                let (instance_id, is_insert, prev_model_matrix) =
                    if let Some(existing) = self.entries.get(&entity) {
                        (existing.instance_id, false, existing.instance.model_matrix)
                    } else {
                        let id = self.next_instance_id;
                        self.next_instance_id = self.next_instance_id.wrapping_add(1).max(1);
                        (id, true, model_matrix.to_cols_array_2d())
                    };

                let instance = SceneInstance::new(instance_id, mesh_id, model_matrix)
                    .with_prev_model_matrix(Some(prev_model_matrix))
                    .with_pass_bucket(mat.pass_bucket)
                    .with_color_tint(mat.base_color_tint)
                    .with_material_params(
                        mat.roughness_scale,
                        mat.metallic_offset,
                        mat.emissive_scale,
                    )
                    .with_cast_shadow(vis.cast_shadow)
                    .with_visible(effective_visible)
                    .with_layer_mask(layer_mask)
                    .with_material_handle(material_handle)
                    .with_skin_palette_offset(skin.skin_palette_offset)
                    .with_bounds_mode(skin.bounds_mode);

                self.entries.insert(
                    entity,
                    RetainedEntry {
                        instance_id,
                        layers: vis.layers,
                        group_id: vis.group_id,
                        local_visible,
                        refraction_params: mat.to_transparent_refraction_params(),
                        instance,
                    },
                );

                if is_insert {
                    stats.inserted_instances = stats.inserted_instances.saturating_add(1);
                } else {
                    stats.updated_instances = stats.updated_instances.saturating_add(1);
                }
                stats.synced_entities = stats.synced_entities.saturating_add(1);
                mutated_instances = true;
            } else if self.entries.remove(&entity).is_some() {
                stats.removed_instances = stats.removed_instances.saturating_add(1);
                stats.synced_entities = stats.synced_entities.saturating_add(1);
                mutated_instances = true;
            }

            if let Ok(dir_ref) = world.get::<DirectionalLightComponent>(entity) {
                let mut resolved = (*dir_ref).clone();
                drop(dir_ref);
                if resolved.use_transform_direction && has_transform {
                    let forward = model_matrix.transform_vector3(Vec3::NEG_Z);
                    if forward.is_finite() && forward.length_squared() > 1e-10 {
                        resolved.direction = forward.normalize().to_array();
                    }
                }
                if let Some(ref mut csm) = resolved.csm_config {
                    csm.light_direction = resolved.direction;
                }
                if self.directional_lights.get(&entity) != Some(&resolved) {
                    self.directional_lights.insert(entity, resolved);
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
            } else if self.directional_lights.remove(&entity).is_some() {
                stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                mutated_lighting = true;
            }

            if let Ok(point_ref) = world.get::<PointLightComponent>(entity) {
                let comp = *point_ref;
                drop(point_ref);
                let mut desc = comp.desc;
                if comp.sync_transform_position && has_transform {
                    desc.position = model_matrix.w_axis.truncate().to_array();
                }
                if self.point_lights.get(&entity) != Some(&desc) {
                    self.point_lights.insert(entity, desc);
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
            } else if self.point_lights.remove(&entity).is_some() {
                stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                mutated_lighting = true;
            }

            if let Ok(spot_ref) = world.get::<SpotLightComponent>(entity) {
                let comp = *spot_ref;
                drop(spot_ref);
                let mut desc = comp.desc;
                if comp.sync_transform && has_transform {
                    desc.position = model_matrix.w_axis.truncate().to_array();
                    let forward = model_matrix.transform_vector3(Vec3::NEG_Z);
                    if forward.is_finite() && forward.length_squared() > 1e-10 {
                        desc.direction = forward.normalize().to_array();
                    }
                }
                if self.spot_lights.get(&entity) != Some(&desc) {
                    self.spot_lights.insert(entity, desc);
                    stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                    mutated_lighting = true;
                }
            } else if self.spot_lights.remove(&entity).is_some() {
                stats.r1_lighting_synced = stats.r1_lighting_synced.saturating_add(1);
                mutated_lighting = true;
            }

            if let Ok(sky_ref) = world.get::<SkyAtmosphereComponent>(entity) {
                let comp = (*sky_ref).clone();
                drop(sky_ref);
                if self.sky_atmospheres.get(&entity) != Some(&comp) {
                    self.sky_atmospheres.insert(entity, comp);
                    stats.r1_sky_synced = stats.r1_sky_synced.saturating_add(1);
                    mutated_sky = true;
                }
            } else if self.sky_atmospheres.remove(&entity).is_some() {
                stats.r1_sky_synced = stats.r1_sky_synced.saturating_add(1);
                mutated_sky = true;
            }

            if let Ok(bloom_ref) = world.get::<BloomSettingsComponent>(entity) {
                let comp = (*bloom_ref).clone();
                drop(bloom_ref);
                if self.bloom_settings.get(&entity) != Some(&comp) {
                    self.bloom_settings.insert(entity, comp);
                    stats.r1_bloom_synced = stats.r1_bloom_synced.saturating_add(1);
                    mutated_bloom = true;
                }
            } else if self.bloom_settings.remove(&entity).is_some() {
                stats.r1_bloom_synced = stats.r1_bloom_synced.saturating_add(1);
                mutated_bloom = true;
            }

            if let Ok(gtao_ref) = world.get::<GtaoSettingsComponent>(entity) {
                let mut comp = *gtao_ref;
                drop(gtao_ref);
                comp.config = comp.config.sanitized();
                if self.gtao_settings.get(&entity) != Some(&comp) {
                    self.gtao_settings.insert(entity, comp);
                    stats.r2_gtao_synced = stats.r2_gtao_synced.saturating_add(1);
                    mutated_gtao = true;
                }
            } else if self.gtao_settings.remove(&entity).is_some() {
                stats.r2_gtao_synced = stats.r2_gtao_synced.saturating_add(1);
                mutated_gtao = true;
            }

            if let Ok(fog_ref) = world.get::<HeightFogSettingsComponent>(entity) {
                let mut comp = *fog_ref;
                drop(fog_ref);
                comp.config = comp.config.sanitized();
                if self.height_fog_settings.get(&entity) != Some(&comp) {
                    self.height_fog_settings.insert(entity, comp);
                    stats.r2_height_fog_synced = stats.r2_height_fog_synced.saturating_add(1);
                    mutated_height_fog = true;
                }
            } else if self.height_fog_settings.remove(&entity).is_some() {
                stats.r2_height_fog_synced = stats.r2_height_fog_synced.saturating_add(1);
                mutated_height_fog = true;
            }

            if let Ok(aa_ref) = world.get::<AntiAliasingSettingsComponent>(entity) {
                let mut comp = *aa_ref;
                drop(aa_ref);
                comp.config = comp.config.sanitized();
                if self.anti_aliasing_settings.get(&entity) != Some(&comp) {
                    self.anti_aliasing_settings.insert(entity, comp);
                    stats.r2_anti_aliasing_synced = stats.r2_anti_aliasing_synced.saturating_add(1);
                    mutated_anti_aliasing = true;
                }
            } else if self.anti_aliasing_settings.remove(&entity).is_some() {
                stats.r2_anti_aliasing_synced = stats.r2_anti_aliasing_synced.saturating_add(1);
                mutated_anti_aliasing = true;
            }
        }

        if policy.revision() != self.last_policy_revision {
            stats.policy_resync_triggered = true;
            for entry in self.entries.values_mut() {
                let effective = policy.evaluate(entry.local_visible, entry.layers, entry.group_id);
                if entry.instance.visible != effective {
                    entry.instance.visible = effective;
                    mutated_instances = true;
                }
            }
            self.last_policy_revision = policy.revision();
        }

        if mutated_instances {
            self.instances_revision = self.instances_revision.wrapping_add(1);
        }
        if mutated_lighting {
            self.lighting_revision = self.lighting_revision.wrapping_add(1);
        }
        if mutated_sky {
            self.sky_revision = self.sky_revision.wrapping_add(1);
        }
        if mutated_bloom {
            self.bloom_revision = self.bloom_revision.wrapping_add(1);
        }
        if mutated_gtao {
            self.gtao_revision = self.gtao_revision.wrapping_add(1);
        }
        if mutated_height_fog {
            self.height_fog_revision = self.height_fog_revision.wrapping_add(1);
        }
        if mutated_anti_aliasing {
            self.anti_aliasing_revision = self.anti_aliasing_revision.wrapping_add(1);
        }

        let mut visible_count = 0usize;
        let mut active_meshes = BTreeSet::new();
        for entry in self.entries.values() {
            if entry.instance.visible {
                visible_count = visible_count.saturating_add(1);
                active_meshes.insert(entry.instance.mesh_id);
            }
        }

        stats.retained_total_instances = self.entries.len();
        stats.visible_submitted_instances = visible_count;
        stats.active_mesh_batches = active_meshes.len();
        self.last_stats = stats;
        stats
    }

    pub fn sync_to_host(
        &mut self,
        controller: &Viewport3DHostController,
        skin_palette: Option<&SkinMatrixPalette>,
    ) -> bool {
        let mut pushed = false;

        if self.instances_revision != self.last_pushed_instances_revision {
            controller.set_instances(self.snapshot_instances());
            self.last_pushed_instances_revision = self.instances_revision;
            self.last_stats.host_instances_pushed = true;
            pushed = true;
        } else {
            self.last_stats.host_instances_pushed = false;
        }

        if let Some(palette) = skin_palette
            && palette.revision() != self.last_pushed_skin_revision
        {
            controller.set_skin_matrices(palette.matrices().to_vec());
            self.last_pushed_skin_revision = palette.revision();
            pushed = true;
        }

        let r1_lighting_changed = self.lighting_revision != self.last_pushed_lighting_revision;
        let r1_sky_changed = self.sky_revision != self.last_pushed_sky_revision;
        let r1_bloom_changed = self.bloom_revision != self.last_pushed_bloom_revision;
        if r1_lighting_changed || r1_sky_changed || r1_bloom_changed {
            let r1_state = self.r1_render_state();
            if r1_lighting_changed || r1_bloom_changed {
                let lighting_cfg = r1_state.derive_lighting_config(LightingConfig::default());
                controller.set_lighting(lighting_cfg);
                if r1_lighting_changed {
                    controller.set_shadows_enabled(r1_state.primary_csm.is_some());
                }
            }
            self.last_pushed_lighting_revision = self.lighting_revision;
            self.last_pushed_sky_revision = self.sky_revision;
            self.last_pushed_bloom_revision = self.bloom_revision;
            self.last_stats.host_r1_pushed = true;
            pushed = true;
        } else {
            self.last_stats.host_r1_pushed = false;
        }

        pushed
    }
}

impl PieParticipant for RetainedRenderWorld {
    fn participant_name(&self) -> &'static str {
        "retained_render_world"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(RetainedPieSnapshot {
            entries: self.entries.clone(),
            directional_lights: self.directional_lights.clone(),
            point_lights: self.point_lights.clone(),
            spot_lights: self.spot_lights.clone(),
            sky_atmospheres: self.sky_atmospheres.clone(),
            bloom_settings: self.bloom_settings.clone(),
            gtao_settings: self.gtao_settings.clone(),
            height_fog_settings: self.height_fog_settings.clone(),
            anti_aliasing_settings: self.anti_aliasing_settings.clone(),
            camera_layer_mask: self.camera_layer_mask,
            next_instance_id: self.next_instance_id,
            frame_index: self.frame_index,
            last_policy_revision: self.last_policy_revision,
            instances_revision: self.instances_revision,
            lighting_revision: self.lighting_revision,
            sky_revision: self.sky_revision,
            bloom_revision: self.bloom_revision,
            gtao_revision: self.gtao_revision,
            height_fog_revision: self.height_fog_revision,
            anti_aliasing_revision: self.anti_aliasing_revision,
            camera_layer_mask_revision: self.camera_layer_mask_revision,
            last_pushed_instances_revision: self.last_pushed_instances_revision,
            last_pushed_skin_revision: self.last_pushed_skin_revision,
            last_pushed_lighting_revision: self.last_pushed_lighting_revision,
            last_pushed_sky_revision: self.last_pushed_sky_revision,
            last_pushed_bloom_revision: self.last_pushed_bloom_revision,
            last_stats: self.last_stats,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.directional_lights = saved.directional_lights;
            self.point_lights = saved.point_lights;
            self.spot_lights = saved.spot_lights;
            self.sky_atmospheres = saved.sky_atmospheres;
            self.bloom_settings = saved.bloom_settings;
            self.gtao_settings = saved.gtao_settings;
            self.height_fog_settings = saved.height_fog_settings;
            self.anti_aliasing_settings = saved.anti_aliasing_settings;
            self.camera_layer_mask = saved.camera_layer_mask;
            self.next_instance_id = saved.next_instance_id;
            self.frame_index = saved.frame_index;
            self.last_policy_revision = saved.last_policy_revision;
            self.instances_revision = saved.instances_revision;
            self.lighting_revision = saved.lighting_revision;
            self.sky_revision = saved.sky_revision;
            self.bloom_revision = saved.bloom_revision;
            self.gtao_revision = saved.gtao_revision;
            self.height_fog_revision = saved.height_fog_revision;
            self.anti_aliasing_revision = saved.anti_aliasing_revision;
            self.camera_layer_mask_revision = saved.camera_layer_mask_revision;
            self.last_pushed_instances_revision = saved.last_pushed_instances_revision;
            self.last_pushed_skin_revision = saved.last_pushed_skin_revision;
            self.last_pushed_lighting_revision = saved.last_pushed_lighting_revision;
            self.last_pushed_sky_revision = saved.last_pushed_sky_revision;
            self.last_pushed_bloom_revision = saved.last_pushed_bloom_revision;
            self.last_stats = saved.last_stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        RetainedRenderWorld::state_hash(self)
    }
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hasher.write_u64(s.len() as u64);
    for &b in s.as_bytes() {
        hasher.write_u32(u32::from(b));
    }
}

fn hash_r1_state(
    hasher: &mut Blake3Hasher,
    directional_lights: &BTreeMap<Entity, DirectionalLightComponent>,
    point_lights: &BTreeMap<Entity, PointLightDesc>,
    spot_lights: &BTreeMap<Entity, SpotLightDesc>,
    sky_atmospheres: &BTreeMap<Entity, SkyAtmosphereComponent>,
    bloom_settings: &BTreeMap<Entity, BloomSettingsComponent>,
) {
    hasher.write_u64(directional_lights.len() as u64);
    for (&entity, light) in directional_lights {
        hasher.write_u64(entity.to_bits().get());
        for &v in &light.direction {
            hasher.write_f32(v);
        }
        for &v in &light.color {
            hasher.write_f32(v);
        }
        hasher.write_f32(light.intensity);
        hasher.write_bool(light.cast_shadows);
        hasher.write_bool(light.enabled);
        hasher.write_bool(light.use_transform_direction);
        hasher.write_i32(light.priority);
        match &light.csm_config {
            Some(csm) => {
                hasher.write_bool(true);
                hash_str(hasher, &csm.pass_name_prefix);
                hash_str(hasher, &csm.shadow_canvas_name_prefix);
                hasher.write_u32(csm.cascade_count);
                hasher.write_u32(csm.resolution);
                hasher.write_f32(csm.split_lambda);
                hasher.write_f32(csm.near_plane);
                hasher.write_f32(csm.far_plane);
                for &v in &csm.light_direction {
                    hasher.write_f32(v);
                }
                hasher.write_f32(csm.scene_radius);
                hasher.write_u64(csm.layer_mask.raw());
                hasher.write_u32(csm.pcf_kernel.as_u32());
                hasher.write_f32(csm.pcf_radius_texels);
                hasher.write_f32(csm.depth_bias);
                hasher.write_f32(csm.slope_bias);
                hasher.write_f32(csm.normal_bias);
                hasher.write_f32(csm.cascade_blend_fraction);
                hasher.write_f32(csm.z_extension_back);
                hasher.write_bool(csm.stabilize_texels);
                hasher.write_bool(csm.atlas_layout);
            }
            None => hasher.write_bool(false),
        }
    }

    hasher.write_u64(point_lights.len() as u64);
    for (&entity, pt) in point_lights {
        hasher.write_u64(entity.to_bits().get());
        for &v in &pt.position {
            hasher.write_f32(v);
        }
        for &v in &pt.color {
            hasher.write_f32(v);
        }
        hasher.write_f32(pt.intensity);
        hasher.write_f32(pt.range);
        hasher.write_bool(pt.cast_shadows);
        hasher.write_bool(pt.enabled);
    }

    hasher.write_u64(spot_lights.len() as u64);
    for (&entity, sp) in spot_lights {
        hasher.write_u64(entity.to_bits().get());
        for &v in &sp.position {
            hasher.write_f32(v);
        }
        for &v in &sp.direction {
            hasher.write_f32(v);
        }
        for &v in &sp.color {
            hasher.write_f32(v);
        }
        hasher.write_f32(sp.intensity);
        hasher.write_f32(sp.range);
        hasher.write_f32(sp.inner_cone_angle_rad);
        hasher.write_f32(sp.outer_cone_angle_rad);
        hasher.write_bool(sp.cast_shadows);
        hasher.write_bool(sp.enabled);
    }

    hasher.write_u64(sky_atmospheres.len() as u64);
    for (&entity, sky) in sky_atmospheres {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_bool(sky.enabled);
        hasher.write_i32(sky.priority);
        let cfg = &sky.config;
        hash_str(hasher, &cfg.pass_name);
        for &v in &cfg.sun_direction {
            hasher.write_f32(v);
        }
        hasher.write_f32(cfg.sun_intensity);
        hasher.write_f32(cfg.sun_angular_radius_rad);
        hasher.write_f32(cfg.sun_disc_intensity);
        hasher.write_f32(cfg.rayleigh_strength);
        hasher.write_f32(cfg.mie_strength);
        hasher.write_f32(cfg.mie_anisotropy);
        for &v in &cfg.zenith_tint {
            hasher.write_f32(v);
        }
        for &v in &cfg.horizon_tint {
            hasher.write_f32(v);
        }
        for &v in &cfg.ground_color {
            hasher.write_f32(v);
        }
        hasher.write_f32(cfg.horizon_falloff);
        hasher.write_f32(cfg.exposure);
        hasher.write_f32(cfg.sky_luminance_scale);
        hasher.write_bool(cfg.reverse_z);
        hasher.write_bool(cfg.load_existing_color);
    }

    hasher.write_u64(bloom_settings.len() as u64);
    for (&entity, bloom) in bloom_settings {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_i32(bloom.priority);
        let cfg = &bloom.config;
        hasher.write_bool(cfg.bloom_enabled);
        hasher.write_f32(cfg.bloom_threshold);
        hasher.write_f32(cfg.bloom_knee);
        hasher.write_f32(cfg.bloom_intensity);
        hasher.write_u32(cfg.mip_levels);
        hasher.write_f32(cfg.exposure);
        hasher.write_bool(cfg.apply_srgb_encoding);
        hash_str(hasher, &cfg.bloom_extract_pass_name);
        hash_str(hasher, &cfg.bloom_blur_pass_name);
        hash_str(hasher, &cfg.tonemap_pass_name);
        hash_str(hasher, &cfg.bloom_bright_canvas_name);
        hash_str(hasher, &cfg.bloom_blurred_canvas_name);
    }
}

fn hash_r2_state(
    hasher: &mut Blake3Hasher,
    gtao_settings: &BTreeMap<Entity, GtaoSettingsComponent>,
    height_fog_settings: &BTreeMap<Entity, HeightFogSettingsComponent>,
    anti_aliasing_settings: &BTreeMap<Entity, AntiAliasingSettingsComponent>,
) {
    hasher.write_u64(gtao_settings.len() as u64);
    for (&entity, gtao) in gtao_settings {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_i32(gtao.priority);
        let cfg = &gtao.config;
        hasher.write_bool(cfg.enabled);
        hasher.write_u64(cfg.layer_mask.raw());
        hasher.write_bool(cfg.half_res);
        hasher.write_f32(cfg.radius);
        hasher.write_u32(cfg.slice_count);
        hasher.write_u32(cfg.steps_per_slice);
        hasher.write_f32(cfg.falloff);
        hasher.write_f32(cfg.intensity);
        hasher.write_bool(cfg.bilateral_blur_enabled);
    }

    hasher.write_u64(height_fog_settings.len() as u64);
    for (&entity, fog) in height_fog_settings {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_i32(fog.priority);
        let cfg = &fog.config;
        hasher.write_bool(cfg.enabled);
        for &v in &cfg.fog_color {
            hasher.write_f32(v);
        }
        hasher.write_f32(cfg.density);
        hasher.write_f32(cfg.height_falloff);
        hasher.write_f32(cfg.base_height);
        hasher.write_f32(cfg.start_distance);
        hasher.write_f32(cfg.max_opacity);
        for &v in &cfg.inscattering_color {
            hasher.write_f32(v);
        }
        hasher.write_f32(cfg.inscattering_exponent);
        hasher.write_f32(cfg.sky_horizon_blend);
        hasher.write_u64(cfg.layer_mask.raw());
    }

    hasher.write_u64(anti_aliasing_settings.len() as u64);
    for (&entity, aa) in anti_aliasing_settings {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_i32(aa.priority);
        let cfg = &aa.config;
        let mode_code = match cfg.mode {
            AntiAliasingMode::Off => 0u32,
            AntiAliasingMode::Fxaa => 1u32,
            AntiAliasingMode::Smaa => 2u32,
            AntiAliasingMode::Taa => 3u32,
        };
        hasher.write_u32(mode_code);
        hasher.write_f32(cfg.fxaa_subpixel_quality);
        hasher.write_f32(cfg.smaa_edge_threshold);
    }
}

fn resolve_entity_model_matrix(
    world: &World,
    entity: Entity,
    alpha: f32,
) -> (unbound_engine_core::Mat4, bool) {
    let has_parent = world.get::<Parent>(entity).is_ok();
    let global = world.get::<GlobalTransform>(entity).ok().map(|g| *g);
    let local = world.get::<Transform>(entity).ok().map(|t| *t);
    let prev = world.get::<PreviousTransform>(entity).ok().map(|p| p.0);

    if !has_parent
        && let Some(prev_t) = prev
        && let Some(cur_t) = local.or_else(|| global.map(|g| g.to_transform()))
    {
        return (prev_t.lerp(cur_t, alpha).to_matrix(), true);
    }

    if let Some(g) = global {
        return (g.matrix(), false);
    }
    if let Some(t) = local {
        return (t.to_matrix(), false);
    }
    (unbound_engine_core::Mat4::IDENTITY, false)
}
