//! 基于 `DirtySet` 的保留式增量渲染桥接与多物体 Instancing / GPU 蒙皮同步。
//!
//! 落实架构总纲 §4.1 / §4.3：
//! - 仅遍历 `DirtySet` 中的 `DirtyDomain::Transform` 与 `DirtyDomain::Render` 变更实体，
//!   严禁每帧全量扫描静态实体或重建合并网格；
//! - 全部结构均基于 `BTreeMap` / `BTreeSet` 维护确定性升序顺序（零 `HashMap`）；
//! - 不重复实现 BVH、视锥剔除或 Render Graph，直接输出 `unbound-3d-render::SceneInstance`
//!   与 `unbound-3d-core::Mat3x4` 骨骼池供上游 `unbound-3d` 消费。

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

/// 挂载在可渲染 ECS 实体上的网格资源池引用组件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderMesh {
    /// 上游 `unbound-3d` 多物体网格池中的稳定 [`MeshId`]。
    pub mesh_id: MeshId,
}

impl RenderMesh {
    /// 构造指向指定 [`MeshId`] 的网格引用组件。
    #[inline]
    #[must_use]
    pub const fn new(mesh_id: MeshId) -> Self {
        Self { mesh_id }
    }
}

/// 每实例颜色与 PBR 材质调制覆盖组件（映射至 `SceneInstance` 实例数据流）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderMaterialOverride {
    /// 每实例线性空间颜色与透明度乘子（默认 `[1.0, 1.0, 1.0, 1.0]`）。
    pub base_color_tint: [f32; 4],
    /// 粗糙度倍率（默认 `1.0`）。
    pub roughness_scale: f32,
    /// 金属度偏移（默认 `0.0`）。
    pub metallic_offset: f32,
    /// 自发光倍率（默认 `1.0`）。
    pub emissive_scale: f32,
    /// 渲染通道分桶（透传至 `SceneInstance::pass_bucket`，默认 `RenderPassBucket::Opaque`）。
    pub pass_bucket: RenderPassBucket,
    /// 透射率（`0.0..=1.0`，透传至上游半透明折射材质参数）。
    pub transmission: f32,
    /// 折射率（默认 `1.5`，透传至上游半透明折射材质参数）。
    pub ior: f32,
    /// 折射介质厚度（默认 `0.0`，透传至上游半透明折射材质参数）。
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
    /// 以指定线性颜色乘子构造材质覆盖组件。
    #[must_use]
    pub const fn with_tint(mut self, tint: [f32; 4]) -> Self {
        self.base_color_tint = tint;
        self
    }

    /// 设置粗糙度倍率、金属度偏移与自发光倍率。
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

    /// 设置渲染通道分桶（不透明 / AlphaTest / 半透明）。
    #[must_use]
    pub const fn with_pass_bucket(mut self, pass_bucket: RenderPassBucket) -> Self {
        self.pass_bucket = pass_bucket;
        self
    }

    /// 一次性设置半透明折射参数（`transmission` / `ior` / `thickness`）。
    #[must_use]
    pub const fn with_refraction(mut self, transmission: f32, ior: f32, thickness: f32) -> Self {
        self.transmission = transmission;
        self.ior = ior;
        self.thickness = thickness;
        self
    }

    /// 设置透射率（`0.0..=1.0`）。
    #[must_use]
    pub const fn with_transmission(mut self, transmission: f32) -> Self {
        self.transmission = transmission;
        self
    }

    /// 设置折射率（IOR）。
    #[must_use]
    pub const fn with_ior(mut self, ior: f32) -> Self {
        self.ior = ior;
        self
    }

    /// 设置折射介质厚度。
    #[must_use]
    pub const fn with_thickness(mut self, thickness: f32) -> Self {
        self.thickness = thickness;
        self
    }

    /// 薄转换为上游 [`TransparentRefractionMaterialParams`]（经上游 `.sanitized()` 消毒）。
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

/// 挂载在蒙皮实体上的 GPU 骨骼调色板索引与三态包围盒剔除模式组件。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RenderSkinning {
    /// 全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池中的起始矩阵偏移。
    pub skin_palette_offset: Option<u32>,
    /// 透传给 `unbound-3d` 视锥/阴影剔除管线的三态包围盒模式。
    pub bounds_mode: BoundsMode,
}

impl RenderSkinning {
    /// 构造指定骨骼偏移与包围盒模式的蒙皮组件。
    #[must_use]
    pub const fn new(skin_palette_offset: Option<u32>, bounds_mode: BoundsMode) -> Self {
        Self {
            skin_palette_offset,
            bounds_mode,
        }
    }
}

/// 方向光与 CSM 级联阴影薄 ECS 组件壳（底层阴影配置直接复用上游 [`CsmShadowConfig`]）。
#[derive(Debug, Clone, PartialEq)]
pub struct DirectionalLightComponent {
    /// 世界空间光线传播方向（从光源指向被照场景）。
    pub direction: [f32; 3],
    /// 线性 RGB 光色。
    pub color: [f32; 3],
    /// 发光强度倍率。
    pub intensity: f32,
    /// 是否投射阴影。
    pub cast_shadows: bool,
    /// 是否启用该方向光。
    pub enabled: bool,
    /// 是否从实体 `GlobalTransform` / `Transform` 的 `-Z` 前向自动同步光线方向。
    pub use_transform_direction: bool,
    /// 多方向光并存时的主光挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 可选上游 CSM 级联阴影配置（直接透传给 `unbound-3d` [`CsmShadowConfig`]，零算法重复）。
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
    /// 构造指定方向、颜色与强度的方向光组件（默认附带标准 CSM 配置）。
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

    /// 显式设置上游 [`CsmShadowConfig`]。
    #[must_use]
    pub fn with_csm_config(mut self, csm_config: CsmShadowConfig) -> Self {
        self.csm_config = Some(csm_config);
        self
    }

    /// 移除 CSM 阴影配置。
    #[must_use]
    pub fn without_csm(mut self) -> Self {
        self.csm_config = None;
        self
    }

    /// 设置是否投射阴影。
    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.cast_shadows = cast_shadows;
        self
    }

    /// 设置启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 设置是否由实体变换前向驱动光线方向。
    #[must_use]
    pub const fn with_transform_direction(mut self, use_transform_direction: bool) -> Self {
        self.use_transform_direction = use_transform_direction;
        self
    }

    /// 设置主方向光优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// 点光源薄 ECS 组件壳（直接复用上游 [`PointLightDesc`]）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PointLightComponent {
    /// 上游 `unbound-3d` 点光源描述。
    pub desc: PointLightDesc,
    /// 是否自动从实体的 `GlobalTransform` / `Transform` 同步世界坐标至 `desc.position`。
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
    /// 直接包裹上游 [`PointLightDesc`] 构造点光源组件。
    #[must_use]
    pub const fn new(desc: PointLightDesc) -> Self {
        Self {
            desc,
            sync_transform_position: true,
        }
    }

    /// 按位置、颜色、强度与衰减半径构造点光源组件。
    #[must_use]
    pub const fn from_params(
        position: [f32; 3],
        color: [f32; 3],
        intensity: f32,
        range: f32,
    ) -> Self {
        Self::new(PointLightDesc::new(position, color, intensity, range))
    }

    /// 设置是否投射阴影。
    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.desc.cast_shadows = cast_shadows;
        self
    }

    /// 设置启用开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.desc.enabled = enabled;
        self
    }

    /// 设置是否随实体 Transform 同步位置。
    #[must_use]
    pub const fn with_sync_transform_position(mut self, sync: bool) -> Self {
        self.sync_transform_position = sync;
        self
    }
}

/// 聚光灯薄 ECS 组件壳（直接复用上游 [`SpotLightDesc`]）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpotLightComponent {
    /// 上游 `unbound-3d` 聚光灯描述。
    pub desc: SpotLightDesc,
    /// 是否自动从实体的 `GlobalTransform` / `Transform` 同步世界位置与 `-Z` 照射方向。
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
    /// 直接包裹上游 [`SpotLightDesc`] 构造聚光灯组件。
    #[must_use]
    pub const fn new(desc: SpotLightDesc) -> Self {
        Self {
            desc,
            sync_transform: true,
        }
    }

    /// 按位置、方向、颜色、强度、半径与内外锥角构造聚光灯组件。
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

    /// 设置是否投射阴影。
    #[must_use]
    pub const fn with_cast_shadows(mut self, cast_shadows: bool) -> Self {
        self.desc.cast_shadows = cast_shadows;
        self
    }

    /// 设置启用开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.desc.enabled = enabled;
        self
    }

    /// 设置是否随实体 Transform 同步位置与方向。
    #[must_use]
    pub const fn with_sync_transform(mut self, sync: bool) -> Self {
        self.sync_transform = sync;
        self
    }
}

/// 程序化大气天空盒薄 ECS 组件壳（直接复用上游 [`SkyAtmosphereConfig`]）。
#[derive(Debug, Clone, PartialEq)]
pub struct SkyAtmosphereComponent {
    /// 是否启用该程序化天空盒。
    pub enabled: bool,
    /// 多天空盒实体并存时的挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 上游 `unbound-3d` 程序化大气天空盒配置。
    pub config: SkyAtmosphereConfig,
}

impl Default for SkyAtmosphereComponent {
    fn default() -> Self {
        Self::noon()
    }
}

impl SkyAtmosphereComponent {
    /// 直接包裹上游 [`SkyAtmosphereConfig`] 构造天空盒组件。
    #[must_use]
    pub const fn new(config: SkyAtmosphereConfig) -> Self {
        Self {
            enabled: true,
            priority: 0,
            config,
        }
    }

    /// 使用上游正午晴空预设构造天空盒组件。
    #[must_use]
    pub fn noon() -> Self {
        Self::new(SkyAtmosphereConfig::noon())
    }

    /// 使用上游暖色黄昏预设构造天空盒组件。
    #[must_use]
    pub fn sunset() -> Self {
        Self::new(SkyAtmosphereConfig::sunset())
    }

    /// 根据显式太阳方向构造程序化天空盒组件。
    #[must_use]
    pub fn from_sun_direction(sun_direction: [f32; 3]) -> Self {
        Self::new(SkyAtmosphereConfig::from_sun_direction(sun_direction))
    }

    /// 设置启用开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 设置优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// HDR Bloom 与 ACES Tonemap 后处理薄 ECS 组件壳（直接复用上游 [`BloomTonemapConfig`]）。
#[derive(Debug, Clone, PartialEq)]
pub struct BloomSettingsComponent {
    /// 多后处理配置实体并存时的挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 上游 `unbound-3d` Bloom/Tonemap 后处理配置。
    pub config: BloomTonemapConfig,
}

impl Default for BloomSettingsComponent {
    fn default() -> Self {
        Self::with_bloom(1.0, 0.35, 1.0)
    }
}

impl BloomSettingsComponent {
    /// 直接包裹上游 [`BloomTonemapConfig`] 构造后处理组件。
    #[must_use]
    pub const fn new(config: BloomTonemapConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    /// 构造启用多级 Bloom 的后处理组件。
    #[must_use]
    pub fn with_bloom(threshold: f32, intensity: f32, exposure: f32) -> Self {
        Self::new(BloomTonemapConfig::with_bloom(
            threshold, intensity, exposure,
        ))
    }

    /// 构造仅执行 Tonemap（关闭 Bloom）的后处理组件。
    #[must_use]
    pub fn tonemap_only(exposure: f32) -> Self {
        Self::new(BloomTonemapConfig::tonemap_only(exposure))
    }

    /// 切换 Bloom 开关。
    #[must_use]
    pub const fn with_bloom_enabled(mut self, enabled: bool) -> Self {
        self.config.bloom_enabled = enabled;
        self
    }

    /// 设置优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// 保留式 R1 光照、程序化天空盒与 Bloom 后处理增量同步快照（纯数据，零算法重复）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RetainedR1RenderState {
    /// 按 `(priority desc, Entity asc)` 排序的保留方向光列表。
    pub directional_lights: Vec<DirectionalLightComponent>,
    /// 主投射阴影方向光生效的上游 [`CsmShadowConfig`]。
    pub primary_csm: Option<CsmShadowConfig>,
    /// 按 `Entity` 升序导出的保留点光源描述列表。
    pub point_lights: Vec<PointLightDesc>,
    /// 按 `Entity` 升序导出的保留聚光灯描述列表。
    pub spot_lights: Vec<SpotLightDesc>,
    /// 当前生效的上游 [`SkyAtmosphereConfig`]。
    pub sky_atmosphere: Option<SkyAtmosphereConfig>,
    /// 当前生效的上游 [`BloomTonemapConfig`]。
    pub bloom_tonemap: Option<BloomTonemapConfig>,
    /// 光照与 CSM 修订号。
    pub lighting_revision: u64,
    /// 程序化天空盒修订号。
    pub sky_revision: u64,
    /// Bloom 后处理修订号。
    pub bloom_revision: u64,
}

impl RetainedR1RenderState {
    /// 判断是否完全不包含任何 R1 光照、天空盒或后处理状态。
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

    /// 将主方向光与可选曝光参数薄映射为上游 [`LightingConfig`] 供宿主视口同步。
    ///
    /// 方向约定与上游 `unbound-3d` 保持一致：`LightingConfig::key_light_direction` 指向光源，
    /// 即 `-directional_light.direction`。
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

/// R2 GTAO 环境光遮蔽薄 ECS 组件壳（直接复用上游 [`GtaoConfig`]，零算法重复）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GtaoSettingsComponent {
    /// 多 GTAO 配置实体并存时的挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 上游 `unbound-3d-core` GTAO 配置。
    pub config: GtaoConfig,
}

/// [`GtaoSettingsComponent`] 的简洁别名。
pub type GtaoSettings = GtaoSettingsComponent;

impl GtaoSettingsComponent {
    /// 直接包裹上游 [`GtaoConfig`] 构造 GTAO 薄组件。
    #[must_use]
    pub const fn new(config: GtaoConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    /// 构造默认启用的 GTAO 薄组件。
    #[must_use]
    pub fn enabled() -> Self {
        Self::new(GtaoConfig {
            enabled: true,
            ..GtaoConfig::default()
        })
    }

    /// 构造关闭态 GTAO 薄组件。
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(GtaoConfig {
            enabled: false,
            ..GtaoConfig::default()
        })
    }

    /// 切换 GTAO 开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    /// 设置 GTAO 作用的 64 位 [`RenderLayerMask`]。
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.config.layer_mask = layer_mask;
        self
    }

    /// 设置多配置挑选优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// R2 指数高度雾薄 ECS 组件壳（直接复用上游 [`HeightFogConfig`]，零算法重复）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HeightFogSettingsComponent {
    /// 多高度雾配置实体并存时的挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 上游 `unbound-3d-core` 高度雾配置。
    pub config: HeightFogConfig,
}

/// [`HeightFogSettingsComponent`] 的简洁别名。
pub type HeightFogSettings = HeightFogSettingsComponent;

impl HeightFogSettingsComponent {
    /// 直接包裹上游 [`HeightFogConfig`] 构造高度雾薄组件。
    #[must_use]
    pub const fn new(config: HeightFogConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    /// 构造默认启用的高度雾薄组件。
    #[must_use]
    pub fn enabled() -> Self {
        Self::new(HeightFogConfig {
            enabled: true,
            ..HeightFogConfig::default()
        })
    }

    /// 构造关闭态高度雾薄组件。
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(HeightFogConfig {
            enabled: false,
            ..HeightFogConfig::default()
        })
    }

    /// 切换高度雾开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    /// 设置高度雾作用的 64 位 [`RenderLayerMask`]。
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.config.layer_mask = layer_mask;
        self
    }

    /// 设置多配置挑选优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// R2 屏幕空间抗锯齿（FXAA/SMAA）薄 ECS 组件壳（直接复用上游 [`AntiAliasingConfig`]，零算法重复）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AntiAliasingSettingsComponent {
    /// 多抗锯齿配置实体并存时的挑选优先级（越大越优先，同优先级按 `Entity` 升序）。
    pub priority: i32,
    /// 上游 `unbound-3d-core` 抗锯齿配置。
    pub config: AntiAliasingConfig,
}

/// [`AntiAliasingSettingsComponent`] 的简洁别名。
pub type AntiAliasingSettings = AntiAliasingSettingsComponent;

impl AntiAliasingSettingsComponent {
    /// 直接包裹上游 [`AntiAliasingConfig`] 构造抗锯齿薄组件。
    #[must_use]
    pub const fn new(config: AntiAliasingConfig) -> Self {
        Self {
            priority: 0,
            config,
        }
    }

    /// 构造关闭抗锯齿的薄组件。
    #[must_use]
    pub fn off() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Off,
            ..AntiAliasingConfig::default()
        })
    }

    /// 构造 FXAA 模式薄组件。
    #[must_use]
    pub fn fxaa() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Fxaa,
            ..AntiAliasingConfig::default()
        })
    }

    /// 构造 SMAA 模式薄组件。
    #[must_use]
    pub fn smaa() -> Self {
        Self::new(AntiAliasingConfig {
            mode: AntiAliasingMode::Smaa,
            ..AntiAliasingConfig::default()
        })
    }

    /// 切换抗锯齿模式。
    #[must_use]
    pub const fn with_mode(mut self, mode: AntiAliasingMode) -> Self {
        self.config.mode = mode;
        self
    }

    /// 设置多配置挑选优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// 保留式 R2 质感配置（GTAO、高度雾、抗锯齿）与 64 位主相机渲染层掩码增量同步快照（纯数据，零算法重复）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetainedR2RenderState {
    /// 当前生效的上游 [`GtaoConfig`]。
    pub gtao: Option<GtaoConfig>,
    /// 当前生效的上游 [`HeightFogConfig`]。
    pub height_fog: Option<HeightFogConfig>,
    /// 当前生效的上游 [`AntiAliasingConfig`]。
    pub anti_aliasing: Option<AntiAliasingConfig>,
    /// 当前主相机透传的 64 位 [`RenderLayerMask`]。
    pub camera_layer_mask: RenderLayerMask,
    /// GTAO 配置修订号。
    pub gtao_revision: u64,
    /// 高度雾配置修订号。
    pub height_fog_revision: u64,
    /// 抗锯齿配置修订号。
    pub anti_aliasing_revision: u64,
    /// 主相机 64 位层掩码修订号。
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
    /// 判断是否未同步任何 R2 渲染配置且主相机层掩码处于默认态。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gtao.is_none()
            && self.height_fog.is_none()
            && self.anti_aliasing.is_none()
            && self.camera_layer_mask == RenderLayerMask::DEFAULT
    }
}

/// 全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池资源（存放于 `unbound-engine-core::Resources`）。
///
/// 多个实例化角色可共享同一段骨骼偏移以实现大群共享动画矩阵池，
/// 仅在 `revision` 递增时向 [`Viewport3DHostController`] 推送更新。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SkinMatrixPalette {
    matrices: Vec<Mat3x4>,
    revision: u64,
}

impl SkinMatrixPalette {
    /// 创建空骨骼矩阵池。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            matrices: Vec::new(),
            revision: 0,
        }
    }

    /// 返回当前修订号。
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// 返回只读骨骼矩阵切片。
    #[inline]
    #[must_use]
    pub fn matrices(&self) -> &[Mat3x4] {
        &self.matrices
    }

    /// 返回矩阵数量。
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.matrices.len()
    }

    /// 判断矩阵池是否为空。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matrices.is_empty()
    }

    /// 清空矩阵池并在非空时递增修订号。
    pub fn clear(&mut self) {
        if !self.matrices.is_empty() {
            self.matrices.clear();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// PIE 退出或场景重建时彻底清空骨骼矩阵池并归零修订号（零残留）。
    pub fn reset_for_pie(&mut self) {
        self.matrices.clear();
        self.revision = 0;
    }

    /// 整体替换骨骼矩阵池并递增修订号。
    pub fn set_matrices(&mut self, matrices: Vec<Mat3x4>) {
        self.matrices = matrices;
        self.revision = self.revision.wrapping_add(1);
    }

    /// 追加一组骨骼矩阵并返回其在池中的起始偏移索引（`u32`）。
    pub fn push_palette(&mut self, joints: &[Mat3x4]) -> u32 {
        let offset = self.matrices.len() as u32;
        self.matrices.extend_from_slice(joints);
        self.revision = self.revision.wrapping_add(1);
        offset
    }
}

/// 单帧 `RenderExtract` 保留式增量同步统计（纯数据，无头确定性可断言）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderExtractStats {
    /// 累计执行的 `RenderExtract` 帧计数。
    pub frame_index: u64,
    /// 本帧从 `DirtySet` 取出并检查的脏实体总数。
    pub dirty_entities_considered: usize,
    /// 本帧实际发生新增、更新或移除的保留实例总数（静态未脏实体不计入）。
    pub synced_entities: usize,
    /// 本帧新增进入保留表的实例数。
    pub inserted_instances: usize,
    /// 本帧原地增量更新的实例数。
    pub updated_instances: usize,
    /// 本帧因实体销毁或卸载 `RenderMesh` 而移除的实例数。
    pub removed_instances: usize,
    /// 本帧应用了 `PreviousTransform` 与 `alpha` 插值的脏实体数。
    pub interpolated_entities: usize,
    /// 当前保留表持有的总实例数（含隐藏实例）。
    pub retained_total_instances: usize,
    /// 经过粗粒度层掩码、分组与标志过滤后处于可见态的实例数。
    pub visible_submitted_instances: usize,
    /// 当前可见实例覆盖的独立 [`MeshId`] 批次数。
    pub active_mesh_batches: usize,
    /// 本帧是否因全局 [`VisibilityPolicy`] 修订号变化触发了粗粒度显隐重算。
    pub policy_resync_triggered: bool,
    /// 本帧是否向 [`Viewport3DHostController`] 推送了新的实例列表。
    pub host_instances_pushed: bool,
    /// 本帧增量同步的 R1 光源实体变更次数（方向光/点光/聚光的新增、更新或移除）。
    pub r1_lighting_synced: usize,
    /// 本帧增量同步的 R1 程序化天空盒实体变更次数。
    pub r1_sky_synced: usize,
    /// 本帧增量同步的 R1 Bloom/Tonemap 后处理实体变更次数。
    pub r1_bloom_synced: usize,
    /// 本帧是否向宿主视口桥接推送了 R1 光照/天空盒/后处理增量更新。
    pub host_r1_pushed: bool,
    /// 本帧增量同步的 R2 GTAO 实体变更次数。
    pub r2_gtao_synced: usize,
    /// 本帧增量同步的 R2 高度雾实体变更次数。
    pub r2_height_fog_synced: usize,
    /// 本帧增量同步的 R2 抗锯齿实体变更次数。
    pub r2_anti_aliasing_synced: usize,
    /// 本帧是否向宿主视口桥接推送了 R2 质感配置或 64 位层掩码增量更新。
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

/// 基于 `DirtySet` 的保留式 ECS -> `unbound-3d` 实例增量同步世界。
///
/// 内部使用 `BTreeMap<Entity, RetainedEntry>` 按实体位序确定性保留实例状态，
/// 仅在实体进入 `DirtyDomain::Transform` 或 `DirtyDomain::Render` 时执行 O(1) 单实体组件读取与更新。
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
        // 克隆运行态数据时不携带内部 PIE 快照，避免外层容器快照嵌套冗余内存。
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
    /// 创建空的保留式渲染同步世界。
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

    /// 返回保留表当前持有的实例总数。
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断保留表是否为空。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回当前实例列表修订号。
    #[inline]
    #[must_use]
    pub const fn instances_revision(&self) -> u64 {
        self.instances_revision
    }

    /// 返回当前 R1 光照与 CSM 修订号。
    #[inline]
    #[must_use]
    pub const fn lighting_revision(&self) -> u64 {
        self.lighting_revision
    }

    /// 返回当前 R1 程序化天空盒修订号。
    #[inline]
    #[must_use]
    pub const fn sky_revision(&self) -> u64 {
        self.sky_revision
    }

    /// 返回当前 R1 Bloom/Tonemap 后处理修订号。
    #[inline]
    #[must_use]
    pub const fn bloom_revision(&self) -> u64 {
        self.bloom_revision
    }

    /// 返回当前 R2 GTAO 配置修订号。
    #[inline]
    #[must_use]
    pub const fn gtao_revision(&self) -> u64 {
        self.gtao_revision
    }

    /// 返回当前 R2 高度雾配置修订号。
    #[inline]
    #[must_use]
    pub const fn height_fog_revision(&self) -> u64 {
        self.height_fog_revision
    }

    /// 返回当前 R2 抗锯齿配置修订号。
    #[inline]
    #[must_use]
    pub const fn anti_aliasing_revision(&self) -> u64 {
        self.anti_aliasing_revision
    }

    /// 返回当前主相机 64 位 [`RenderLayerMask`] 修订号。
    #[inline]
    #[must_use]
    pub const fn camera_layer_mask_revision(&self) -> u64 {
        self.camera_layer_mask_revision
    }

    /// 返回当前同步的主相机 64 位 [`RenderLayerMask`]。
    #[inline]
    #[must_use]
    pub const fn camera_layer_mask(&self) -> RenderLayerMask {
        self.camera_layer_mask
    }

    /// 增量同步主相机 64 位 [`RenderLayerMask`]；仅在掩码值变化时递增修订号并返回 `true`。
    pub fn sync_primary_camera_layer_mask(&mut self, mask: RenderLayerMask) -> bool {
        if self.camera_layer_mask != mask {
            self.camera_layer_mask = mask;
            self.camera_layer_mask_revision = self.camera_layer_mask_revision.wrapping_add(1);
            true
        } else {
            false
        }
    }

    /// 判断保留式 R2 配置（GTAO、高度雾、抗锯齿与主相机层掩码）是否全部为空/默认态。
    #[inline]
    #[must_use]
    pub fn is_r2_empty(&self) -> bool {
        self.gtao_settings.is_empty()
            && self.height_fog_settings.is_empty()
            && self.anti_aliasing_settings.is_empty()
            && self.camera_layer_mask == RenderLayerMask::DEFAULT
    }

    /// 返回当前保留的 R1 方向光数量。
    #[inline]
    #[must_use]
    pub fn directional_light_count(&self) -> usize {
        self.directional_lights.len()
    }

    /// 返回当前保留的 R1 点光源数量。
    #[inline]
    #[must_use]
    pub fn point_light_count(&self) -> usize {
        self.point_lights.len()
    }

    /// 返回当前保留的 R1 聚光灯数量。
    #[inline]
    #[must_use]
    pub fn spot_light_count(&self) -> usize {
        self.spot_lights.len()
    }

    /// 判断保留式 R1 光照、天空盒与 Bloom 状态是否全部为空。
    #[inline]
    #[must_use]
    pub fn is_r1_empty(&self) -> bool {
        self.directional_lights.is_empty()
            && self.point_lights.is_empty()
            && self.spot_lights.is_empty()
            && self.sky_atmospheres.is_empty()
            && self.bloom_settings.is_empty()
    }

    /// 返回最近一帧 `RenderExtract` 统计快照。
    #[inline]
    #[must_use]
    pub const fn last_stats(&self) -> &RenderExtractStats {
        &self.last_stats
    }

    /// 按确定性优先级返回当前主投射阴影方向光生效的上游 [`CsmShadowConfig`]。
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

    /// 按确定性优先级返回当前生效的上游 [`SkyAtmosphereConfig`]。
    #[must_use]
    pub fn active_sky_atmosphere(&self) -> Option<&SkyAtmosphereConfig> {
        self.sky_atmospheres
            .iter()
            .filter(|(_, sky)| sky.enabled)
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, sky)| &sky.config)
    }

    /// 按确定性优先级返回当前生效的上游 [`BloomTonemapConfig`]。
    #[must_use]
    pub fn active_bloom_tonemap(&self) -> Option<&BloomTonemapConfig> {
        self.bloom_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, bloom)| &bloom.config)
    }

    /// 按确定性 `Entity` 升序导出保留的点光源描述切片副本。
    #[must_use]
    pub fn point_lights_snapshot(&self) -> Vec<PointLightDesc> {
        self.point_lights.values().copied().collect()
    }

    /// 按确定性 `Entity` 升序导出保留的聚光灯描述切片副本。
    #[must_use]
    pub fn spot_lights_snapshot(&self) -> Vec<SpotLightDesc> {
        self.spot_lights.values().copied().collect()
    }

    /// 导出当前帧确定性的 R1 光照、程序化天空盒与 Bloom 后处理汇总快照。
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

    /// 内部标记最近一帧是否已通过宿主桥接推送 R1 增量状态。
    pub(crate) fn set_host_r1_pushed(&mut self, pushed: bool) {
        self.last_stats.host_r1_pushed = pushed;
    }

    /// 按确定性优先级返回当前生效的上游 [`GtaoConfig`]。
    #[must_use]
    pub fn active_gtao(&self) -> Option<&GtaoConfig> {
        self.gtao_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, gtao)| &gtao.config)
    }

    /// 按确定性优先级返回当前生效的上游 [`HeightFogConfig`]。
    #[must_use]
    pub fn active_height_fog(&self) -> Option<&HeightFogConfig> {
        self.height_fog_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, fog)| &fog.config)
    }

    /// 按确定性优先级返回当前生效的上游 [`AntiAliasingConfig`]。
    #[must_use]
    pub fn active_anti_aliasing(&self) -> Option<&AntiAliasingConfig> {
        self.anti_aliasing_settings
            .iter()
            .min_by(|(ea, a), (eb, b)| b.priority.cmp(&a.priority).then_with(|| ea.cmp(eb)))
            .map(|(_, aa)| &aa.config)
    }

    /// 导出当前帧确定性的 R2 质感配置与 64 位主相机渲染层掩码汇总快照。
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

    /// 内部标记最近一帧是否已通过宿主桥接推送 R2 增量状态。
    pub(crate) fn set_host_r2_pushed(&mut self, pushed: bool) {
        self.last_stats.host_r2_pushed = pushed;
    }

    /// 查询指定实体当前透传的上游半透明折射材质参数。
    #[must_use]
    pub fn transparent_material_params_of(
        &self,
        entity: Entity,
    ) -> Option<TransparentRefractionMaterialParams> {
        self.entries
            .get(&entity)
            .map(|entry| entry.refraction_params)
    }

    /// 判断当前保留可见实例中是否存在 `RenderPassBucket::Transparent` 实体。
    #[must_use]
    pub fn has_transparent_instances(&self) -> bool {
        self.entries.values().any(|entry| {
            entry.instance.visible && entry.instance.pass_bucket == RenderPassBucket::Transparent
        })
    }

    /// 统计当前保留可见实例中处于 `RenderPassBucket::Transparent` 分桶的数量。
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

    /// 查询指定实体当前保留的 [`SceneInstance`] 只读引用。
    #[must_use]
    pub fn instance_of(&self, entity: Entity) -> Option<&SceneInstance> {
        self.entries.get(&entity).map(|entry| &entry.instance)
    }

    /// 查询指定实体当前同步的 64 位 [`RenderLayerMask`]。
    #[must_use]
    pub fn layer_mask_of(&self, entity: Entity) -> Option<RenderLayerMask> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.layer_mask)
    }

    /// 查询指定实体当前同步的通用 [`MaterialHandle`]。
    #[must_use]
    pub fn material_handle_of(&self, entity: Entity) -> Option<MaterialHandle> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.material_handle)
    }

    /// 按确定性 `Entity` 升序导出全部保留的 [`SceneInstance`]（含显隐位）。
    #[must_use]
    pub fn snapshot_instances(&self) -> Vec<SceneInstance> {
        self.entries.values().map(|entry| entry.instance).collect()
    }

    /// 按确定性 `Entity` 升序仅导出当前粗粒度可见的 [`SceneInstance`]。
    #[must_use]
    pub fn visible_instances(&self) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible)
            .map(|entry| entry.instance)
            .collect()
    }

    /// 按确定性 `Entity` 升序导出可见且与指定 64 位 [`RenderLayerMask`] 相交的 [`SceneInstance`]。
    #[must_use]
    pub fn visible_instances_in_layer(&self, mask: RenderLayerMask) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible && entry.instance.layer_mask.intersects(mask))
            .map(|entry| entry.instance)
            .collect()
    }

    /// 计算保留式渲染世界的 32 字节确定性 `BLAKE3` 状态哈希。
    ///
    /// 严格按 `Entity` 升序覆盖每个保留实例的网格、变换、材质调制、64 位 [`RenderLayerMask`]、
    /// 通用 [`MaterialHandle`]、阴影/显隐状态与蒙皮参数，供 `LayeredWorldHash` 与 PIE 零残留校验消费。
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

    /// 清空保留表并递增修订号。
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

    /// PIE 退出或场景重建时彻底清空保留表、R1/R2 渲染配置、实例计数与同步游标（零残留）。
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

    /// PIE 退出时同步清空本地保留表与宿主视口控制器的实例、骨骼池、光照及相机状态。
    pub fn reset_for_pie_with_host(&mut self, controller: &Viewport3DHostController) {
        self.reset_for_pie();
        controller.clear_instances();
        controller.clear_skin_matrices();
        controller.set_camera(None);
        controller.set_lighting(LightingConfig::default());
    }

    /// 消费 `DirtySet` 中的 `Transform` 与 `Render` 脏域，按需增量同步至保留表。
    ///
    /// - 仅遍历脏集合中的实体，绝不扫描全量静态实体；
    /// - 对已销毁或移除 `RenderMesh` 的脏实体自动执行保留表剔除；
    /// - 当全局 [`VisibilityPolicy`] 修订号变化时，仅更新策略影响的可见性位。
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
                // 优先使用实体显式挂载的 64 位 RenderLayerMask；未挂载时由 RenderVisibility::layers 无损升宽。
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

                // 首帧写入时 prev_model_matrix 等于当前矩阵以防 Motion Vectors 飞线；后续更新沿用上一帧矩阵。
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

            // R1 方向光 + CSM 阴影配置增量同步（薄 ECS 壳直接透传上游 CsmShadowConfig）。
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

            // R1 点光源增量同步（直接复用上游 PointLightDesc）。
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

            // R1 聚光灯增量同步（直接复用上游 SpotLightDesc）。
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

            // R1 程序化天空盒增量同步（直接复用上游 SkyAtmosphereConfig）。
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

            // R1 Bloom/Tonemap 后处理增量同步（直接复用上游 BloomTonemapConfig）。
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

            // R2 GTAO 环境光遮蔽增量同步（薄 ECS 壳直接透传上游 GtaoConfig，经 sanitized 消毒）。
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

            // R2 指数高度雾增量同步（薄 ECS 壳直接透传上游 HeightFogConfig，经 sanitized 消毒）。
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

            // R2 屏幕空间抗锯齿增量同步（薄 ECS 壳直接透传上游 AntiAliasingConfig，经 sanitized 消毒）。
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

    /// 仅在实例或骨骼池修订号变化时，将保留态增量同步至 [`Viewport3DHostController`]。
    ///
    /// 返回 `true` 表示本帧向宿主控制器推送了更新。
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

    // 根实体持有 `PreviousTransform` 时，按渲染插值因子 `alpha` 平滑过渡消除高刷抖动。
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
