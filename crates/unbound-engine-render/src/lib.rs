//! `unbound-engine-render`：L1 保留式增量渲染桥接、业务粗粒度显隐、相机提取与诊断快照资源层。
//!
//! 遵循架构总纲 §4.1 / §4.3：所有通用 3D 渲染、BVH/视锥剔除与 Render Graph 均下沉至
//! 上游 `unbound-3d`，本 crate 专注基于 `DirtySet` 的纯 CPU 无头可测保留式同步桥接。

pub mod bridge;
pub mod camera;
pub mod diagnostics;
pub mod plugin;
pub mod retained;
pub mod shake;
pub mod visibility;

// 薄兼容重导出：以下通用 3D 算法、材质色彩、调试线框与离线质检模块已统一下沉至上游 `unbound-3d`，
// 此处仅保留模块路径别名与重导出，不再维护重复实现。
pub use unbound_3d_core::culling;
pub use unbound_3d_core::geometry;
pub use unbound_3d_core::lod;
pub use unbound_3d_pipelines::light_culling;
pub use unbound_3d_pipelines::shadow_cascades;
pub use unbound_3d_render::batching;
pub use unbound_3d_render::debug_draw;

/// 材质色彩工具兼容重导出模块（真源位于 [`unbound_3d_core::material`]）。
pub mod materials {
    pub use unbound_3d_core::material::{
        linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color,
    };
}

/// 离线关键帧参考渲染与像素比对兼容重导出模块（真源位于 [`unbound_3d_render::offscreen_qa`]）。
pub mod offscreen_qa {
    pub use unbound_3d_render::offscreen_qa::{
        FrameDiffConfig, FrameDiffReport, KeyframeSampleContract, OffscreenQaError,
        RgbaFrameBuffer, compare_rgba_frames, render_debug_queue_reference_frame,
        render_wireframe_reference_frame,
    };

    /// 兼容历史 `RenderError` 命名，直接指向 [`OffscreenQaError`]。
    pub type RenderError = OffscreenQaError;
}

use unbound_gpu::ViewportId;

pub use batching::{
    BatchPipelineStats, DrawSortKey, InstancedDrawBatch, MAX_LOD_LEVELS, RenderBatchPipeline,
    RenderPassBucket, RenderableInstanceInput, SortedDrawItem,
};
pub use bridge::{ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit, ViewportSyncReport};
pub use camera::{
    CameraObstacleQuery, CameraRole, ExtractedCamera, ExtractedCameras, FollowCameraConfig,
    FollowCameraRig, LOCK_ON_MAX_PITCH_DEG, LOCK_ON_MAX_PITCH_RAD, LOCK_ON_MIN_PITCH_DEG,
    LOCK_ON_MIN_PITCH_RAD, NoObstacleQuery, RenderCamera, ShakePreset, SpringArmConfig,
    SpringArmState, TargetLockCameraRig, TargetLockConfig, apply_camera_deadzone,
    clamp_lock_on_pitch, extract_cameras, interpolate_camera_target,
};
pub use culling::{FrustumPlanes, ViewFrustumPlanes};
pub use debug_draw::DebugWireframeQueue;
pub use diagnostics::RenderDiagnosticsResource;
pub use light_culling::{
    CulledLight, DEFAULT_MAX_DIRECTIONAL_LIGHTS, DEFAULT_MAX_LOCAL_LIGHTS,
    DEFAULT_MAX_TOTAL_LIGHTS, GpuLightPackStats, LightCullingConfig, LightCullingPipeline,
    LightCullingStats, LightInput, LightKind, pack_gpu_light_buffer_from_culled,
};
pub use lod::LodHysteresisSelector;
pub use materials::{linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color};
pub use offscreen_qa::{
    FrameDiffConfig, FrameDiffReport, KeyframeSampleContract, OffscreenQaError, RenderError,
    RgbaFrameBuffer, compare_rgba_frames, render_debug_queue_reference_frame,
    render_wireframe_reference_frame,
};
pub use plugin::{RenderExtractPlugin, render_extract_system, reset_render_resources_for_pie};
pub use retained::{
    AntiAliasingSettings, AntiAliasingSettingsComponent, BloomSettingsComponent,
    DirectionalLightComponent, GtaoSettings, GtaoSettingsComponent, HeightFogSettings,
    HeightFogSettingsComponent, PointLightComponent, RenderExtractStats, RenderMaterialOverride,
    RenderMesh, RenderSkinning, RetainedR1RenderState, RetainedR2RenderState, RetainedRenderWorld,
    SkinMatrixPalette, SkyAtmosphereComponent, SpotLightComponent,
};
pub use shadow_cascades::{
    CsmCameraInput, CsmCascadeSet, CsmConfig, MAX_SHADOW_CASCADES, ShadowCascade,
    compute_practical_splits,
};
pub use shake::{CameraShakeSample, CameraTraumaShake, CameraTraumaShakeConfig};
pub use unbound_3d_core::{
    Aabb, AntiAliasingConfig, AntiAliasingMode, BoundsMode, CameraProjection, CameraState,
    CullMode, FrontFace, GpuDirectionalLight, GpuLightBuffer, GpuLightBufferHeader, GpuPointLight,
    GpuSpotLight, GtaoConfig, HeightFogConfig, LightValidationError, LightingConfig,
    MAX_GPU_DIRECTIONAL_LIGHTS, MAX_GPU_POINT_LIGHTS, MAX_GPU_SPOT_LIGHTS, Mat3x4, MaterialHandle,
    MeshData, PbrMaterial, PbrVertex, PointLightDesc, RenderLayerMask, RenderQualityTier,
    SkinVertex, SpotLightDesc, Submesh, UpAxis,
};
pub use unbound_3d_host::{
    DEFAULT_PBR_STRATEGY_NAME, DefaultPbrStrategy, HostDiagnosticsSnapshot, HostSceneSnapshot,
    SharedAssetDiagnostics, SharedHostAssetPool, Viewport3DHostController,
};
pub use unbound_3d_pipelines::ibl::{
    ProceduralIblResources, SkyIblParams, SkyIblSummary, evaluate_sky_ibl_radiance,
    sample_sky_ibl_summary,
};
pub use unbound_3d_pipelines::passes::bloom_tonemap::{
    DEFAULT_BLOOM_KNEE, DEFAULT_BLOOM_MIP_LEVELS, MAX_BLOOM_MIP_LEVELS,
};
pub use unbound_3d_pipelines::passes::csm_shadow::{
    CsmAtlasTile, CsmCascadeCullResult, CsmCasterBounds, CsmPcfKernel, CsmShadowUniform,
    MAX_CSM_CASCADES, compute_csm_atlas_tiles, compute_csm_cascades_with_aspect,
};
pub use unbound_3d_pipelines::passes::{
    SkyAtmosphereConfig, SkyAtmosphereOutputs, SkyAtmospherePart, evaluate_sky_radiance,
};
pub use unbound_3d_pipelines::{
    AntiAliasingOutputs, AntiAliasingPart, AntiAliasingPassConfig, BloomTonemapConfig,
    BloomTonemapOutputs, BloomTonemapPart, CsmCascadeInfo, CsmCascadePlan, CsmShadowConfig,
    CsmShadowOutputs, CsmShadowPart, DefaultPbrConfig, DepthNormalPrepassConfig,
    DepthNormalPrepassOutputs, DepthNormalPrepassPart, DynamicMotionDraw, GtaoCameraParams,
    GtaoOutputs, GtaoPart, GtaoPassConfig, HeightFogEvalCpu, HeightFogOutputs, HeightFogPart,
    HeightFogPassConfig, HeightFogUniform, MotionVectorDynamicInstanceGpu, MotionVectorsConfig,
    MotionVectorsFrameParams, MotionVectorsOutputs, MotionVectorsPart, SceneSnapshotConfig,
    SceneSnapshotOutputs, SceneSnapshotPart, TransparentDrawInput, TransparentHeightFogHook,
    TransparentRefractionConfig, TransparentRefractionMaterialParams, TransparentRefractionOutputs,
    TransparentRefractionPart, TransparentRefractionPushConstants, compute_csm_cascades,
    compute_motion_vector_cpu, pack_dynamic_motion_instances,
};
pub use unbound_3d_render::{
    BindlessBufferHandle, BindlessResourcePool, BindlessSamplerHandle, BindlessTextureHandle,
    BlendState, CanvasDesc, CanvasDimension, CanvasExtent, CanvasFormat, CanvasId, CanvasLifetime,
    CanvasUsage, ColorAttachmentDesc, CullingDiagnostics, DepthState, DepthStencilAttachmentDesc,
    DrawCommand, DrawPrimitive, GraphicsPipelineDesc, GroundGridConfig, ImageBarrierDesc,
    LineVertex, LoadOp, Mat4Array, MeshId, OutputColorContract, PassCommand, PassDesc, PassKind,
    PassResourceAccess, PassResourceBinding, PolygonMode, PrimitiveTopology,
    RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus, RenderResourceDiagnostics,
    RenderResult, RenderStrategy, SceneInstance, ShaderModuleDesc, ShaderPipelineDesc,
    ShaderReflectionDesc, ShaderStage, StencilState, StoreOp, StrategyFrameInput,
    StrategyFramePlan, TextureRgba8, VertexInputLayout,
};
pub use visibility::{RenderLayer, RenderVisibility, VisibilityPolicy};

/// L1 渲染子系统标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RenderSubsystem;

/// 面向任意场景快照类型 `S` 的统一渲染器抽象。
///
/// 同时支持向后兼容的单网格路径与按视口独立挂载 [`RenderStrategy`]、
/// 消费 [`ViewportFrameCommit`] 增量提交契约的多视口路径。
pub trait SceneRenderer<S> {
    /// 准备本帧相机与场景状态。
    fn prepare_frame(&mut self, scene: &S, delta_seconds: f32);

    /// 将当前准备好的场景构建为单个 `unbound-3d-core` 合并网格。
    fn build_mesh_data(&self, scene: &S) -> MeshData;

    /// 返回当前帧生效的相机状态快照。
    fn camera_state(&self) -> CameraState;

    /// 返回当前帧生效的光照与曝光配置。
    fn lighting_config(&self) -> LightingConfig;

    /// 为指定 [`ViewportId`] 创建按视口挂载的自定义 [`RenderStrategy`]。
    ///
    /// 返回 `None` 时，对应视口回落使用上游默认的 [`DefaultPbrStrategy`]。
    fn create_viewport_strategy(
        &self,
        _viewport_id: ViewportId,
    ) -> Option<Box<dyn RenderStrategy>> {
        None
    }

    /// 接收 [`ViewportBridge::sync_renderer_incremental`] 按视口路由后的增量提交包。
    ///
    /// 默认空实现保持向后兼容；记录型测试替身或自定义多视口协调器可覆写此钩子
    /// 观测各视口独立的 [`RenderStrategy`] 路由、修订号增量与色彩空间契约。
    fn submit_viewport_frame(&mut self, _commit: &ViewportFrameCommit<'_>) {}
}

#[cfg(test)]
mod tests {
    use super::{
        FollowCameraConfig, FollowCameraRig, ShakePreset, ViewportBridge, ViewportBridgeConfig,
        geometry, linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color,
    };
    use unbound_3d_core::{CameraState, LightingConfig, MeshData, PbrMaterial, Submesh};
    use unbound_engine_core::{CameraTarget, Vec3};

    #[test]
    fn follow_camera_rig_smooths_decays_presets_and_guards_invalid_inputs() {
        let mut rig = FollowCameraRig::with_config(FollowCameraConfig::default());
        let target = CameraTarget {
            focus: Vec3::new(10.0, 0.0, -5.0),
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.0,
        };

        rig.trigger_shake_preset(ShakePreset::HeavyHit);
        let initial_shake = rig.shake_intensity();
        assert!((initial_shake - ShakePreset::HeavyHit.intensity()).abs() < 1e-5);

        let mut prev_shake = initial_shake;
        for _ in 0..8 {
            rig.update(target, 0.05);
            let cur = rig.shake_intensity();
            assert!(cur <= prev_shake);
            prev_shake = cur;
        }
        assert!(rig.focus().x > 0.0);
        assert!(rig.focus().z < 0.0);

        let bad_target = CameraTarget {
            focus: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            offset: Vec3::new(f32::NAN, 18.0, 14.0),
            shake_intensity: f32::NAN,
        };
        rig.update(bad_target, -0.5);
        rig.add_shake(f32::INFINITY);
        let cam = rig.camera_state();
        assert!(cam.position.iter().all(|v| v.is_finite()));
        assert!(cam.target.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn color_helpers_convert_srgb_and_sanitize_non_finite_values() {
        assert_eq!(linear_channel_to_srgb(0.0), 0.0);
        assert!((linear_channel_to_srgb(1.0) - 1.0).abs() < 1e-5);
        assert!(linear_to_srgb([0.2, 0.2, 0.2])[0] > 0.4);
        assert_eq!(
            sanitize_linear_color([f32::NAN, -0.5, 2.5]),
            [0.0, 0.0, 1.0]
        );
    }

    #[test]
    fn geometry_primitives_produce_valid_normals_and_indices() {
        let mut vertices = Vec::new();
        let mut indices = Vec::new();
        geometry::append_oriented_box(
            &mut vertices,
            &mut indices,
            [0.0, 0.5, 0.0],
            [0.5, 0.5, 0.5],
            0.3,
            [0.8, 0.8, 0.8],
        );
        geometry::append_cylinder(
            &mut vertices,
            &mut indices,
            [2.0, 0.0, 0.0],
            0.4,
            1.2,
            8,
            [0.6, 0.7, 0.9],
        );
        geometry::append_ring(
            &mut vertices,
            &mut indices,
            [0.0, 0.05, 0.0],
            0.8,
            1.0,
            16,
            [1.0, 0.2, 0.2],
        );
        assert!(!vertices.is_empty());
        assert!(!indices.is_empty());
        assert!(indices.iter().all(|&i| (i as usize) < vertices.len()));
        for v in &vertices {
            assert!(v.position.iter().all(|c| c.is_finite()));
            let n_len =
                (v.normal[0] * v.normal[0] + v.normal[1] * v.normal[1] + v.normal[2] * v.normal[2])
                    .sqrt();
            assert!((n_len - 1.0).abs() < 1e-3, "normal length = {n_len}");
        }
    }

    #[test]
    fn viewport_bridge_builds_controller_and_syncs_frame() {
        let cfg = ViewportBridgeConfig::default();
        assert_eq!(cfg.viewport_id, 1);

        let bridge = ViewportBridge::new(cfg.clone());
        assert_eq!(bridge.config().viewport_id, cfg.viewport_id);

        let mut vertices = Vec::new();
        let mut indices = Vec::new();
        geometry::append_ground_quad(
            &mut vertices,
            &mut indices,
            [0.0, 0.0, 0.0],
            4.0,
            4.0,
            [0.2, 0.2, 0.25],
        );
        let index_count = indices.len() as u32;
        let mesh = MeshData::new(
            vertices,
            indices,
            vec![Submesh::new(0, index_count, 0)],
            vec![PbrMaterial::default()],
        );
        bridge.sync_frame(mesh, CameraState::default(), LightingConfig::default());
        let _pass = bridge.build_pass();
    }
}
