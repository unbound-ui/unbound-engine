pub mod bridge;
pub mod camera;
pub mod diagnostics;
pub mod plugin;
pub mod retained;
pub mod shake;
pub mod visibility;

pub use unbound_3d_core::culling;
pub use unbound_3d_core::geometry;
pub use unbound_3d_core::lod;
pub use unbound_3d_pipelines::light_culling;
pub use unbound_3d_pipelines::shadow_cascades;
pub use unbound_3d_render::batching;
pub use unbound_3d_render::debug_draw;

pub mod materials {
    pub use unbound_3d_core::material::{
        linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color,
    };
}

pub mod offscreen_qa {
    pub use unbound_3d_render::offscreen_qa::{
        FrameDiffConfig, FrameDiffReport, KeyframeSampleContract, OffscreenQaError,
        RgbaFrameBuffer, compare_rgba_frames, render_debug_queue_reference_frame,
        render_wireframe_reference_frame,
    };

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
    ComputeVfxSettings, ComputeVfxSettingsComponent, DecalClusterSettings,
    DecalClusterSettingsComponent, DiffuseGiSettings, DiffuseGiSettingsComponent,
    DirectionalLightComponent, GtaoSettings, GtaoSettingsComponent, HeightFogSettings,
    HeightFogSettingsComponent, HiZOcclusionCullSettings, HiZOcclusionCullSettingsComponent,
    HiZPyramidSettings, HiZPyramidSettingsComponent, PointLightComponent, RenderExtractStats,
    RenderMaterialOverride, RenderMesh, RenderSkinning, RetainedR1RenderState,
    RetainedR2RenderState, RetainedR4RenderState, RetainedR5RenderState, RetainedR7RenderState,
    RetainedR8RenderState, RetainedRenderWorld, SceneSnapshotSettings,
    SceneSnapshotSettingsComponent, Sh9IrradianceVolume, Sh9IrradianceVolumeComponent,
    SkinMatrixPalette, SkyAtmosphereComponent, SpotLightComponent, SsgiSettings,
    SsgiSettingsComponent, SsrSettings, SsrSettingsComponent, TaaSettings, TaaSettingsComponent,
    VolumetricCloudSettings, VolumetricCloudSettingsComponent, VolumetricFogSettings,
    VolumetricFogSettingsComponent,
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
    InspectablePassEntry, PassCaptureSnapshot, PassCaptureTarget, PassChannelRemap,
    PassInspectionTarget, ShaderEntryReloadStatus, ShaderHotReloadStatus, ShaderHotReloader,
    ShaderReloadErrorSummary, ShaderReloadEvent, ShaderReloadPolicy, ShaderToolchainError,
    ShaderWatchSpec, SharedAssetDiagnostics, SharedHostAssetPool, SharedWorldDomainDiagnostics,
    SharedWorldStatePool, SlangOptimizationLevel, SlangcToolchain, Viewport3DHostController,
    ViewportRole,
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
    ComputeVfxConfig, ComputeVfxOutputs, ComputeVfxPart, DEFAULT_SSR_EDGE_FADE,
    DEFAULT_SSR_MAX_DISTANCE, DEFAULT_SSR_ROUGHNESS_FADE_END, DEFAULT_SSR_ROUGHNESS_FADE_START,
    DEFAULT_SSR_THICKNESS, DEFAULT_TAA_CLAMP_MAX_LUMA, DEFAULT_TAA_HISTORY_BLEND_MAX,
    DEFAULT_TAA_HISTORY_MIP_LEVELS, DEFAULT_TAA_VARIANCE_CLIP_GAMMA, DdgiCascadeConfig,
    DdgiOutputs, DdgiPart, DdgiPassConfig, DecalBlendMode, DecalClusterConfig, DecalClusterOutputs,
    DecalClusterPart, FogMode, GiBaseSource, GpuDecalData, HIZ_WORKGROUP_SIZE,
    HiZOcclusionCullConfig, HiZOcclusionCullPart, HiZPyramidConfig, HiZPyramidOutputs,
    HiZPyramidPart, MAX_TAA_HISTORY_MIP_LEVELS, MAX_TAA_VARIANCE_CLIP_GAMMA,
    MIN_TAA_VARIANCE_CLIP_GAMMA, MainPbrMdiConfig, MainPbrMdiPart, ParticleBlendMode,
    SSR_WORKGROUP_SIZE, SkyAtmosphereConfig, SkyAtmosphereOutputs, SkyAtmospherePart, SsgiConfig,
    SsgiOutputs, SsgiPart, SsgiTraceMode, SsrConfig, SsrFrameParams, SsrInputs, SsrOutputs,
    SsrPart, SsrTraceMode, TaaCameraMatrices, TaaFrameParams, TaaJitterPeriod, TaaOutputs, TaaPart,
    TaaPassConfig, TaaTemporalState, VolumetricCloudConfig, VolumetricCloudOutputs,
    VolumetricCloudPart, VolumetricCloudQuality, VolumetricFogConfig, VolumetricFogOutputs,
    VolumetricFogPart, VolumetricFogTier, apply_ndc_jitter, composite_ssr_energy_conserving_cpu,
    compute_history_mip_extents, compute_hiz_full_mip_levels, compute_hiz_mip_extents,
    downsample_hiz_min_cpu, evaluate_sky_radiance, halton_jitter_ndc, halton_jitter_pixels,
    halton_radical_inverse,
};
pub use unbound_3d_pipelines::{
    ClusterCullPart, PbrExecutionBackend, PbrGeometryPath, PbrShadowPath, VisibilityBufferConfig,
    VisibilityBufferOutputs, VisibilityBufferPart, VisibilityBufferPlanIds, VsmError,
    VsmFrameStats, VsmPageTableConfig, VsmPart, VsmPlanIds,
};
pub use unbound_3d_pipelines::sh9_bake::{
    UploadedSh9Volume, bake_sh9_probe_from_cubemap_faces, bake_sh9_probe_from_radiance_fn,
    bake_sh9_volume_cpu, cubemap_face_dir, sample_sh9_volume_cpu, sample_sh9_volumes_multi_cpu,
    sh9_volume_edge_weight_cpu, upload_sh9_volume,
};
pub use unbound_3d_pipelines::strategy::{
    MainPbrPassInjection, R5AssemblyConfig, R6HiZMdiRuntime, R6VolumetricCloudShadowRuntime,
};
pub use unbound_3d_pipelines::{
    AntiAliasingOutputs, AntiAliasingPart, AntiAliasingPassConfig, BloomTonemapConfig,
    BloomTonemapOutputs, BloomTonemapPart, CsmCascadeInfo, CsmCascadePlan, CsmShadowConfig,
    CsmShadowOutputs, CsmShadowPart, DDGI_IRRADIANCE_BINDING_FLAG_HAS_PROBE_META,
    DDGI_IRRADIANCE_BINDING_FLAG_PROBE_RELOCATION_ENABLED, DdgiIrradianceVolumeBinding,
    DdgiProbeRelocationConfig, DdgiProbeStateSummary, DefaultPbrConfig, DepthNormalPrepassConfig,
    DepthNormalPrepassOutputs, DepthNormalPrepassPart, DynamicMotionDraw, GpuDdgiIrradianceBinding,
    GtaoCameraParams, GtaoOutputs, GtaoPart, GtaoPassConfig, HeightFogEvalCpu, HeightFogOutputs,
    HeightFogPart, HeightFogPassConfig, HeightFogUniform, MotionVectorDynamicInstanceGpu,
    MotionVectorsConfig, MotionVectorsFrameParams, MotionVectorsOutputs, MotionVectorsPart,
    SceneSnapshotConfig, SceneSnapshotOutputs, SceneSnapshotPart, SkyAtmosphereCouplingParams,
    TransparentDrawInput, TransparentHeightFogHook, TransparentRefractionConfig,
    TransparentRefractionMaterialParams, TransparentRefractionOutputs, TransparentRefractionPart,
    TransparentRefractionPushConstants, VOLUMETRIC_FOG_DEFAULT_GI_INDIRECT_WEIGHT,
    VOLUMETRIC_FOG_FLAG_USE_DDGI, VOLUMETRIC_FOG_MAX_GI_INDIRECT_WEIGHT,
    VolumetricCloudShadowBindlessHandles, VolumetricCloudShadowConfig,
    VolumetricCloudShadowOutputs, VolumetricCloudShadowProjection,
    VolumetricCloudShadowPushConstants, VolumetricCloudShadowUniform,
    VolumetricFogDdgiCouplingUniform, compute_csm_cascades, compute_motion_vector_cpu,
    evaluate_sky_coupling, evaluate_sky_transmittance, pack_dynamic_motion_instances,
    volumetric_fog_ddgi_inscatter_cpu,
};
pub use unbound_3d_render::cache_store::{PipelineCacheInvalidateReason, PipelineCacheLoadOutcome};
pub use unbound_3d_render::sh9::{
    GpuSh9Probe, GpuSh9VolumeDesc, MAX_SH9_VOLUME_PROBES, SH_C0, SH_C1, SH_C2_XX, SH_C2_XY,
    SH_C2_ZZ, SH9_VOLUME_FLAG_ENABLED, SH9_VOLUME_FLAG_WRAP_FALLBACK_SKY, Sh9VolumeDescInput,
    Sh9VolumeValidationError,
};
pub use unbound_3d_render::vk_helpers::{
    AsyncComputeDiagnostics, AsyncComputeFallbackReason, AsyncComputeMode,
};
pub use unbound_3d_render::render_graph::HistoryInitPlacement;
pub use unbound_3d_render::{
    BindlessBufferHandle, BindlessResourcePool, BindlessSamplerHandle, BindlessTextureHandle,
    BlendState, CanvasDesc, CanvasDimension, CanvasExtent, CanvasFormat, CanvasId, CanvasLifetime,
    CanvasUsage, ColorAttachmentDesc, CullingDiagnostics, DEFAULT_FRAMES_IN_FLIGHT,
    DeferredResourceRetireQueue, DepthState, DepthStencilAttachmentDesc, DrawCommand,
    DrawPrimitive, FrameInFlightConfig, FrameInFlightRing, FrameSlotTicket, GraphicsPipelineDesc,
    GroundGridConfig, ImageBarrierDesc, LineVertex, LoadOp, MAX_FRAMES_IN_FLIGHT,
    MIN_FRAMES_IN_FLIGHT, Mat4Array, MeshId, OutputColorContract, PassCommand, PassDesc, PassKind,
    PassQueueHint, PassResourceAccess, PassResourceBinding, PlannedQfotBarrier, PolygonMode,
    PrimitiveTopology, QueueDomain, RenderDiagnosticsSnapshot, RenderPassDiagnostics,
    RenderPassStatus, RenderResourceDiagnostics, RenderResult, RenderStrategy, SceneInstance,
    SegmentedSubmitConfig, SegmentedSubmitReport, ShaderModuleDesc, ShaderPipelineDesc,
    ShaderReflectionDesc, ShaderStage, StagingAllocation, StagingRingAllocator, StencilState,
    StoreOp, StrategyFrameInput, StrategyFramePlan, TextureRgba8, VertexInputLayout,
};
pub use visibility::{RenderLayer, RenderVisibility, VisibilityPolicy};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RenderSubsystem;

pub trait SceneRenderer<S> {
    fn prepare_frame(&mut self, scene: &S, delta_seconds: f32);

    fn build_mesh_data(&self, scene: &S) -> MeshData;

    fn camera_state(&self) -> CameraState;

    fn lighting_config(&self) -> LightingConfig;

    fn create_viewport_strategy(
        &self,
        _viewport_id: ViewportId,
    ) -> Option<Box<dyn RenderStrategy>> {
        None
    }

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
