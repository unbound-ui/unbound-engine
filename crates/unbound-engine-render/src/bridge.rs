use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use unbound_3d_core::{
    AntiAliasingConfig, CameraState, GtaoConfig, HeightFogConfig, LightingConfig, Mat3x4,
    MaterialHandle, MeshData, PointLightDesc, RenderLayerMask, RenderQualityTier, SpotLightDesc,
    UpAxis,
};
use unbound_3d_host::{
    HostDiagnosticsSnapshot, HostSceneSnapshot, InspectablePassEntry, PassCaptureSnapshot,
    PassCaptureTarget, PassInspectionTarget, ShaderHotReloadStatus, ShaderHotReloader,
    ShaderModuleDesc, ShaderReloadEvent, ShaderToolchainError, ShaderWatchSpec,
    SharedAssetDiagnostics, SharedHostAssetPool, SharedWorldStatePool, Unbound3DViewportPass,
    Viewport3DHostController, ViewportRole,
};
use unbound_3d_pipelines::{
    DdgiProbeRelocationConfig, PbrExecutionBackend, PbrGeometryPath, PbrShadowPath,
    SceneSnapshotConfig, VisibilityBufferConfig, VolumetricCloudShadowConfig, VsmPageTableConfig,
    ibl::SkyIblParams,
    passes::{
        BloomTonemapConfig, ComputeVfxConfig, CsmShadowConfig, DdgiPassConfig, DecalClusterConfig,
        FogMode, HiZOcclusionCullConfig, HiZPyramidConfig, MainPbrMdiConfig, SkyAtmosphereConfig,
        SsgiConfig, SsrConfig, TaaPassConfig, VolumetricCloudConfig, VolumetricFogConfig,
    },
    strategy::R5AssemblyConfig,
};
use unbound_3d_render::{
    AsyncComputeDiagnostics, MeshId, OutputColorContract, PassQueueHint, PipelineCacheLoadOutcome,
    RenderDiagnosticsSnapshot, RenderResult, RenderStrategy, SceneInstance, StrategyFrameInput,
    StrategyFramePlan, TextureRgba8, sh9::Sh9VolumeDescInput,
};
use unbound_gpu::ViewportId;

use crate::{
    RetainedR1RenderState, RetainedR2RenderState, RetainedR4RenderState, RetainedR5RenderState,
    RetainedR7RenderState, RetainedR8RenderState, RetainedRenderWorld, SceneRenderer,
    SkinMatrixPalette,
};

struct BoxedRenderStrategy(Box<dyn RenderStrategy>);

impl RenderStrategy for BoxedRenderStrategy {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn output_color_contract(&self) -> OutputColorContract {
        self.0.output_color_contract()
    }

    fn on_resize(&mut self, width: u32, height: u32) {
        self.0.on_resize(width, height);
    }

    fn on_detach(&mut self) {
        self.0.on_detach();
    }

    fn build_frame_plan(&mut self, input: &StrategyFrameInput) -> RenderResult<StrategyFramePlan> {
        self.0.build_frame_plan(input)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ViewportIncrementalCursor {
    last_instances_revision: Option<u64>,
    last_skin_revision: Option<u64>,
    last_lighting_revision: Option<u64>,
    last_sky_revision: Option<u64>,
    last_bloom_revision: Option<u64>,
    last_gtao_revision: Option<u64>,
    last_height_fog_revision: Option<u64>,
    last_anti_aliasing_revision: Option<u64>,
    last_taa_revision: Option<u64>,
    last_hiz_revision: Option<u64>,
    last_ssr_revision: Option<u64>,
    last_sh9_revision: Option<u64>,
    last_scene_snapshot_revision: Option<u64>,
    last_hiz_cull_revision: Option<u64>,
    last_decal_cluster_revision: Option<u64>,
    last_ddgi_revision: Option<u64>,
    last_ssgi_revision: Option<u64>,
    last_volumetric_fog_revision: Option<u64>,
    last_volumetric_cloud_revision: Option<u64>,
    last_compute_vfx_revision: Option<u64>,
    last_r7_revision: Option<u64>,
    last_r8_revision: Option<u64>,
    last_camera_layer_mask_revision: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ViewportFrameCommit<'a> {
    pub viewport_id: ViewportId,
    pub strategy_name: &'a str,
    pub output_color_contract: OutputColorContract,
    pub instances_revision: u64,
    pub instances_changed: bool,
    pub instances: &'a [SceneInstance],
    pub skin_revision: u64,
    pub skin_changed: bool,
    pub skin_matrices: &'a [Mat3x4],
    pub lighting_revision: u64,
    pub lighting_changed: bool,
    pub primary_csm: Option<CsmShadowConfig>,
    pub point_lights: &'a [PointLightDesc],
    pub spot_lights: &'a [SpotLightDesc],
    pub sky_revision: u64,
    pub sky_changed: bool,
    pub sky_atmosphere: Option<&'a SkyAtmosphereConfig>,
    pub bloom_revision: u64,
    pub bloom_changed: bool,
    pub bloom_tonemap: Option<&'a BloomTonemapConfig>,
    pub gtao_revision: u64,
    pub gtao_changed: bool,
    pub gtao: Option<&'a GtaoConfig>,
    pub height_fog_revision: u64,
    pub height_fog_changed: bool,
    pub height_fog: Option<&'a HeightFogConfig>,
    pub anti_aliasing_revision: u64,
    pub anti_aliasing_changed: bool,
    pub anti_aliasing: Option<&'a AntiAliasingConfig>,
    pub taa_revision: u64,
    pub taa_changed: bool,
    pub taa: Option<&'a TaaPassConfig>,
    pub hiz_revision: u64,
    pub hiz_changed: bool,
    pub hiz: Option<&'a HiZPyramidConfig>,
    pub ssr_revision: u64,
    pub ssr_changed: bool,
    pub ssr: Option<&'a SsrConfig>,
    pub sh9_revision: u64,
    pub sh9_changed: bool,
    pub sh9_volumes: &'a [Sh9VolumeDescInput],
    pub scene_snapshot_revision: u64,
    pub scene_snapshot_changed: bool,
    pub scene_snapshot: Option<&'a SceneSnapshotConfig>,
    pub sky_ibl_params: Option<SkyIblParams>,
    pub hiz_cull_revision: u64,
    pub hiz_cull_changed: bool,
    pub hiz_cull: Option<&'a HiZOcclusionCullConfig>,
    pub hiz_mdi_enabled: bool,
    pub decal_cluster_revision: u64,
    pub decal_cluster_changed: bool,
    pub decal_cluster: Option<&'a DecalClusterConfig>,
    pub ddgi_revision: u64,
    pub ddgi_changed: bool,
    pub ddgi: Option<&'a DdgiPassConfig>,
    pub ddgi_relocation: Option<&'a DdgiProbeRelocationConfig>,
    pub ssgi_revision: u64,
    pub ssgi_changed: bool,
    pub ssgi: Option<&'a SsgiConfig>,
    pub volumetric_fog_revision: u64,
    pub volumetric_fog_changed: bool,
    pub volumetric_fog: Option<&'a VolumetricFogConfig>,
    pub volumetric_cloud_revision: u64,
    pub volumetric_cloud_changed: bool,
    pub volumetric_cloud: Option<&'a VolumetricCloudConfig>,
    pub sky_cloud_coupling_enabled: bool,
    pub volumetric_cloud_shadow: Option<&'a VolumetricCloudShadowConfig>,
    pub compute_vfx_revision: u64,
    pub compute_vfx_changed: bool,
    pub compute_vfx: Option<&'a ComputeVfxConfig>,
    pub effective_fog_mode: FogMode,
    pub r7_revision: u64,
    pub r7_changed: bool,
    pub execution_backend: PbrExecutionBackend,
    pub main_pbr_mdi: Option<&'a MainPbrMdiConfig>,
    pub pass_queue_hints: &'a BTreeMap<String, PassQueueHint>,
    pub async_compute_enabled: bool,
    pub pipeline_cache_path: Option<&'a PathBuf>,
    pub r8_revision: u64,
    pub r8_changed: bool,
    pub geometry_path: PbrGeometryPath,
    pub shadow_path: PbrShadowPath,
    pub visibility_buffer: Option<&'a VisibilityBufferConfig>,
    pub vsm: Option<&'a VsmPageTableConfig>,
    pub camera_layer_mask_revision: u64,
    pub camera_layer_mask_changed: bool,
    pub camera_layer_mask: RenderLayerMask,
    pub camera: Option<CameraState>,
    pub lighting: LightingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportSyncReport {
    pub viewport_id: ViewportId,
    pub strategy_name: String,
    pub output_color_contract: OutputColorContract,
    pub instances_pushed: bool,
    pub skin_pushed: bool,
    pub lighting_pushed: bool,
    pub sky_pushed: bool,
    pub bloom_pushed: bool,
    pub gtao_pushed: bool,
    pub height_fog_pushed: bool,
    pub anti_aliasing_pushed: bool,
    pub taa_pushed: bool,
    pub hiz_pushed: bool,
    pub ssr_pushed: bool,
    pub sh9_pushed: bool,
    pub scene_snapshot_pushed: bool,
    pub hiz_cull_pushed: bool,
    pub decal_cluster_pushed: bool,
    pub ddgi_pushed: bool,
    pub ssgi_pushed: bool,
    pub volumetric_fog_pushed: bool,
    pub volumetric_cloud_pushed: bool,
    pub compute_vfx_pushed: bool,
    pub r7_pushed: bool,
    pub r8_pushed: bool,
    pub camera_layer_mask_pushed: bool,
    pub pushed_instance_count: usize,
    pub pushed_skin_matrix_count: usize,
    pub pushed_point_light_count: usize,
    pub pushed_spot_light_count: usize,
    pub pushed_sh9_volume_count: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ViewportBridgeConfig {
    pub viewport_id: u64,
    pub debug_label: String,
    pub quality_tier: RenderQualityTier,
    pub shadows_enabled: bool,
    pub clear_color: [f32; 4],
}

impl Default for ViewportBridgeConfig {
    fn default() -> Self {
        Self {
            viewport_id: 1,
            debug_label: String::from("unbound-engine-viewport"),
            quality_tier: RenderQualityTier::Studio,
            shadows_enabled: true,
            clear_color: [0.03, 0.04, 0.06, 1.0],
        }
    }
}

impl ViewportBridgeConfig {
    #[must_use]
    pub const fn default_r7_state(&self) -> RetainedR7RenderState {
        RetainedR7RenderState::new()
    }

    #[must_use]
    pub fn build_bridge_with_r7(self, r7_state: RetainedR7RenderState) -> ViewportBridge {
        ViewportBridge::new(self).with_r7_state(r7_state)
    }

    #[must_use]
    pub fn build_bridge_with_shared_assets_and_r7(
        self,
        asset_pool: SharedHostAssetPool,
        r7_state: RetainedR7RenderState,
    ) -> ViewportBridge {
        ViewportBridge::with_shared_assets(self, asset_pool).with_r7_state(r7_state)
    }

    #[must_use]
    pub const fn default_r8_state(&self) -> RetainedR8RenderState {
        RetainedR8RenderState::new()
    }

    #[must_use]
    pub fn build_bridge_with_r8(self, r8_state: RetainedR8RenderState) -> ViewportBridge {
        ViewportBridge::new(self).with_r8_state(r8_state)
    }

    #[must_use]
    pub fn build_bridge_with_shared_assets_and_r8(
        self,
        asset_pool: SharedHostAssetPool,
        r8_state: RetainedR8RenderState,
    ) -> ViewportBridge {
        ViewportBridge::with_shared_assets(self, asset_pool).with_r8_state(r8_state)
    }

    fn apply_to_controller(&self, controller: &Viewport3DHostController) {
        controller.set_quality_tier(self.quality_tier);
        controller.set_shadows_enabled(self.shadows_enabled);
        controller.set_clear_color(self.clear_color);
    }

    #[must_use]
    pub fn build_host_controller(&self) -> Viewport3DHostController {
        let controller = Viewport3DHostController::new(ViewportId::new(self.viewport_id))
            .with_debug_label(self.debug_label.clone());
        self.apply_to_controller(&controller);
        controller
    }

    #[must_use]
    pub fn build_host_controller_with_shared_assets(
        &self,
        asset_pool: SharedHostAssetPool,
    ) -> Viewport3DHostController {
        let controller = Viewport3DHostController::with_shared_assets(
            ViewportId::new(self.viewport_id),
            asset_pool,
        )
        .with_debug_label(self.debug_label.clone());
        self.apply_to_controller(&controller);
        controller
    }
}

#[derive(Debug, Clone)]
pub struct ViewportBridge {
    config: ViewportBridgeConfig,
    controller: Viewport3DHostController,
    incremental_cursor: Arc<Mutex<ViewportIncrementalCursor>>,
    r1_state: Arc<Mutex<RetainedR1RenderState>>,
    r2_state: Arc<Mutex<RetainedR2RenderState>>,
    r4_state: Arc<Mutex<RetainedR4RenderState>>,
    r5_state: Arc<Mutex<RetainedR5RenderState>>,
    r7_state: Arc<Mutex<RetainedR7RenderState>>,
    r8_state: Arc<Mutex<RetainedR8RenderState>>,
}

fn lock_cursor(
    mutex: &Mutex<ViewportIncrementalCursor>,
) -> std::sync::MutexGuard<'_, ViewportIncrementalCursor> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r1_state(
    mutex: &Mutex<RetainedR1RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR1RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r2_state(
    mutex: &Mutex<RetainedR2RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR2RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r4_state(
    mutex: &Mutex<RetainedR4RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR4RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r5_state(
    mutex: &Mutex<RetainedR5RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR5RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r7_state(
    mutex: &Mutex<RetainedR7RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR7RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_r8_state(
    mutex: &Mutex<RetainedR8RenderState>,
) -> std::sync::MutexGuard<'_, RetainedR8RenderState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl ViewportBridge {
    #[must_use]
    pub fn new(config: ViewportBridgeConfig) -> Self {
        let controller = config.build_host_controller();
        let initial_r7 = config.default_r7_state();
        let initial_r8 = config.default_r8_state();
        Self {
            config,
            controller,
            incremental_cursor: Arc::new(Mutex::new(ViewportIncrementalCursor::default())),
            r1_state: Arc::new(Mutex::new(RetainedR1RenderState::default())),
            r2_state: Arc::new(Mutex::new(RetainedR2RenderState::default())),
            r4_state: Arc::new(Mutex::new(RetainedR4RenderState::default())),
            r5_state: Arc::new(Mutex::new(RetainedR5RenderState::default())),
            r7_state: Arc::new(Mutex::new(initial_r7)),
            r8_state: Arc::new(Mutex::new(initial_r8)),
        }
    }

    #[must_use]
    pub fn with_shared_assets(
        config: ViewportBridgeConfig,
        asset_pool: SharedHostAssetPool,
    ) -> Self {
        let controller = config.build_host_controller_with_shared_assets(asset_pool);
        let initial_r7 = config.default_r7_state();
        let initial_r8 = config.default_r8_state();
        Self {
            config,
            controller,
            incremental_cursor: Arc::new(Mutex::new(ViewportIncrementalCursor::default())),
            r1_state: Arc::new(Mutex::new(RetainedR1RenderState::default())),
            r2_state: Arc::new(Mutex::new(RetainedR2RenderState::default())),
            r4_state: Arc::new(Mutex::new(RetainedR4RenderState::default())),
            r5_state: Arc::new(Mutex::new(RetainedR5RenderState::default())),
            r7_state: Arc::new(Mutex::new(initial_r7)),
            r8_state: Arc::new(Mutex::new(initial_r8)),
        }
    }

    #[must_use]
    pub fn with_r7_state(self, r7_state: RetainedR7RenderState) -> Self {
        self.controller
            .set_pbr_execution_backend(r7_state.execution_backend);
        self.controller
            .set_pipeline_cache_path(r7_state.pipeline_cache_path.clone());
        *lock_r7_state(&self.r7_state) = r7_state;
        self
    }

    #[must_use]
    pub fn with_r8_state(self, r8_state: RetainedR8RenderState) -> Self {
        *lock_r8_state(&self.r8_state) = r8_state;
        self
    }

    pub fn set_execution_backend(&self, backend: PbrExecutionBackend) {
        self.controller.set_pbr_execution_backend(backend);
        lock_r7_state(&self.r7_state).execution_backend = backend;
    }

    #[must_use]
    pub fn pbr_execution_backend(&self) -> PbrExecutionBackend {
        self.controller.pbr_execution_backend()
    }

    pub fn set_async_compute_enabled(&self, enabled: bool) {
        lock_r7_state(&self.r7_state).async_compute_enabled = enabled;
    }

    pub fn set_pipeline_cache_path(&self, path: Option<PathBuf>) {
        self.controller.set_pipeline_cache_path(path.clone());
        lock_r7_state(&self.r7_state).pipeline_cache_path = path;
    }

    #[must_use]
    pub fn pipeline_cache_path(&self) -> Option<PathBuf> {
        self.controller.pipeline_cache_path()
    }

    #[must_use]
    pub fn async_compute_diagnostics(&self) -> Option<AsyncComputeDiagnostics> {
        self.controller.async_compute_diagnostics()
    }

    #[must_use]
    pub fn pipeline_cache_load_outcome(&self) -> Option<PipelineCacheLoadOutcome> {
        self.controller.pipeline_cache_load_outcome()
    }

    pub fn set_geometry_path(&self, path: PbrGeometryPath) {
        lock_r8_state(&self.r8_state).geometry_path = path;
    }

    pub fn set_shadow_path(&self, path: PbrShadowPath) {
        lock_r8_state(&self.r8_state).shadow_path = path;
    }

    pub fn set_visibility_buffer(&self, config: Option<VisibilityBufferConfig>) {
        lock_r8_state(&self.r8_state).visibility_buffer = config;
    }

    pub fn set_vsm(&self, config: Option<VsmPageTableConfig>) {
        lock_r8_state(&self.r8_state).vsm = config;
    }

    pub fn set_main_pbr_mdi(&self, config: Option<MainPbrMdiConfig>) {
        lock_r7_state(&self.r7_state).main_pbr_mdi = config;
    }

    pub fn set_pass_queue_hint(&self, pass_name: impl Into<String>, hint: PassQueueHint) {
        lock_r7_state(&self.r7_state)
            .pass_queue_hints
            .insert(pass_name.into(), hint);
    }

    #[must_use]
    pub fn with_render_strategy<S: RenderStrategy>(
        config: ViewportBridgeConfig,
        strategy: S,
    ) -> Self {
        let bridge = Self::new(config);
        bridge.set_render_strategy(strategy);
        bridge
    }

    #[must_use]
    pub fn with_shared_assets_and_strategy<S: RenderStrategy>(
        config: ViewportBridgeConfig,
        asset_pool: SharedHostAssetPool,
        strategy: S,
    ) -> Self {
        let bridge = Self::with_shared_assets(config, asset_pool);
        bridge.set_render_strategy(strategy);
        bridge
    }

    #[must_use]
    pub fn spawn_shared_viewport(&self, config: ViewportBridgeConfig) -> Self {
        Self::with_shared_assets(config, self.controller.shared_assets().clone())
    }

    #[must_use]
    pub fn spawn_shared_viewport_with_strategy<S: RenderStrategy>(
        &self,
        config: ViewportBridgeConfig,
        strategy: S,
    ) -> Self {
        Self::with_shared_assets_and_strategy(
            config,
            self.controller.shared_assets().clone(),
            strategy,
        )
    }

    #[must_use]
    pub const fn config(&self) -> &ViewportBridgeConfig {
        &self.config
    }

    #[must_use]
    pub const fn viewport_id(&self) -> ViewportId {
        self.controller.viewport_id()
    }

    #[must_use]
    pub const fn controller(&self) -> &Viewport3DHostController {
        &self.controller
    }

    #[must_use]
    pub const fn shared_assets(&self) -> &SharedHostAssetPool {
        self.controller.shared_assets()
    }

    #[must_use]
    pub const fn shared_world_state(&self) -> &SharedWorldStatePool {
        self.controller.shared_world_state()
    }

    pub fn set_viewport_role(&self, role: ViewportRole) {
        self.controller.set_viewport_role(role);
    }

    #[must_use]
    pub fn viewport_role(&self) -> ViewportRole {
        self.controller.viewport_role()
    }

    pub fn set_scene_domain_id(&self, scene_domain_id: u64) {
        self.controller.set_scene_domain_id(scene_domain_id);
    }

    #[must_use]
    pub fn scene_domain_id(&self) -> u64 {
        self.controller.scene_domain_id()
    }

    #[must_use]
    pub fn shared_asset_diagnostics(&self) -> SharedAssetDiagnostics {
        self.controller.shared_asset_diagnostics()
    }

    pub fn set_render_strategy<S: RenderStrategy>(&self, strategy: S) {
        self.controller.set_render_strategy(strategy);
    }

    pub fn set_boxed_render_strategy(&self, strategy: Box<dyn RenderStrategy>) {
        self.controller
            .set_render_strategy(BoxedRenderStrategy(strategy));
    }

    pub fn reset_default_render_strategy(&self) {
        self.controller.reset_default_render_strategy();
    }

    #[must_use]
    pub fn active_strategy_name(&self) -> String {
        self.controller.active_strategy_name()
    }

    #[must_use]
    pub fn output_color_contract(&self) -> OutputColorContract {
        self.controller.output_color_contract()
    }

    #[must_use]
    pub fn strategy_revision(&self) -> u64 {
        self.controller.scene_snapshot().strategy_revision
    }

    #[must_use]
    pub fn last_strategy_plan(&self) -> Option<StrategyFramePlan> {
        self.controller.last_strategy_plan()
    }

    #[must_use]
    pub fn scene_snapshot(&self) -> HostSceneSnapshot {
        self.controller.scene_snapshot()
    }

    pub fn apply_renderer_strategy<S, R>(&self, renderer: &R) -> String
    where
        R: SceneRenderer<S>,
    {
        if let Some(strategy) = renderer.create_viewport_strategy(self.viewport_id()) {
            self.set_boxed_render_strategy(strategy);
        } else {
            self.reset_default_render_strategy();
        }
        self.active_strategy_name()
    }

    #[must_use]
    pub fn build_pass(&self) -> Unbound3DViewportPass {
        self.controller.build_pass()
    }

    pub fn sync_frame(&self, mesh: MeshData, camera: CameraState, lighting: LightingConfig) {
        self.controller.set_mesh(mesh);
        self.controller.set_camera(Some(camera));
        self.controller.set_lighting(lighting);
    }

    pub fn sync_renderer<S, R>(&self, renderer: &R, scene: &S)
    where
        R: SceneRenderer<S>,
    {
        self.sync_frame(
            renderer.build_mesh_data(scene),
            renderer.camera_state(),
            renderer.lighting_config(),
        );
    }

    pub fn sync_retained_incremental(
        &self,
        retained: &RetainedRenderWorld,
        skin_palette: Option<&SkinMatrixPalette>,
        camera: Option<CameraState>,
        lighting: Option<LightingConfig>,
    ) -> ViewportSyncReport {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let instances_rev = retained.instances_revision();
        let instances_pushed = cursor.last_instances_revision != Some(instances_rev);
        let pushed_instance_count = if instances_pushed {
            let snapshot = retained.snapshot_instances();
            let count = snapshot.len();
            self.controller.set_instances(snapshot);
            cursor.last_instances_revision = Some(instances_rev);
            count
        } else {
            0
        };

        let (skin_pushed, pushed_skin_matrix_count) = if let Some(palette) = skin_palette {
            let skin_rev = palette.revision();
            if cursor.last_skin_revision != Some(skin_rev) {
                let matrices = palette.matrices().to_vec();
                let count = matrices.len();
                self.controller.set_skin_matrices(matrices);
                cursor.last_skin_revision = Some(skin_rev);
                (true, count)
            } else {
                (false, 0)
            }
        } else {
            (false, 0)
        };

        let lighting_rev = retained.lighting_revision();
        let sky_rev = retained.sky_revision();
        let bloom_rev = retained.bloom_revision();
        let lighting_pushed = cursor.last_lighting_revision != Some(lighting_rev)
            && (lighting_rev > 0 || cursor.last_lighting_revision.is_some());
        let sky_pushed = cursor.last_sky_revision != Some(sky_rev)
            && (sky_rev > 0 || cursor.last_sky_revision.is_some());
        let bloom_pushed = cursor.last_bloom_revision != Some(bloom_rev)
            && (bloom_rev > 0 || cursor.last_bloom_revision.is_some());

        let (pushed_point_light_count, pushed_spot_light_count, derived_lighting) =
            if lighting_pushed || sky_pushed || bloom_pushed {
                let mut r1 = lock_r1_state(&self.r1_state);
                let mut pt_count = 0usize;
                let mut sp_count = 0usize;
                if lighting_pushed {
                    let full = retained.r1_render_state();
                    pt_count = full.point_lights.len();
                    sp_count = full.spot_lights.len();
                    r1.directional_lights = full.directional_lights;
                    r1.primary_csm = full.primary_csm;
                    r1.point_lights = full.point_lights;
                    r1.spot_lights = full.spot_lights;
                    r1.lighting_revision = lighting_rev;
                    cursor.last_lighting_revision = Some(lighting_rev);
                    self.controller
                        .set_shadows_enabled(r1.primary_csm.is_some());
                }
                if sky_pushed {
                    r1.sky_atmosphere = retained.active_sky_atmosphere().cloned();
                    r1.sky_revision = sky_rev;
                    cursor.last_sky_revision = Some(sky_rev);
                }
                if bloom_pushed {
                    r1.bloom_tonemap = retained.active_bloom_tonemap().cloned();
                    r1.bloom_revision = bloom_rev;
                    cursor.last_bloom_revision = Some(bloom_rev);
                }
                let derived = if lighting.is_none() && (lighting_pushed || bloom_pushed) {
                    Some(r1.derive_lighting_config(LightingConfig::default()))
                } else {
                    None
                };
                (pt_count, sp_count, derived)
            } else {
                (0, 0, None)
            };

        let gtao_rev = retained.gtao_revision();
        let height_fog_rev = retained.height_fog_revision();
        let anti_aliasing_rev = retained.anti_aliasing_revision();
        let camera_layer_mask_rev = retained.camera_layer_mask_revision();
        let gtao_pushed = cursor.last_gtao_revision != Some(gtao_rev)
            && (gtao_rev > 0 || cursor.last_gtao_revision.is_some());
        let height_fog_pushed = cursor.last_height_fog_revision != Some(height_fog_rev)
            && (height_fog_rev > 0 || cursor.last_height_fog_revision.is_some());
        let anti_aliasing_pushed = cursor.last_anti_aliasing_revision != Some(anti_aliasing_rev)
            && (anti_aliasing_rev > 0 || cursor.last_anti_aliasing_revision.is_some());
        let camera_layer_mask_pushed = cursor.last_camera_layer_mask_revision
            != Some(camera_layer_mask_rev)
            && (camera_layer_mask_rev > 0 || cursor.last_camera_layer_mask_revision.is_some());

        if gtao_pushed || height_fog_pushed || anti_aliasing_pushed || camera_layer_mask_pushed {
            let mut r2 = lock_r2_state(&self.r2_state);
            if gtao_pushed {
                r2.gtao = retained.active_gtao().copied();
                r2.gtao_revision = gtao_rev;
                cursor.last_gtao_revision = Some(gtao_rev);
            }
            if height_fog_pushed {
                r2.height_fog = retained.active_height_fog().copied();
                r2.height_fog_revision = height_fog_rev;
                cursor.last_height_fog_revision = Some(height_fog_rev);
            }
            if anti_aliasing_pushed {
                r2.anti_aliasing = retained.active_anti_aliasing().copied();
                r2.anti_aliasing_revision = anti_aliasing_rev;
                cursor.last_anti_aliasing_revision = Some(anti_aliasing_rev);
            }
            if camera_layer_mask_pushed {
                r2.camera_layer_mask = retained.camera_layer_mask();
                r2.camera_layer_mask_revision = camera_layer_mask_rev;
                cursor.last_camera_layer_mask_revision = Some(camera_layer_mask_rev);
            }
        }

        let taa_rev = retained.taa_revision();
        let hiz_rev = retained.hiz_revision();
        let ssr_rev = retained.ssr_revision();
        let sh9_rev = retained.sh9_revision();
        let scene_snapshot_rev = retained.scene_snapshot_revision();
        let taa_pushed = cursor.last_taa_revision != Some(taa_rev)
            && (taa_rev > 0 || cursor.last_taa_revision.is_some());
        let hiz_pushed = cursor.last_hiz_revision != Some(hiz_rev)
            && (hiz_rev > 0 || cursor.last_hiz_revision.is_some());
        let ssr_pushed = cursor.last_ssr_revision != Some(ssr_rev)
            && (ssr_rev > 0 || cursor.last_ssr_revision.is_some());
        let sh9_pushed = cursor.last_sh9_revision != Some(sh9_rev)
            && (sh9_rev > 0 || cursor.last_sh9_revision.is_some());
        let scene_snapshot_pushed = cursor.last_scene_snapshot_revision != Some(scene_snapshot_rev)
            && (scene_snapshot_rev > 0 || cursor.last_scene_snapshot_revision.is_some());

        let mut pushed_sh9_volume_count = 0usize;
        if taa_pushed
            || hiz_pushed
            || ssr_pushed
            || sh9_pushed
            || scene_snapshot_pushed
            || sky_pushed
        {
            let mut r4 = lock_r4_state(&self.r4_state);
            if taa_pushed {
                r4.taa = retained.active_taa().cloned();
                r4.taa_revision = taa_rev;
                cursor.last_taa_revision = Some(taa_rev);
            }
            if hiz_pushed {
                r4.hiz = retained.active_hiz().cloned();
                r4.hiz_revision = hiz_rev;
                cursor.last_hiz_revision = Some(hiz_rev);
            }
            if ssr_pushed {
                r4.ssr = retained.active_ssr().cloned();
                r4.ssr_revision = ssr_rev;
                cursor.last_ssr_revision = Some(ssr_rev);
            }
            if sh9_pushed {
                let volumes = retained.active_sh9_volumes();
                pushed_sh9_volume_count = volumes.len();
                r4.sh9_volumes = volumes;
                r4.sh9_revision = sh9_rev;
                cursor.last_sh9_revision = Some(sh9_rev);
            }
            if scene_snapshot_pushed {
                r4.scene_snapshot = retained.active_scene_snapshot().cloned();
                r4.scene_snapshot_revision = scene_snapshot_rev;
                cursor.last_scene_snapshot_revision = Some(scene_snapshot_rev);
            }
            if sky_pushed {
                r4.sky_ibl_params = retained.active_sky_ibl_params();
                r4.sky_revision = sky_rev;
            }
        }

        let hiz_cull_rev = retained.hiz_cull_revision();
        let decal_cluster_rev = retained.decal_cluster_revision();
        let ddgi_rev = retained.ddgi_revision();
        let ssgi_rev = retained.ssgi_revision();
        let volumetric_fog_rev = retained.volumetric_fog_revision();
        let volumetric_cloud_rev = retained.volumetric_cloud_revision();
        let compute_vfx_rev = retained.compute_vfx_revision();
        let hiz_cull_pushed = cursor.last_hiz_cull_revision != Some(hiz_cull_rev)
            && (hiz_cull_rev > 0 || cursor.last_hiz_cull_revision.is_some());
        let decal_cluster_pushed = cursor.last_decal_cluster_revision != Some(decal_cluster_rev)
            && (decal_cluster_rev > 0 || cursor.last_decal_cluster_revision.is_some());
        let ddgi_pushed = cursor.last_ddgi_revision != Some(ddgi_rev)
            && (ddgi_rev > 0 || cursor.last_ddgi_revision.is_some());
        let ssgi_pushed = cursor.last_ssgi_revision != Some(ssgi_rev)
            && (ssgi_rev > 0 || cursor.last_ssgi_revision.is_some());
        let volumetric_fog_pushed = cursor.last_volumetric_fog_revision != Some(volumetric_fog_rev)
            && (volumetric_fog_rev > 0 || cursor.last_volumetric_fog_revision.is_some());
        let volumetric_cloud_pushed = cursor.last_volumetric_cloud_revision
            != Some(volumetric_cloud_rev)
            && (volumetric_cloud_rev > 0 || cursor.last_volumetric_cloud_revision.is_some());
        let compute_vfx_pushed = cursor.last_compute_vfx_revision != Some(compute_vfx_rev)
            && (compute_vfx_rev > 0 || cursor.last_compute_vfx_revision.is_some());

        if hiz_cull_pushed
            || decal_cluster_pushed
            || ddgi_pushed
            || ssgi_pushed
            || volumetric_fog_pushed
            || volumetric_cloud_pushed
            || compute_vfx_pushed
        {
            let mut r5 = lock_r5_state(&self.r5_state);
            if hiz_cull_pushed {
                r5.hiz_cull = retained.active_hiz_cull().cloned();
                r5.hiz_mdi_enabled = retained.active_hiz_mdi_enabled();
                r5.hiz_cull_revision = hiz_cull_rev;
                cursor.last_hiz_cull_revision = Some(hiz_cull_rev);
            }
            if decal_cluster_pushed {
                r5.decal_cluster = retained.active_decal_cluster().cloned();
                r5.decal_cluster_revision = decal_cluster_rev;
                cursor.last_decal_cluster_revision = Some(decal_cluster_rev);
            }
            if ddgi_pushed {
                r5.ddgi = retained.active_ddgi().cloned();
                r5.ddgi_relocation = retained.active_ddgi_relocation().copied();
                r5.ddgi_revision = ddgi_rev;
                cursor.last_ddgi_revision = Some(ddgi_rev);
            }
            if ssgi_pushed {
                r5.ssgi = retained.active_ssgi().cloned();
                r5.ssgi_revision = ssgi_rev;
                cursor.last_ssgi_revision = Some(ssgi_rev);
            }
            if volumetric_fog_pushed {
                r5.volumetric_fog = retained.active_volumetric_fog().cloned();
                r5.volumetric_fog_revision = volumetric_fog_rev;
                cursor.last_volumetric_fog_revision = Some(volumetric_fog_rev);
            }
            if volumetric_cloud_pushed {
                r5.volumetric_cloud = retained.active_volumetric_cloud().cloned();
                r5.sky_cloud_coupling_enabled = retained.active_sky_cloud_coupling_enabled();
                r5.volumetric_cloud_shadow = retained.active_volumetric_cloud_shadow().cloned();
                r5.volumetric_cloud_revision = volumetric_cloud_rev;
                cursor.last_volumetric_cloud_revision = Some(volumetric_cloud_rev);
            }
            if compute_vfx_pushed {
                r5.compute_vfx = retained.active_compute_vfx().cloned();
                r5.compute_vfx_revision = compute_vfx_rev;
                cursor.last_compute_vfx_revision = Some(compute_vfx_rev);
            }
        }

        let r7_rev = retained.r7_revision();
        let r7_pushed = cursor.last_r7_revision != Some(r7_rev)
            && (r7_rev > 0 || cursor.last_r7_revision.is_some());
        if r7_pushed {
            let next_r7 = retained.r7_render_state();
            self.controller
                .set_pbr_execution_backend(next_r7.execution_backend);
            self.controller
                .set_pipeline_cache_path(next_r7.pipeline_cache_path.clone());
            let mut r7 = lock_r7_state(&self.r7_state);
            *r7 = next_r7;
            cursor.last_r7_revision = Some(r7_rev);
        }
        let r8_rev = retained.r8_revision();
        let r8_pushed = cursor.last_r8_revision != Some(r8_rev)
            && (r8_rev > 0 || cursor.last_r8_revision.is_some());
        if r8_pushed {
            let mut r8 = lock_r8_state(&self.r8_state);
            *r8 = retained.r8_render_state();
            cursor.last_r8_revision = Some(r8_rev);
        }
        drop(cursor);

        if let Some(cam) = camera {
            self.controller.set_camera(Some(cam));
        }
        if let Some(light) = lighting.or(derived_lighting) {
            self.controller.set_lighting(light);
        }

        ViewportSyncReport {
            viewport_id: self.viewport_id(),
            strategy_name: self.active_strategy_name(),
            output_color_contract: self.output_color_contract(),
            instances_pushed,
            skin_pushed,
            lighting_pushed,
            sky_pushed,
            bloom_pushed,
            gtao_pushed,
            height_fog_pushed,
            anti_aliasing_pushed,
            taa_pushed,
            hiz_pushed,
            ssr_pushed,
            sh9_pushed,
            scene_snapshot_pushed,
            hiz_cull_pushed,
            decal_cluster_pushed,
            ddgi_pushed,
            ssgi_pushed,
            volumetric_fog_pushed,
            volumetric_cloud_pushed,
            compute_vfx_pushed,
            r7_pushed,
            r8_pushed,
            camera_layer_mask_pushed,
            pushed_instance_count,
            pushed_skin_matrix_count,
            pushed_point_light_count,
            pushed_spot_light_count,
            pushed_sh9_volume_count,
        }
    }

    pub fn sync_renderer_incremental<S, R>(
        &self,
        renderer: &mut R,
        scene: &S,
        retained: &RetainedRenderWorld,
        skin_palette: Option<&SkinMatrixPalette>,
        delta_seconds: f32,
    ) -> ViewportSyncReport
    where
        R: SceneRenderer<S>,
    {
        renderer.prepare_frame(scene, delta_seconds);
        let camera = renderer.camera_state();
        let mut lighting = renderer.lighting_config();

        let mut cursor = lock_cursor(&self.incremental_cursor);
        let instances_rev = retained.instances_revision();
        let instances_changed = cursor.last_instances_revision != Some(instances_rev);
        let instances_snapshot = if instances_changed {
            let snapshot = retained.snapshot_instances();
            self.controller.set_instances(snapshot.clone());
            cursor.last_instances_revision = Some(instances_rev);
            snapshot
        } else {
            Vec::new()
        };

        let (skin_revision, skin_changed, skin_slice) = if let Some(palette) = skin_palette {
            let skin_rev = palette.revision();
            if cursor.last_skin_revision != Some(skin_rev) {
                self.controller
                    .set_skin_matrices(palette.matrices().to_vec());
                cursor.last_skin_revision = Some(skin_rev);
                (skin_rev, true, palette.matrices())
            } else {
                (skin_rev, false, &[][..])
            }
        } else {
            (0, false, &[][..])
        };

        let lighting_revision = retained.lighting_revision();
        let sky_revision = retained.sky_revision();
        let bloom_revision = retained.bloom_revision();
        let lighting_changed = cursor.last_lighting_revision != Some(lighting_revision)
            && (lighting_revision > 0 || cursor.last_lighting_revision.is_some());
        let sky_changed = cursor.last_sky_revision != Some(sky_revision)
            && (sky_revision > 0 || cursor.last_sky_revision.is_some());
        let bloom_changed = cursor.last_bloom_revision != Some(bloom_revision)
            && (bloom_revision > 0 || cursor.last_bloom_revision.is_some());

        let mut commit_primary_csm = None;
        let mut commit_point_lights = Vec::new();
        let mut commit_spot_lights = Vec::new();
        let mut commit_sky = None;
        let mut commit_bloom = None;

        if lighting_changed || sky_changed || bloom_changed {
            let mut r1 = lock_r1_state(&self.r1_state);
            if lighting_changed {
                let full = retained.r1_render_state();
                commit_primary_csm = full.primary_csm.clone();
                commit_point_lights = full.point_lights.clone();
                commit_spot_lights = full.spot_lights.clone();
                r1.directional_lights = full.directional_lights;
                r1.primary_csm = full.primary_csm;
                r1.point_lights = full.point_lights;
                r1.spot_lights = full.spot_lights;
                r1.lighting_revision = lighting_revision;
                cursor.last_lighting_revision = Some(lighting_revision);
                self.controller
                    .set_shadows_enabled(r1.primary_csm.is_some());
            }
            if sky_changed {
                let next_sky = retained.active_sky_atmosphere().cloned();
                commit_sky = next_sky.clone();
                r1.sky_atmosphere = next_sky;
                r1.sky_revision = sky_revision;
                cursor.last_sky_revision = Some(sky_revision);
            }
            if bloom_changed {
                let next_bloom = retained.active_bloom_tonemap().cloned();
                commit_bloom = next_bloom.clone();
                r1.bloom_tonemap = next_bloom;
                r1.bloom_revision = bloom_revision;
                cursor.last_bloom_revision = Some(bloom_revision);
            }
            if lighting_changed || bloom_changed {
                lighting = r1.derive_lighting_config(lighting);
            }
        }

        let gtao_revision = retained.gtao_revision();
        let height_fog_revision = retained.height_fog_revision();
        let anti_aliasing_revision = retained.anti_aliasing_revision();
        let camera_layer_mask_revision = retained.camera_layer_mask_revision();
        let gtao_changed = cursor.last_gtao_revision != Some(gtao_revision)
            && (gtao_revision > 0 || cursor.last_gtao_revision.is_some());
        let height_fog_changed = cursor.last_height_fog_revision != Some(height_fog_revision)
            && (height_fog_revision > 0 || cursor.last_height_fog_revision.is_some());
        let anti_aliasing_changed = cursor.last_anti_aliasing_revision
            != Some(anti_aliasing_revision)
            && (anti_aliasing_revision > 0 || cursor.last_anti_aliasing_revision.is_some());
        let camera_layer_mask_changed = cursor.last_camera_layer_mask_revision
            != Some(camera_layer_mask_revision)
            && (camera_layer_mask_revision > 0 || cursor.last_camera_layer_mask_revision.is_some());

        let mut commit_gtao = None;
        let mut commit_height_fog = None;
        let mut commit_anti_aliasing = None;
        let commit_camera_layer_mask = retained.camera_layer_mask();

        if gtao_changed || height_fog_changed || anti_aliasing_changed || camera_layer_mask_changed
        {
            let mut r2 = lock_r2_state(&self.r2_state);
            if gtao_changed {
                let next_gtao = retained.active_gtao().copied();
                commit_gtao = next_gtao;
                r2.gtao = next_gtao;
                r2.gtao_revision = gtao_revision;
                cursor.last_gtao_revision = Some(gtao_revision);
            }
            if height_fog_changed {
                let next_fog = retained.active_height_fog().copied();
                commit_height_fog = next_fog;
                r2.height_fog = next_fog;
                r2.height_fog_revision = height_fog_revision;
                cursor.last_height_fog_revision = Some(height_fog_revision);
            }
            if anti_aliasing_changed {
                let next_aa = retained.active_anti_aliasing().copied();
                commit_anti_aliasing = next_aa;
                r2.anti_aliasing = next_aa;
                r2.anti_aliasing_revision = anti_aliasing_revision;
                cursor.last_anti_aliasing_revision = Some(anti_aliasing_revision);
            }
            if camera_layer_mask_changed {
                r2.camera_layer_mask = commit_camera_layer_mask;
                r2.camera_layer_mask_revision = camera_layer_mask_revision;
                cursor.last_camera_layer_mask_revision = Some(camera_layer_mask_revision);
            }
        }

        let taa_revision = retained.taa_revision();
        let hiz_revision = retained.hiz_revision();
        let ssr_revision = retained.ssr_revision();
        let sh9_revision = retained.sh9_revision();
        let scene_snapshot_revision = retained.scene_snapshot_revision();
        let taa_changed = cursor.last_taa_revision != Some(taa_revision)
            && (taa_revision > 0 || cursor.last_taa_revision.is_some());
        let hiz_changed = cursor.last_hiz_revision != Some(hiz_revision)
            && (hiz_revision > 0 || cursor.last_hiz_revision.is_some());
        let ssr_changed = cursor.last_ssr_revision != Some(ssr_revision)
            && (ssr_revision > 0 || cursor.last_ssr_revision.is_some());
        let sh9_changed = cursor.last_sh9_revision != Some(sh9_revision)
            && (sh9_revision > 0 || cursor.last_sh9_revision.is_some());
        let scene_snapshot_changed = cursor.last_scene_snapshot_revision
            != Some(scene_snapshot_revision)
            && (scene_snapshot_revision > 0 || cursor.last_scene_snapshot_revision.is_some());

        let mut commit_taa = None;
        let mut commit_hiz = None;
        let mut commit_ssr = None;
        let mut commit_sh9_volumes = Vec::new();
        let mut commit_scene_snapshot = None;
        let mut commit_sky_ibl_params = None;

        if taa_changed
            || hiz_changed
            || ssr_changed
            || sh9_changed
            || scene_snapshot_changed
            || sky_changed
        {
            let mut r4 = lock_r4_state(&self.r4_state);
            if taa_changed {
                let next_taa = retained.active_taa().cloned();
                commit_taa = next_taa.clone();
                r4.taa = next_taa;
                r4.taa_revision = taa_revision;
                cursor.last_taa_revision = Some(taa_revision);
            }
            if hiz_changed {
                let next_hiz = retained.active_hiz().cloned();
                commit_hiz = next_hiz.clone();
                r4.hiz = next_hiz;
                r4.hiz_revision = hiz_revision;
                cursor.last_hiz_revision = Some(hiz_revision);
            }
            if ssr_changed {
                let next_ssr = retained.active_ssr().cloned();
                commit_ssr = next_ssr.clone();
                r4.ssr = next_ssr;
                r4.ssr_revision = ssr_revision;
                cursor.last_ssr_revision = Some(ssr_revision);
            }
            if sh9_changed {
                let next_sh9 = retained.active_sh9_volumes();
                commit_sh9_volumes = next_sh9.clone();
                r4.sh9_volumes = next_sh9;
                r4.sh9_revision = sh9_revision;
                cursor.last_sh9_revision = Some(sh9_revision);
            }
            if scene_snapshot_changed {
                let next_snap = retained.active_scene_snapshot().cloned();
                commit_scene_snapshot = next_snap.clone();
                r4.scene_snapshot = next_snap;
                r4.scene_snapshot_revision = scene_snapshot_revision;
                cursor.last_scene_snapshot_revision = Some(scene_snapshot_revision);
            }
            if sky_changed {
                let next_ibl = retained.active_sky_ibl_params();
                commit_sky_ibl_params = next_ibl;
                r4.sky_ibl_params = next_ibl;
                r4.sky_revision = sky_revision;
            }
        }

        let hiz_cull_revision = retained.hiz_cull_revision();
        let decal_cluster_revision = retained.decal_cluster_revision();
        let ddgi_revision = retained.ddgi_revision();
        let ssgi_revision = retained.ssgi_revision();
        let volumetric_fog_revision = retained.volumetric_fog_revision();
        let volumetric_cloud_revision = retained.volumetric_cloud_revision();
        let compute_vfx_revision = retained.compute_vfx_revision();
        let hiz_cull_changed = cursor.last_hiz_cull_revision != Some(hiz_cull_revision)
            && (hiz_cull_revision > 0 || cursor.last_hiz_cull_revision.is_some());
        let decal_cluster_changed = cursor.last_decal_cluster_revision
            != Some(decal_cluster_revision)
            && (decal_cluster_revision > 0 || cursor.last_decal_cluster_revision.is_some());
        let ddgi_changed = cursor.last_ddgi_revision != Some(ddgi_revision)
            && (ddgi_revision > 0 || cursor.last_ddgi_revision.is_some());
        let ssgi_changed = cursor.last_ssgi_revision != Some(ssgi_revision)
            && (ssgi_revision > 0 || cursor.last_ssgi_revision.is_some());
        let volumetric_fog_changed = cursor.last_volumetric_fog_revision
            != Some(volumetric_fog_revision)
            && (volumetric_fog_revision > 0 || cursor.last_volumetric_fog_revision.is_some());
        let volumetric_cloud_changed = cursor.last_volumetric_cloud_revision
            != Some(volumetric_cloud_revision)
            && (volumetric_cloud_revision > 0 || cursor.last_volumetric_cloud_revision.is_some());
        let compute_vfx_changed = cursor.last_compute_vfx_revision != Some(compute_vfx_revision)
            && (compute_vfx_revision > 0 || cursor.last_compute_vfx_revision.is_some());

        let mut commit_hiz_cull = None;
        let mut commit_decal_cluster = None;
        let mut commit_ddgi = None;
        let mut commit_ddgi_relocation = None;
        let mut commit_ssgi = None;
        let mut commit_volumetric_fog = None;
        let mut commit_volumetric_cloud = None;
        let mut commit_volumetric_cloud_shadow = None;
        let mut commit_compute_vfx = None;

        let (commit_effective_fog_mode, commit_hiz_mdi_enabled, commit_sky_cloud_coupling_enabled) =
            if hiz_cull_changed
                || decal_cluster_changed
                || ddgi_changed
                || ssgi_changed
                || volumetric_fog_changed
                || volumetric_cloud_changed
                || compute_vfx_changed
            {
                let mut r5 = lock_r5_state(&self.r5_state);
                if hiz_cull_changed {
                    let next = retained.active_hiz_cull().cloned();
                    commit_hiz_cull = next.clone();
                    r5.hiz_cull = next;
                    r5.hiz_mdi_enabled = retained.active_hiz_mdi_enabled();
                    r5.hiz_cull_revision = hiz_cull_revision;
                    cursor.last_hiz_cull_revision = Some(hiz_cull_revision);
                }
                if decal_cluster_changed {
                    let next = retained.active_decal_cluster().cloned();
                    commit_decal_cluster = next.clone();
                    r5.decal_cluster = next;
                    r5.decal_cluster_revision = decal_cluster_revision;
                    cursor.last_decal_cluster_revision = Some(decal_cluster_revision);
                }
                if ddgi_changed {
                    let next = retained.active_ddgi().cloned();
                    let next_reloc = retained.active_ddgi_relocation().copied();
                    commit_ddgi = next.clone();
                    commit_ddgi_relocation = next_reloc;
                    r5.ddgi = next;
                    r5.ddgi_relocation = next_reloc;
                    r5.ddgi_revision = ddgi_revision;
                    cursor.last_ddgi_revision = Some(ddgi_revision);
                }
                if ssgi_changed {
                    let next = retained.active_ssgi().cloned();
                    commit_ssgi = next.clone();
                    r5.ssgi = next;
                    r5.ssgi_revision = ssgi_revision;
                    cursor.last_ssgi_revision = Some(ssgi_revision);
                }
                if volumetric_fog_changed {
                    let next = retained.active_volumetric_fog().cloned();
                    commit_volumetric_fog = next.clone();
                    r5.volumetric_fog = next;
                    r5.volumetric_fog_revision = volumetric_fog_revision;
                    cursor.last_volumetric_fog_revision = Some(volumetric_fog_revision);
                }
                if volumetric_cloud_changed {
                    let next = retained.active_volumetric_cloud().cloned();
                    let next_shadow = retained.active_volumetric_cloud_shadow().cloned();
                    commit_volumetric_cloud = next.clone();
                    commit_volumetric_cloud_shadow = next_shadow.clone();
                    r5.volumetric_cloud = next;
                    r5.sky_cloud_coupling_enabled = retained.active_sky_cloud_coupling_enabled();
                    r5.volumetric_cloud_shadow = next_shadow;
                    r5.volumetric_cloud_revision = volumetric_cloud_revision;
                    cursor.last_volumetric_cloud_revision = Some(volumetric_cloud_revision);
                }
                if compute_vfx_changed {
                    let next = retained.active_compute_vfx().cloned();
                    commit_compute_vfx = next.clone();
                    r5.compute_vfx = next;
                    r5.compute_vfx_revision = compute_vfx_revision;
                    cursor.last_compute_vfx_revision = Some(compute_vfx_revision);
                }
                (
                    r5.effective_fog_mode(),
                    r5.hiz_mdi_enabled,
                    r5.sky_cloud_coupling_enabled,
                )
            } else {
                let r5 = lock_r5_state(&self.r5_state);
                (
                    r5.effective_fog_mode(),
                    r5.hiz_mdi_enabled,
                    r5.sky_cloud_coupling_enabled,
                )
            };

        let r7_revision = retained.r7_revision();
        let r7_changed = cursor.last_r7_revision != Some(r7_revision)
            && (r7_revision > 0 || cursor.last_r7_revision.is_some());
        let commit_r7 = if r7_changed {
            let next = retained.r7_render_state();
            self.controller
                .set_pbr_execution_backend(next.execution_backend);
            self.controller
                .set_pipeline_cache_path(next.pipeline_cache_path.clone());
            let mut r7 = lock_r7_state(&self.r7_state);
            *r7 = next.clone();
            cursor.last_r7_revision = Some(r7_revision);
            next
        } else {
            lock_r7_state(&self.r7_state).clone()
        };
        let r8_revision = retained.r8_revision();
        let r8_changed = cursor.last_r8_revision != Some(r8_revision)
            && (r8_revision > 0 || cursor.last_r8_revision.is_some());
        let commit_r8 = if r8_changed {
            let next = retained.r8_render_state();
            let mut r8 = lock_r8_state(&self.r8_state);
            *r8 = next.clone();
            cursor.last_r8_revision = Some(r8_revision);
            next
        } else {
            lock_r8_state(&self.r8_state).clone()
        };
        drop(cursor);

        self.controller.set_camera(Some(camera));
        self.controller.set_lighting(lighting);

        let strategy_name = self.active_strategy_name();
        let output_color_contract = self.output_color_contract();
        let commit = ViewportFrameCommit {
            viewport_id: self.viewport_id(),
            strategy_name: &strategy_name,
            output_color_contract,
            instances_revision: instances_rev,
            instances_changed,
            instances: &instances_snapshot,
            skin_revision,
            skin_changed,
            skin_matrices: skin_slice,
            lighting_revision,
            lighting_changed,
            primary_csm: commit_primary_csm,
            point_lights: &commit_point_lights,
            spot_lights: &commit_spot_lights,
            sky_revision,
            sky_changed,
            sky_atmosphere: commit_sky.as_ref(),
            bloom_revision,
            bloom_changed,
            bloom_tonemap: commit_bloom.as_ref(),
            gtao_revision,
            gtao_changed,
            gtao: commit_gtao.as_ref(),
            height_fog_revision,
            height_fog_changed,
            height_fog: commit_height_fog.as_ref(),
            anti_aliasing_revision,
            anti_aliasing_changed,
            anti_aliasing: commit_anti_aliasing.as_ref(),
            taa_revision,
            taa_changed,
            taa: commit_taa.as_ref(),
            hiz_revision,
            hiz_changed,
            hiz: commit_hiz.as_ref(),
            ssr_revision,
            ssr_changed,
            ssr: commit_ssr.as_ref(),
            sh9_revision,
            sh9_changed,
            sh9_volumes: &commit_sh9_volumes,
            scene_snapshot_revision,
            scene_snapshot_changed,
            scene_snapshot: commit_scene_snapshot.as_ref(),
            sky_ibl_params: commit_sky_ibl_params,
            hiz_cull_revision,
            hiz_cull_changed,
            hiz_cull: commit_hiz_cull.as_ref(),
            hiz_mdi_enabled: commit_hiz_mdi_enabled,
            decal_cluster_revision,
            decal_cluster_changed,
            decal_cluster: commit_decal_cluster.as_ref(),
            ddgi_revision,
            ddgi_changed,
            ddgi: commit_ddgi.as_ref(),
            ddgi_relocation: commit_ddgi_relocation.as_ref(),
            ssgi_revision,
            ssgi_changed,
            ssgi: commit_ssgi.as_ref(),
            volumetric_fog_revision,
            volumetric_fog_changed,
            volumetric_fog: commit_volumetric_fog.as_ref(),
            volumetric_cloud_revision,
            volumetric_cloud_changed,
            volumetric_cloud: commit_volumetric_cloud.as_ref(),
            sky_cloud_coupling_enabled: commit_sky_cloud_coupling_enabled,
            volumetric_cloud_shadow: commit_volumetric_cloud_shadow.as_ref(),
            compute_vfx_revision,
            compute_vfx_changed,
            compute_vfx: commit_compute_vfx.as_ref(),
            effective_fog_mode: commit_effective_fog_mode,
            r7_revision,
            r7_changed,
            execution_backend: commit_r7.execution_backend,
            main_pbr_mdi: commit_r7.main_pbr_mdi.as_ref(),
            pass_queue_hints: &commit_r7.pass_queue_hints,
            async_compute_enabled: commit_r7.async_compute_enabled,
            pipeline_cache_path: commit_r7.pipeline_cache_path.as_ref(),
            r8_revision,
            r8_changed,
            geometry_path: commit_r8.geometry_path,
            shadow_path: commit_r8.shadow_path,
            visibility_buffer: commit_r8.visibility_buffer.as_ref(),
            vsm: commit_r8.vsm.as_ref(),
            camera_layer_mask_revision,
            camera_layer_mask_changed,
            camera_layer_mask: commit_camera_layer_mask,
            camera: Some(camera),
            lighting,
        };
        renderer.submit_viewport_frame(&commit);

        ViewportSyncReport {
            viewport_id: self.viewport_id(),
            strategy_name,
            output_color_contract,
            instances_pushed: instances_changed,
            skin_pushed: skin_changed,
            lighting_pushed: lighting_changed,
            sky_pushed: sky_changed,
            bloom_pushed: bloom_changed,
            gtao_pushed: gtao_changed,
            height_fog_pushed: height_fog_changed,
            anti_aliasing_pushed: anti_aliasing_changed,
            taa_pushed: taa_changed,
            hiz_pushed: hiz_changed,
            ssr_pushed: ssr_changed,
            sh9_pushed: sh9_changed,
            scene_snapshot_pushed: scene_snapshot_changed,
            hiz_cull_pushed: hiz_cull_changed,
            decal_cluster_pushed: decal_cluster_changed,
            ddgi_pushed: ddgi_changed,
            ssgi_pushed: ssgi_changed,
            volumetric_fog_pushed: volumetric_fog_changed,
            volumetric_cloud_pushed: volumetric_cloud_changed,
            compute_vfx_pushed: compute_vfx_changed,
            r7_pushed: r7_changed,
            r8_pushed: r8_changed,
            camera_layer_mask_pushed: camera_layer_mask_changed,
            pushed_instance_count: instances_snapshot.len(),
            pushed_skin_matrix_count: if skin_changed { skin_slice.len() } else { 0 },
            pushed_point_light_count: commit_point_lights.len(),
            pushed_spot_light_count: commit_spot_lights.len(),
            pushed_sh9_volume_count: commit_sh9_volumes.len(),
        }
    }

    pub fn sync_r1_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let lighting_rev = retained.lighting_revision();
        let sky_rev = retained.sky_revision();
        let bloom_rev = retained.bloom_revision();

        let lighting_changed = cursor.last_lighting_revision != Some(lighting_rev)
            && (lighting_rev > 0 || cursor.last_lighting_revision.is_some());
        let sky_changed = cursor.last_sky_revision != Some(sky_rev)
            && (sky_rev > 0 || cursor.last_sky_revision.is_some());
        let bloom_changed = cursor.last_bloom_revision != Some(bloom_rev)
            && (bloom_rev > 0 || cursor.last_bloom_revision.is_some());

        if !lighting_changed && !sky_changed && !bloom_changed {
            return false;
        }

        let mut r1 = lock_r1_state(&self.r1_state);
        if lighting_changed {
            let full = retained.r1_render_state();
            r1.directional_lights = full.directional_lights;
            r1.primary_csm = full.primary_csm;
            r1.point_lights = full.point_lights;
            r1.spot_lights = full.spot_lights;
            r1.lighting_revision = lighting_rev;
            cursor.last_lighting_revision = Some(lighting_rev);
            self.controller
                .set_shadows_enabled(r1.primary_csm.is_some());
        }
        if sky_changed {
            r1.sky_atmosphere = retained.active_sky_atmosphere().cloned();
            r1.sky_revision = sky_rev;
            cursor.last_sky_revision = Some(sky_rev);
        }
        if bloom_changed {
            r1.bloom_tonemap = retained.active_bloom_tonemap().cloned();
            r1.bloom_revision = bloom_rev;
            cursor.last_bloom_revision = Some(bloom_rev);
        }
        if lighting_changed || bloom_changed {
            self.controller
                .set_lighting(r1.derive_lighting_config(LightingConfig::default()));
        }
        true
    }

    #[must_use]
    pub fn r1_state(&self) -> RetainedR1RenderState {
        lock_r1_state(&self.r1_state).clone()
    }

    pub fn clear_r1_state(&self) {
        let mut r1 = lock_r1_state(&self.r1_state);
        *r1 = RetainedR1RenderState::default();
    }

    pub fn sync_r2_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let gtao_rev = retained.gtao_revision();
        let height_fog_rev = retained.height_fog_revision();
        let anti_aliasing_rev = retained.anti_aliasing_revision();
        let camera_layer_mask_rev = retained.camera_layer_mask_revision();

        let gtao_changed = cursor.last_gtao_revision != Some(gtao_rev)
            && (gtao_rev > 0 || cursor.last_gtao_revision.is_some());
        let height_fog_changed = cursor.last_height_fog_revision != Some(height_fog_rev)
            && (height_fog_rev > 0 || cursor.last_height_fog_revision.is_some());
        let anti_aliasing_changed = cursor.last_anti_aliasing_revision != Some(anti_aliasing_rev)
            && (anti_aliasing_rev > 0 || cursor.last_anti_aliasing_revision.is_some());
        let camera_layer_mask_changed = cursor.last_camera_layer_mask_revision
            != Some(camera_layer_mask_rev)
            && (camera_layer_mask_rev > 0 || cursor.last_camera_layer_mask_revision.is_some());

        if !gtao_changed
            && !height_fog_changed
            && !anti_aliasing_changed
            && !camera_layer_mask_changed
        {
            return false;
        }

        let mut r2 = lock_r2_state(&self.r2_state);
        if gtao_changed {
            r2.gtao = retained.active_gtao().copied();
            r2.gtao_revision = gtao_rev;
            cursor.last_gtao_revision = Some(gtao_rev);
        }
        if height_fog_changed {
            r2.height_fog = retained.active_height_fog().copied();
            r2.height_fog_revision = height_fog_rev;
            cursor.last_height_fog_revision = Some(height_fog_rev);
        }
        if anti_aliasing_changed {
            r2.anti_aliasing = retained.active_anti_aliasing().copied();
            r2.anti_aliasing_revision = anti_aliasing_rev;
            cursor.last_anti_aliasing_revision = Some(anti_aliasing_rev);
        }
        if camera_layer_mask_changed {
            r2.camera_layer_mask = retained.camera_layer_mask();
            r2.camera_layer_mask_revision = camera_layer_mask_rev;
            cursor.last_camera_layer_mask_revision = Some(camera_layer_mask_rev);
        }
        true
    }

    #[must_use]
    pub fn r2_state(&self) -> RetainedR2RenderState {
        *lock_r2_state(&self.r2_state)
    }

    #[must_use]
    pub fn camera_layer_mask(&self) -> RenderLayerMask {
        lock_r2_state(&self.r2_state).camera_layer_mask
    }

    pub fn clear_r2_state(&self) {
        let mut r2 = lock_r2_state(&self.r2_state);
        *r2 = RetainedR2RenderState::default();
    }

    pub fn sync_r4_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let taa_rev = retained.taa_revision();
        let hiz_rev = retained.hiz_revision();
        let ssr_rev = retained.ssr_revision();
        let sh9_rev = retained.sh9_revision();
        let scene_snapshot_rev = retained.scene_snapshot_revision();
        let sky_rev = retained.sky_revision();

        let taa_changed = cursor.last_taa_revision != Some(taa_rev)
            && (taa_rev > 0 || cursor.last_taa_revision.is_some());
        let hiz_changed = cursor.last_hiz_revision != Some(hiz_rev)
            && (hiz_rev > 0 || cursor.last_hiz_revision.is_some());
        let ssr_changed = cursor.last_ssr_revision != Some(ssr_rev)
            && (ssr_rev > 0 || cursor.last_ssr_revision.is_some());
        let sh9_changed = cursor.last_sh9_revision != Some(sh9_rev)
            && (sh9_rev > 0 || cursor.last_sh9_revision.is_some());
        let scene_snapshot_changed = cursor.last_scene_snapshot_revision
            != Some(scene_snapshot_rev)
            && (scene_snapshot_rev > 0 || cursor.last_scene_snapshot_revision.is_some());

        let mut r4 = lock_r4_state(&self.r4_state);
        let sky_ibl_changed =
            r4.sky_revision != sky_rev && (sky_rev > 0 || r4.sky_ibl_params.is_some());

        if !taa_changed
            && !hiz_changed
            && !ssr_changed
            && !sh9_changed
            && !scene_snapshot_changed
            && !sky_ibl_changed
        {
            return false;
        }

        if taa_changed {
            r4.taa = retained.active_taa().cloned();
            r4.taa_revision = taa_rev;
            cursor.last_taa_revision = Some(taa_rev);
        }
        if hiz_changed {
            r4.hiz = retained.active_hiz().cloned();
            r4.hiz_revision = hiz_rev;
            cursor.last_hiz_revision = Some(hiz_rev);
        }
        if ssr_changed {
            r4.ssr = retained.active_ssr().cloned();
            r4.ssr_revision = ssr_rev;
            cursor.last_ssr_revision = Some(ssr_rev);
        }
        if sh9_changed {
            r4.sh9_volumes = retained.active_sh9_volumes();
            r4.sh9_revision = sh9_rev;
            cursor.last_sh9_revision = Some(sh9_rev);
        }
        if scene_snapshot_changed {
            r4.scene_snapshot = retained.active_scene_snapshot().cloned();
            r4.scene_snapshot_revision = scene_snapshot_rev;
            cursor.last_scene_snapshot_revision = Some(scene_snapshot_rev);
        }
        if sky_ibl_changed {
            r4.sky_ibl_params = retained.active_sky_ibl_params();
            r4.sky_revision = sky_rev;
        }
        true
    }

    #[must_use]
    pub fn r4_state(&self) -> RetainedR4RenderState {
        lock_r4_state(&self.r4_state).clone()
    }

    pub fn clear_r4_state(&self) {
        let mut r4 = lock_r4_state(&self.r4_state);
        *r4 = RetainedR4RenderState::default();
    }

    pub fn sync_r5_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let hiz_cull_rev = retained.hiz_cull_revision();
        let decal_cluster_rev = retained.decal_cluster_revision();
        let ddgi_rev = retained.ddgi_revision();
        let ssgi_rev = retained.ssgi_revision();
        let volumetric_fog_rev = retained.volumetric_fog_revision();
        let volumetric_cloud_rev = retained.volumetric_cloud_revision();
        let compute_vfx_rev = retained.compute_vfx_revision();

        let hiz_cull_changed = cursor.last_hiz_cull_revision != Some(hiz_cull_rev)
            && (hiz_cull_rev > 0 || cursor.last_hiz_cull_revision.is_some());
        let decal_cluster_changed = cursor.last_decal_cluster_revision != Some(decal_cluster_rev)
            && (decal_cluster_rev > 0 || cursor.last_decal_cluster_revision.is_some());
        let ddgi_changed = cursor.last_ddgi_revision != Some(ddgi_rev)
            && (ddgi_rev > 0 || cursor.last_ddgi_revision.is_some());
        let ssgi_changed = cursor.last_ssgi_revision != Some(ssgi_rev)
            && (ssgi_rev > 0 || cursor.last_ssgi_revision.is_some());
        let volumetric_fog_changed = cursor.last_volumetric_fog_revision
            != Some(volumetric_fog_rev)
            && (volumetric_fog_rev > 0 || cursor.last_volumetric_fog_revision.is_some());
        let volumetric_cloud_changed = cursor.last_volumetric_cloud_revision
            != Some(volumetric_cloud_rev)
            && (volumetric_cloud_rev > 0 || cursor.last_volumetric_cloud_revision.is_some());
        let compute_vfx_changed = cursor.last_compute_vfx_revision != Some(compute_vfx_rev)
            && (compute_vfx_rev > 0 || cursor.last_compute_vfx_revision.is_some());

        let r5_changed = hiz_cull_changed
            || decal_cluster_changed
            || ddgi_changed
            || ssgi_changed
            || volumetric_fog_changed
            || volumetric_cloud_changed
            || compute_vfx_changed;
        if !r5_changed {
            drop(cursor);
            return self.sync_r7_from_retained(retained);
        }

        let mut r5 = lock_r5_state(&self.r5_state);
        if hiz_cull_changed {
            r5.hiz_cull = retained.active_hiz_cull().cloned();
            r5.hiz_mdi_enabled = retained.active_hiz_mdi_enabled();
            r5.hiz_cull_revision = hiz_cull_rev;
            cursor.last_hiz_cull_revision = Some(hiz_cull_rev);
        }
        if decal_cluster_changed {
            r5.decal_cluster = retained.active_decal_cluster().cloned();
            r5.decal_cluster_revision = decal_cluster_rev;
            cursor.last_decal_cluster_revision = Some(decal_cluster_rev);
        }
        if ddgi_changed {
            r5.ddgi = retained.active_ddgi().cloned();
            r5.ddgi_relocation = retained.active_ddgi_relocation().copied();
            r5.ddgi_revision = ddgi_rev;
            cursor.last_ddgi_revision = Some(ddgi_rev);
        }
        if ssgi_changed {
            r5.ssgi = retained.active_ssgi().cloned();
            r5.ssgi_revision = ssgi_rev;
            cursor.last_ssgi_revision = Some(ssgi_rev);
        }
        if volumetric_fog_changed {
            r5.volumetric_fog = retained.active_volumetric_fog().cloned();
            r5.volumetric_fog_revision = volumetric_fog_rev;
            cursor.last_volumetric_fog_revision = Some(volumetric_fog_rev);
        }
        if volumetric_cloud_changed {
            r5.volumetric_cloud = retained.active_volumetric_cloud().cloned();
            r5.sky_cloud_coupling_enabled = retained.active_sky_cloud_coupling_enabled();
            r5.volumetric_cloud_shadow = retained.active_volumetric_cloud_shadow().cloned();
            r5.volumetric_cloud_revision = volumetric_cloud_rev;
            cursor.last_volumetric_cloud_revision = Some(volumetric_cloud_rev);
        }
        if compute_vfx_changed {
            r5.compute_vfx = retained.active_compute_vfx().cloned();
            r5.compute_vfx_revision = compute_vfx_rev;
            cursor.last_compute_vfx_revision = Some(compute_vfx_rev);
        }
        drop(r5);
        drop(cursor);
        let _ = self.sync_r7_from_retained(retained);
        true
    }

    #[must_use]
    pub fn r5_state(&self) -> RetainedR5RenderState {
        lock_r5_state(&self.r5_state).clone()
    }

    #[must_use]
    pub fn r5_assembly_config(&self) -> R5AssemblyConfig {
        lock_r5_state(&self.r5_state).to_r5_assembly_config()
    }

    pub fn clear_r5_state(&self) {
        let mut r5 = lock_r5_state(&self.r5_state);
        *r5 = RetainedR5RenderState::default();
        drop(r5);
        self.clear_r7_state();
    }

    pub fn sync_r7_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let r7_rev = retained.r7_revision();
        let r7_changed = cursor.last_r7_revision != Some(r7_rev)
            && (r7_rev > 0 || cursor.last_r7_revision.is_some());
        if !r7_changed {
            return false;
        }
        let next_r7 = retained.r7_render_state();
        self.controller
            .set_pbr_execution_backend(next_r7.execution_backend);
        self.controller
            .set_pipeline_cache_path(next_r7.pipeline_cache_path.clone());
        let mut r7 = lock_r7_state(&self.r7_state);
        *r7 = next_r7;
        cursor.last_r7_revision = Some(r7_rev);
        true
    }

    #[must_use]
    pub fn r7_state(&self) -> RetainedR7RenderState {
        lock_r7_state(&self.r7_state).clone()
    }

    pub fn clear_r7_state(&self) {
        self.controller
            .set_pbr_execution_backend(PbrExecutionBackend::RenderGraphUnified);
        self.controller.set_pipeline_cache_path(None);
        let mut r7 = lock_r7_state(&self.r7_state);
        r7.reset_for_pie();
    }

    pub fn sync_r8_from_retained(&self, retained: &RetainedRenderWorld) -> bool {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        let r8_rev = retained.r8_revision();
        let r8_changed = cursor.last_r8_revision != Some(r8_rev)
            && (r8_rev > 0 || cursor.last_r8_revision.is_some());
        if !r8_changed {
            return false;
        }
        let mut r8 = lock_r8_state(&self.r8_state);
        *r8 = retained.r8_render_state();
        cursor.last_r8_revision = Some(r8_rev);
        true
    }

    #[must_use]
    pub fn r8_state(&self) -> RetainedR8RenderState {
        lock_r8_state(&self.r8_state).clone()
    }

    pub fn clear_r8_state(&self) {
        let mut r8 = lock_r8_state(&self.r8_state);
        r8.reset_for_pie();
    }

    pub fn reset_for_pie(&self) {
        self.reset_incremental_cursor();
        self.clear_r1_state();
        self.clear_r2_state();
        self.clear_r4_state();
        self.clear_r5_state();
        self.clear_r7_state();
        self.clear_r8_state();
    }

    pub fn reset_incremental_cursor(&self) {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        *cursor = ViewportIncrementalCursor::default();
    }

    pub fn set_pool_mesh(&self, mesh_id: MeshId, mesh: MeshData) {
        self.controller.set_pool_mesh(mesh_id, mesh);
    }

    pub fn remove_pool_mesh(&self, mesh_id: MeshId) -> bool {
        self.controller.remove_pool_mesh(mesh_id)
    }

    pub fn clear_pool_meshes(&self) {
        self.controller.clear_pool_meshes();
    }

    pub fn upload_texture(&self, texture_id: u32, texture: TextureRgba8) {
        self.controller.upload_texture(texture_id, texture);
    }

    pub fn set_material_bytes(&self, handle: MaterialHandle, bytes: Vec<u8>) {
        self.controller.set_material_bytes(handle, bytes);
    }

    pub fn remove_material(&self, handle: MaterialHandle) -> bool {
        self.controller.remove_material(handle)
    }

    pub fn clear_materials(&self) {
        self.controller.clear_materials();
    }

    pub fn set_instances(&self, instances: Vec<SceneInstance>) {
        self.controller.set_instances(instances);
    }

    pub fn clear_instances(&self) {
        self.controller.clear_instances();
    }

    pub fn set_skin_matrices(&self, matrices: Vec<Mat3x4>) {
        self.controller.set_skin_matrices(matrices);
    }

    pub fn clear_skin_matrices(&self) {
        self.controller.clear_skin_matrices();
    }

    pub fn set_camera(&self, camera: Option<CameraState>) {
        self.controller.set_camera(camera);
    }

    pub fn set_lighting(&self, lighting: LightingConfig) {
        self.controller.set_lighting(lighting);
    }

    pub fn set_ground_grid(&self, visible: bool, up_axis: UpAxis, elevation: f32) {
        self.controller.set_ground_grid(visible, up_axis, elevation);
    }

    pub fn set_aabb_bounds(&self, visible: bool) {
        self.controller.set_aabb_bounds(visible);
    }

    #[must_use]
    pub fn diagnostics(&self) -> HostDiagnosticsSnapshot {
        self.controller.diagnostics()
    }

    #[must_use]
    pub fn render_diagnostics(&self) -> RenderDiagnosticsSnapshot {
        self.controller.render_diagnostics()
    }

    #[must_use]
    pub fn deterministic_render_diagnostics(&self) -> RenderDiagnosticsSnapshot {
        self.controller.render_diagnostics().without_timings()
    }

    #[must_use]
    pub fn list_inspectable_passes(&self) -> Vec<InspectablePassEntry> {
        self.controller.list_inspectable_passes()
    }

    pub fn set_pass_inspection(&self, target: Option<PassInspectionTarget>) -> RenderResult<()> {
        self.controller.set_pass_inspection(target)
    }

    #[must_use]
    pub fn active_pass_inspection(&self) -> Option<PassInspectionTarget> {
        self.controller.active_pass_inspection()
    }

    pub fn capture_pass_snapshot(&self, target: PassCaptureTarget) -> RenderResult<u64> {
        self.controller.capture_pass_snapshot(target)
    }

    #[must_use]
    pub fn poll_captured_snapshots(&self) -> Vec<PassCaptureSnapshot> {
        self.controller.poll_captured_snapshots()
    }

    #[must_use]
    pub fn last_captured_snapshot(&self) -> Option<PassCaptureSnapshot> {
        self.controller.last_captured_snapshot()
    }

    #[must_use]
    pub fn pending_capture_count(&self) -> usize {
        self.controller.pending_capture_count()
    }

    pub fn set_debug_layer_visibility_mask(&self, mask: RenderLayerMask) {
        self.controller.set_debug_layer_visibility_mask(mask);
    }

    #[must_use]
    pub fn debug_layer_visibility_mask(&self) -> RenderLayerMask {
        self.controller.debug_layer_visibility_mask()
    }

    pub fn attach_shader_hot_reloader(&self, reloader: ShaderHotReloader) {
        self.controller.attach_shader_hot_reloader(reloader);
    }

    pub fn detach_shader_hot_reloader(&self) {
        self.controller.detach_shader_hot_reloader();
    }

    pub fn register_watched_shader(
        &self,
        spec: ShaderWatchSpec,
    ) -> Result<u64, ShaderToolchainError> {
        self.controller.register_watched_shader(spec)
    }

    pub fn register_watched_shader_with_initial(
        &self,
        spec: ShaderWatchSpec,
        initial_module: ShaderModuleDesc,
    ) -> Result<(), ShaderToolchainError> {
        self.controller
            .register_watched_shader_with_initial(spec, initial_module)
    }

    pub fn notify_shader_paths_changed(&self, changed_paths: &[PathBuf]) -> Vec<String> {
        self.controller.notify_shader_paths_changed(changed_paths)
    }

    pub fn poll_shader_hot_reload(&self) -> Vec<ShaderReloadEvent> {
        self.controller.poll_shader_hot_reload()
    }

    #[must_use]
    pub fn shader_reload_status(&self) -> ShaderHotReloadStatus {
        self.controller.shader_reload_status()
    }
}

#[cfg(test)]
mod r3_passthrough_tests {
    use std::path::PathBuf;

    use unbound_3d_core::RenderLayerMask;
    use unbound_3d_host::{
        PassCaptureTarget, PassChannelRemap, PassInspectionTarget, ShaderHotReloader,
        ShaderModuleDesc, ShaderReloadPolicy, ShaderStage, ShaderWatchSpec, SlangOptimizationLevel,
        SlangcToolchain,
    };
    use unbound_3d_render::ShaderReflectionDesc;

    use super::{ViewportBridge, ViewportBridgeConfig};

    #[test]
    fn bridge_forwards_pass_inspection_layer_mask_and_shader_hot_reload_to_host() {
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 216,
            ..ViewportBridgeConfig::default()
        });

        let entries = bridge.list_inspectable_passes();
        assert!(!entries.is_empty());
        assert!(bridge.active_pass_inspection().is_none());

        let target = PassInspectionTarget::primary_output(
            entries[0].pass_name.clone(),
            PassChannelRemap::Rgb,
        );
        bridge
            .set_pass_inspection(Some(target.clone()))
            .expect("valid pass inspection target");
        assert_eq!(bridge.active_pass_inspection(), Some(target));

        let capture_id = bridge
            .capture_pass_snapshot(PassCaptureTarget::primary_output(
                entries[0].pass_name.clone(),
            ))
            .expect("valid pass capture target");
        assert!(capture_id >= 1);

        bridge
            .set_pass_inspection(None)
            .expect("clear pass inspection");
        assert!(bridge.active_pass_inspection().is_none());

        assert_eq!(bridge.debug_layer_visibility_mask(), RenderLayerMask::ALL);
        let custom_mask = RenderLayerMask::layer(0) | RenderLayerMask::layer(2);
        bridge.set_debug_layer_visibility_mask(custom_mask);
        assert_eq!(bridge.debug_layer_visibility_mask(), custom_mask);

        let reloader = ShaderHotReloader::new(SlangcToolchain::new(PathBuf::from("slangc"), None));
        bridge.attach_shader_hot_reloader(reloader);

        let shader_path = std::env::temp_dir().join(format!(
            "unbound_engine_r3_toon_body_{}.slang",
            std::process::id()
        ));
        std::fs::write(&shader_path, "// r3 lookdev hot-reload test stub\n")
            .expect("write temp slang shader stub");
        let spec = ShaderWatchSpec {
            id: String::from("r3_toon_body_fs"),
            source_path: shader_path.clone(),
            stage: ShaderStage::Fragment,
            entry_point: String::from("fs_main"),
            policy: ShaderReloadPolicy {
                include_dirs: Vec::new(),
                defines: Vec::new(),
                optimization: SlangOptimizationLevel::Default,
                validate_spirv: false,
            },
        };
        let initial_module = ShaderModuleDesc {
            stage: ShaderStage::Fragment,
            entry_point: String::from("fs_main"),
            spirv_words: vec![0x0723_0203, 0x0001_0300, 0, 1, 0],
            source_label: String::from("r3_toon_body.slang"),
            reflection: ShaderReflectionDesc::default(),
        };
        bridge
            .register_watched_shader_with_initial(spec, initial_module)
            .expect("register watched shader with initial spirv");
        assert_eq!(bridge.shader_reload_status().watched_count, 1);

        let queued = bridge.notify_shader_paths_changed(std::slice::from_ref(&shader_path));
        assert_eq!(queued, vec![String::from("r3_toon_body_fs")]);

        let _events = bridge.poll_shader_hot_reload();
        bridge.detach_shader_hot_reloader();
        assert_eq!(bridge.shader_reload_status().watched_count, 0);
        let _ = std::fs::remove_file(&shader_path);
    }
}
