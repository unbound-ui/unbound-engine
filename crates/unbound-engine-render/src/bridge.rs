//! `unbound-3d-host` 离屏视口桥接配置、按视口 `RenderStrategy` 挂载与多视口共享资产池封装。
//!
//! 兼容单网格路径（[`ViewportBridge::sync_frame`] / [`ViewportBridge::sync_renderer`]），
//! 并完整透传 `unbound-3d` 多物体网格池、Instancing、GPU 蒙皮矩阵池、通用材质 SSBO、
//! 跨视口共享 [`SharedHostAssetPool`]、按视口独立 [`RenderStrategy`] 热切换与增量提交契约。

use std::sync::{Arc, Mutex};

use unbound_3d_core::{
    AntiAliasingConfig, CameraState, GtaoConfig, HeightFogConfig, LightingConfig, Mat3x4,
    MaterialHandle, MeshData, PointLightDesc, RenderLayerMask, RenderQualityTier, SpotLightDesc,
    UpAxis,
};
use unbound_3d_host::{
    HostDiagnosticsSnapshot, HostSceneSnapshot, SharedAssetDiagnostics, SharedHostAssetPool,
    Unbound3DViewportPass, Viewport3DHostController,
};
use unbound_3d_pipelines::passes::{BloomTonemapConfig, CsmShadowConfig, SkyAtmosphereConfig};
use unbound_3d_render::{
    MeshId, OutputColorContract, RenderDiagnosticsSnapshot, RenderResult, RenderStrategy,
    SceneInstance, StrategyFrameInput, StrategyFramePlan, TextureRgba8,
};
use unbound_gpu::ViewportId;

use crate::{
    RetainedR1RenderState, RetainedR2RenderState, RetainedRenderWorld, SceneRenderer,
    SkinMatrixPalette,
};

/// 将动态分发 `Box<dyn RenderStrategy>` 适配为满足 `RenderStrategy` 约束的薄包装类型。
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

/// 每个视口独立维护的保留式增量同步游标，避免多视口共享同一 [`RetainedRenderWorld`] 时互相吞掉变更。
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
    last_camera_layer_mask_revision: Option<u64>,
}

/// 单视口增量同步提交包（传递给 [`SceneRenderer::submit_viewport_frame`] 供记录型测试与自定义桥接观测）。
#[derive(Debug, Clone)]
pub struct ViewportFrameCommit<'a> {
    /// 目标视口 ID。
    pub viewport_id: ViewportId,
    /// 当前视口生效的 [`RenderStrategy`] 名称（默认 `default_pbr`）。
    pub strategy_name: &'a str,
    /// 当前视口生效策略声明的出口色彩空间契约（恒对齐 `SrgbEncodedUnorm8`）。
    pub output_color_contract: OutputColorContract,
    /// 本次观测到的 [`RetainedRenderWorld`] 实例修订号。
    pub instances_revision: u64,
    /// 相对本视口上次提交，实例列表是否发生变化并已推送。
    pub instances_changed: bool,
    /// 当 `instances_changed == true` 时承载本帧可见实例快照，否则为空切片。
    pub instances: &'a [SceneInstance],
    /// 本次观测到的 [`SkinMatrixPalette`] 修订号。
    pub skin_revision: u64,
    /// 相对本视口上次提交，骨骼矩阵池是否发生变化并已推送。
    pub skin_changed: bool,
    /// 当 `skin_changed == true` 时承载本帧骨骼矩阵池切片，否则为空切片。
    pub skin_matrices: &'a [Mat3x4],
    /// 本次观测到的 R1 光照与 CSM 修订号。
    pub lighting_revision: u64,
    /// 相对本视口上次提交，R1 方向光/CSM/点光/聚光是否发生变化并已增量同步。
    pub lighting_changed: bool,
    /// 当 `lighting_changed == true` 时承载主阴影方向光的上游 [`CsmShadowConfig`]。
    pub primary_csm: Option<CsmShadowConfig>,
    /// 当 `lighting_changed == true` 时承载本帧同步的点光源切片，否则为空切片。
    pub point_lights: &'a [PointLightDesc],
    /// 当 `lighting_changed == true` 时承载本帧同步的聚光灯切片，否则为空切片。
    pub spot_lights: &'a [SpotLightDesc],
    /// 本次观测到的 R1 程序化天空盒修订号。
    pub sky_revision: u64,
    /// 相对本视口上次提交，R1 程序化天空盒配置是否发生变化。
    pub sky_changed: bool,
    /// 当 `sky_changed == true` 时承载生效的上游 [`SkyAtmosphereConfig`]。
    pub sky_atmosphere: Option<&'a SkyAtmosphereConfig>,
    /// 本次观测到的 R1 Bloom/Tonemap 后处理修订号。
    pub bloom_revision: u64,
    /// 相对本视口上次提交，R1 Bloom/Tonemap 配置是否发生变化。
    pub bloom_changed: bool,
    /// 当 `bloom_changed == true` 时承载生效的上游 [`BloomTonemapConfig`]。
    pub bloom_tonemap: Option<&'a BloomTonemapConfig>,
    /// 本次观测到的 R2 GTAO 配置修订号。
    pub gtao_revision: u64,
    /// 相对本视口上次提交，R2 GTAO 配置是否发生变化。
    pub gtao_changed: bool,
    /// 当 `gtao_changed == true` 时承载生效的上游 [`GtaoConfig`]。
    pub gtao: Option<&'a GtaoConfig>,
    /// 本次观测到的 R2 高度雾配置修订号。
    pub height_fog_revision: u64,
    /// 相对本视口上次提交，R2 高度雾配置是否发生变化。
    pub height_fog_changed: bool,
    /// 当 `height_fog_changed == true` 时承载生效的上游 [`HeightFogConfig`]。
    pub height_fog: Option<&'a HeightFogConfig>,
    /// 本次观测到的 R2 抗锯齿配置修订号。
    pub anti_aliasing_revision: u64,
    /// 相对本视口上次提交，R2 抗锯齿配置是否发生变化。
    pub anti_aliasing_changed: bool,
    /// 当 `anti_aliasing_changed == true` 时承载生效的上游 [`AntiAliasingConfig`]。
    pub anti_aliasing: Option<&'a AntiAliasingConfig>,
    /// 本次观测到的主相机 64 位 [`RenderLayerMask`] 修订号。
    pub camera_layer_mask_revision: u64,
    /// 相对本视口上次提交，主相机 64 位 [`RenderLayerMask`] 是否发生变化。
    pub camera_layer_mask_changed: bool,
    /// 当前主相机 64 位 [`RenderLayerMask`]。
    pub camera_layer_mask: RenderLayerMask,
    /// 本帧同步的视口相机快照。
    pub camera: Option<CameraState>,
    /// 本帧同步的光照与曝光配置。
    pub lighting: LightingConfig,
}

/// 单视口增量同步执行摘要（纯 CPU 无头可观测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportSyncReport {
    /// 目标视口 ID。
    pub viewport_id: ViewportId,
    /// 当前视口生效的 [`RenderStrategy`] 名称。
    pub strategy_name: String,
    /// 当前视口生效策略声明的出口色彩空间契约。
    pub output_color_contract: OutputColorContract,
    /// 本帧是否向宿主推送了增量实例快照。
    pub instances_pushed: bool,
    /// 本帧是否向宿主推送了增量骨骼矩阵池。
    pub skin_pushed: bool,
    /// 本帧是否增量同步了 R1 光照（方向光 CSM、点光与聚光）。
    pub lighting_pushed: bool,
    /// 本帧是否增量同步了 R1 程序化天空盒配置。
    pub sky_pushed: bool,
    /// 本帧是否增量同步了 R1 Bloom/Tonemap 后处理配置。
    pub bloom_pushed: bool,
    /// 本帧是否增量同步了 R2 GTAO 环境光遮蔽配置。
    pub gtao_pushed: bool,
    /// 本帧是否增量同步了 R2 指数高度雾配置。
    pub height_fog_pushed: bool,
    /// 本帧是否增量同步了 R2 屏幕空间抗锯齿配置。
    pub anti_aliasing_pushed: bool,
    /// 本帧是否增量同步了主相机 64 位 [`RenderLayerMask`]。
    pub camera_layer_mask_pushed: bool,
    /// 本帧推送的可见实例数量（未推送时为 `0`）。
    pub pushed_instance_count: usize,
    /// 本帧推送的骨骼矩阵数量（未推送时为 `0`）。
    pub pushed_skin_matrix_count: usize,
    /// 本帧增量推送的点光源数量（未推送时为 `0`）。
    pub pushed_point_light_count: usize,
    /// 本帧增量推送的聚光灯数量（未推送时为 `0`）。
    pub pushed_spot_light_count: usize,
}

/// 接入 `unbound-3d-host` 离屏视口的桥接配置骨架。
#[derive(Debug, Clone, PartialEq)]
pub struct ViewportBridgeConfig {
    /// 与 `unbound-ui` 视口节点绑定的唯一 ID。
    pub viewport_id: u64,
    /// DevTools 显存统计标签。
    pub debug_label: String,
    /// 默认渲染画质档位。
    pub quality_tier: RenderQualityTier,
    /// 是否启用主光单向阴影贴图。
    pub shadows_enabled: bool,
    /// HDR 离屏背景清屏颜色（线性 RGBA）。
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
    /// 按给定配置应用画质、阴影与清屏参数到宿主控制器。
    fn apply_to_controller(&self, controller: &Viewport3DHostController) {
        controller.set_quality_tier(self.quality_tier);
        controller.set_shadows_enabled(self.shadows_enabled);
        controller.set_clear_color(self.clear_color);
    }

    /// 根据配置创建使用独立资产池与默认 `DefaultPbrStrategy` 的线程安全 [`Viewport3DHostController`]。
    #[must_use]
    pub fn build_host_controller(&self) -> Viewport3DHostController {
        let controller = Viewport3DHostController::new(ViewportId::new(self.viewport_id))
            .with_debug_label(self.debug_label.clone());
        self.apply_to_controller(&controller);
        controller
    }

    /// 根据配置创建绑定至指定共享 [`SharedHostAssetPool`] 的 [`Viewport3DHostController`]。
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

/// 封装视口配置、共享资产池、按视口 `RenderStrategy` 与 [`Viewport3DHostController`] 的高层桥接对象。
#[derive(Debug, Clone)]
pub struct ViewportBridge {
    config: ViewportBridgeConfig,
    controller: Viewport3DHostController,
    incremental_cursor: Arc<Mutex<ViewportIncrementalCursor>>,
    r1_state: Arc<Mutex<RetainedR1RenderState>>,
    r2_state: Arc<Mutex<RetainedR2RenderState>>,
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

impl ViewportBridge {
    /// 按给定配置初始化桥接控制器（默认挂载上游 `DefaultPbrStrategy`）。
    #[must_use]
    pub fn new(config: ViewportBridgeConfig) -> Self {
        let controller = config.build_host_controller();
        Self {
            config,
            controller,
            incremental_cursor: Arc::new(Mutex::new(ViewportIncrementalCursor::default())),
            r1_state: Arc::new(Mutex::new(RetainedR1RenderState::default())),
            r2_state: Arc::new(Mutex::new(RetainedR2RenderState::default())),
        }
    }

    /// 按给定配置与跨视口共享 [`SharedHostAssetPool`] 初始化桥接控制器（默认挂载 `DefaultPbrStrategy`）。
    #[must_use]
    pub fn with_shared_assets(
        config: ViewportBridgeConfig,
        asset_pool: SharedHostAssetPool,
    ) -> Self {
        let controller = config.build_host_controller_with_shared_assets(asset_pool);
        Self {
            config,
            controller,
            incremental_cursor: Arc::new(Mutex::new(ViewportIncrementalCursor::default())),
            r1_state: Arc::new(Mutex::new(RetainedR1RenderState::default())),
            r2_state: Arc::new(Mutex::new(RetainedR2RenderState::default())),
        }
    }

    /// 启动或视口初始化时按视口挂载自定义 [`RenderStrategy`]。
    #[must_use]
    pub fn with_render_strategy<S: RenderStrategy>(
        config: ViewportBridgeConfig,
        strategy: S,
    ) -> Self {
        let bridge = Self::new(config);
        bridge.set_render_strategy(strategy);
        bridge
    }

    /// 同时绑定共享 [`SharedHostAssetPool`] 与自定义 [`RenderStrategy`] 初始化视口桥接。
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

    /// 基于当前视口的共享 [`SharedHostAssetPool`] 派生新的同进程多视口桥接（默认挂载 `DefaultPbrStrategy`）。
    #[must_use]
    pub fn spawn_shared_viewport(&self, config: ViewportBridgeConfig) -> Self {
        Self::with_shared_assets(config, self.controller.shared_assets().clone())
    }

    /// 基于当前视口的共享 [`SharedHostAssetPool`] 派生新视口并立即挂载指定 [`RenderStrategy`]。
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

    /// 返回桥接配置只读引用。
    #[must_use]
    pub const fn config(&self) -> &ViewportBridgeConfig {
        &self.config
    }

    /// 返回当前视口的 [`ViewportId`]。
    #[must_use]
    pub const fn viewport_id(&self) -> ViewportId {
        self.controller.viewport_id()
    }

    /// 返回底层 [`Viewport3DHostController`] 只读引用。
    #[must_use]
    pub const fn controller(&self) -> &Viewport3DHostController {
        &self.controller
    }

    /// 返回当前视口绑定的跨视口共享 [`SharedHostAssetPool`] 只读引用。
    #[must_use]
    pub const fn shared_assets(&self) -> &SharedHostAssetPool {
        self.controller.shared_assets()
    }

    /// 读取跨视口共享全局资产池运行时诊断快照。
    #[must_use]
    pub fn shared_asset_diagnostics(&self) -> SharedAssetDiagnostics {
        self.controller.shared_asset_diagnostics()
    }

    /// 按视口动态替换为自定义 [`RenderStrategy`]（热切换时自动触发旧策略 `on_detach`）。
    pub fn set_render_strategy<S: RenderStrategy>(&self, strategy: S) {
        self.controller.set_render_strategy(strategy);
    }

    /// 按视口动态替换为动态分发的 `Box<dyn RenderStrategy>`。
    pub fn set_boxed_render_strategy(&self, strategy: Box<dyn RenderStrategy>) {
        self.controller
            .set_render_strategy(BoxedRenderStrategy(strategy));
    }

    /// 将当前视口渲染策略重置为上游默认 `DefaultPbrStrategy`。
    pub fn reset_default_render_strategy(&self) {
        self.controller.reset_default_render_strategy();
    }

    /// 返回当前视口生效的 [`RenderStrategy`] 名称（默认 `default_pbr`）。
    #[must_use]
    pub fn active_strategy_name(&self) -> String {
        self.controller.active_strategy_name()
    }

    /// 返回当前视口挂载策略声明的出口色彩空间契约（恒为 `OutputColorContract::SrgbEncodedUnorm8`）。
    #[must_use]
    pub fn output_color_contract(&self) -> OutputColorContract {
        self.controller.output_color_contract()
    }

    /// 返回当前视口 `RenderStrategy` 替换修订号。
    #[must_use]
    pub fn strategy_revision(&self) -> u64 {
        self.controller.scene_snapshot().strategy_revision
    }

    /// 返回最近一帧由当前视口 [`RenderStrategy`] 生成并通过校验的声明式构图计划。
    #[must_use]
    pub fn last_strategy_plan(&self) -> Option<StrategyFramePlan> {
        self.controller.last_strategy_plan()
    }

    /// 读取当前视口 CPU 影子场景状态快照。
    #[must_use]
    pub fn scene_snapshot(&self) -> HostSceneSnapshot {
        self.controller.scene_snapshot()
    }

    /// 根据 [`SceneRenderer::create_viewport_strategy`] 按视口挂载或重置 [`RenderStrategy`]，
    /// 并返回生效后的策略名称。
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

    /// 构建可注册至 `unbound-ui` 的离屏渲染通道 [`Unbound3DViewportPass`]。
    #[must_use]
    pub fn build_pass(&self) -> Unbound3DViewportPass {
        self.controller.build_pass()
    }

    /// 将单物体网格、相机与光照状态同步至宿主视口控制器（向后兼容路径）。
    pub fn sync_frame(&self, mesh: MeshData, camera: CameraState, lighting: LightingConfig) {
        self.controller.set_mesh(mesh);
        self.controller.set_camera(Some(camera));
        self.controller.set_lighting(lighting);
    }

    /// 通过通用 [`SceneRenderer`] 同步一帧场景到宿主视口控制器（向后兼容单网格路径）。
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

    /// 按本视口独立增量游标同步 [`RetainedRenderWorld`] 与 [`SkinMatrixPalette`] 至宿主控制器。
    ///
    /// 多视口共享同一个 [`RetainedRenderWorld`] 时，每个视口独立追踪修订号，
    /// 不会因为其他视口先行同步而遗漏本视口的增量实例、骨骼或 R1 光照/天空盒/后处理更新。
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
            camera_layer_mask_pushed,
            pushed_instance_count,
            pushed_skin_matrix_count,
            pushed_point_light_count,
            pushed_spot_light_count,
        }
    }

    /// 驱动 [`SceneRenderer`] 准备本帧，按本视口独立游标增量同步至宿主控制器，
    /// 并将带策略、色彩契约与 R1 光照/天空盒/后处理元数据的 [`ViewportFrameCommit`] 路由提交给
    /// [`SceneRenderer::submit_viewport_frame`]。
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
            camera_layer_mask_pushed: camera_layer_mask_changed,
            pushed_instance_count: instances_snapshot.len(),
            pushed_skin_matrix_count: if skin_changed { skin_slice.len() } else { 0 },
            pushed_point_light_count: commit_point_lights.len(),
            pushed_spot_light_count: commit_spot_lights.len(),
        }
    }

    /// 仅在 R1 修订号变化时，将 [`RetainedRenderWorld`] 中的 R1 光照/天空盒/Bloom 状态增量透传至当前视口桥接。
    ///
    /// 供 `render_extract_system` 逐帧调用；零变更帧直接返回 `false` 且不触发任何全量重建。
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

    /// 读取当前视口已增量同步的 R1 光照、程序化天空盒与 Bloom 后处理快照。
    #[must_use]
    pub fn r1_state(&self) -> RetainedR1RenderState {
        lock_r1_state(&self.r1_state).clone()
    }

    /// 清空当前视口缓存的 R1 光照、程序化天空盒与 Bloom 后处理同步状态（PIE 零残留复位）。
    pub fn clear_r1_state(&self) {
        let mut r1 = lock_r1_state(&self.r1_state);
        *r1 = RetainedR1RenderState::default();
    }

    /// 仅在 R2 修订号变化时，将 [`RetainedRenderWorld`] 中的 R2 质感配置与 64 位层掩码增量透传至当前视口桥接。
    ///
    /// 供 `render_extract_system` 逐帧调用；零变更帧直接返回 `false` 且不触发任何全量重建。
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

    /// 读取当前视口已增量同步的 R2 质感配置（GTAO/高度雾/抗锯齿）与 64 位主相机层掩码快照。
    #[must_use]
    pub fn r2_state(&self) -> RetainedR2RenderState {
        *lock_r2_state(&self.r2_state)
    }

    /// 读取当前视口已同步的主相机 64 位 [`RenderLayerMask`]。
    #[must_use]
    pub fn camera_layer_mask(&self) -> RenderLayerMask {
        lock_r2_state(&self.r2_state).camera_layer_mask
    }

    /// 清空当前视口缓存的 R2 质感配置与 64 位层掩码同步状态（PIE 零残留复位）。
    pub fn clear_r2_state(&self) {
        let mut r2 = lock_r2_state(&self.r2_state);
        *r2 = RetainedR2RenderState::default();
    }

    /// 重置当前视口的增量同步游标（PIE 进入/退出零残留隔离）。
    pub fn reset_incremental_cursor(&self) {
        let mut cursor = lock_cursor(&self.incremental_cursor);
        *cursor = ViewportIncrementalCursor::default();
    }

    /// 向多物体网格池注册或更新指定 [`MeshId`] 的静态或蒙皮网格。
    pub fn set_pool_mesh(&self, mesh_id: MeshId, mesh: MeshData) {
        self.controller.set_pool_mesh(mesh_id, mesh);
    }

    /// 从多物体网格池移除指定 [`MeshId`] 的网格资产。
    pub fn remove_pool_mesh(&self, mesh_id: MeshId) -> bool {
        self.controller.remove_pool_mesh(mesh_id)
    }

    /// 清空多物体网格池。
    pub fn clear_pool_meshes(&self) {
        self.controller.clear_pool_meshes();
    }

    /// 提交或替换指定逻辑 ID 的 RGBA8 纹理至共享贴图池。
    pub fn upload_texture(&self, texture_id: u32, texture: TextureRgba8) {
        self.controller.upload_texture(texture_id, texture);
    }

    /// 向共享材质 SSBO 池写入或更新指定 [`MaterialHandle`] 的通用字节块载荷。
    pub fn set_material_bytes(&self, handle: MaterialHandle, bytes: Vec<u8>) {
        self.controller.set_material_bytes(handle, bytes);
    }

    /// 从共享材质 SSBO 池移除指定 [`MaterialHandle`]。
    pub fn remove_material(&self, handle: MaterialHandle) -> bool {
        self.controller.remove_material(handle)
    }

    /// 清空共享材质 SSBO 池中的全部材质条目。
    pub fn clear_materials(&self) {
        self.controller.clear_materials();
    }

    /// 提交多物体 / GPU 实例化场景实例列表至宿主控制器。
    pub fn set_instances(&self, instances: Vec<SceneInstance>) {
        self.controller.set_instances(instances);
    }

    /// 清空多物体实例列表。
    pub fn clear_instances(&self) {
        self.controller.clear_instances();
    }

    /// 提交本帧全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池至宿主控制器。
    pub fn set_skin_matrices(&self, matrices: Vec<Mat3x4>) {
        self.controller.set_skin_matrices(matrices);
    }

    /// 清空全局骨骼矩阵池。
    pub fn clear_skin_matrices(&self) {
        self.controller.clear_skin_matrices();
    }

    /// 更新当前视口相机快照。
    pub fn set_camera(&self, camera: Option<CameraState>) {
        self.controller.set_camera(camera);
    }

    /// 更新当前视口光照与环境配置。
    pub fn set_lighting(&self, lighting: LightingConfig) {
        self.controller.set_lighting(lighting);
    }

    /// 开关世界地面参考网格叠加。
    pub fn set_ground_grid(&self, visible: bool, up_axis: UpAxis, elevation: f32) {
        self.controller.set_ground_grid(visible, up_axis, elevation);
    }

    /// 开关模型 AABB 包围盒框线叠加。
    pub fn set_aabb_bounds(&self, visible: bool) {
        self.controller.set_aabb_bounds(visible);
    }

    /// 读取宿主桥接运行时诊断快照（attach/detach/vram/strategy_swap_count）。
    #[must_use]
    pub fn diagnostics(&self) -> HostDiagnosticsSnapshot {
        self.controller.diagnostics()
    }

    /// 读取最近一帧 Render Graph 导出的纯数据诊断快照。
    #[must_use]
    pub fn render_diagnostics(&self) -> RenderDiagnosticsSnapshot {
        self.controller.render_diagnostics()
    }

    /// 读取剥离墙钟录制耗时（`cpu_record_time_us = 0`）的确定性诊断快照。
    #[must_use]
    pub fn deterministic_render_diagnostics(&self) -> RenderDiagnosticsSnapshot {
        self.controller.render_diagnostics().without_timings()
    }
}
