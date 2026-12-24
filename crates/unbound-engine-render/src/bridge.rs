//! `unbound-3d-host` 离屏视口桥接配置与控制器封装。
//!
//! 兼容单网格路径（[`ViewportBridge::sync_frame`] / [`ViewportBridge::sync_renderer`]），
//! 并完整透传 `unbound-3d` 多物体网格池、Instancing、GPU 蒙皮矩阵池与 Render Graph 诊断快照契约。

use unbound_3d_core::{CameraState, LightingConfig, Mat3x4, MeshData, RenderQualityTier, UpAxis};
use unbound_3d_host::{HostDiagnosticsSnapshot, Unbound3DViewportPass, Viewport3DHostController};
use unbound_3d_render::{MeshId, RenderDiagnosticsSnapshot, SceneInstance};
use unbound_gpu::ViewportId;

use crate::SceneRenderer;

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
    /// 根据配置创建线程安全的 [`Viewport3DHostController`]。
    #[must_use]
    pub fn build_host_controller(&self) -> Viewport3DHostController {
        let controller = Viewport3DHostController::new(ViewportId::new(self.viewport_id))
            .with_debug_label(self.debug_label.clone());
        controller.set_quality_tier(self.quality_tier);
        controller.set_shadows_enabled(self.shadows_enabled);
        controller.set_clear_color(self.clear_color);
        controller
    }
}

/// 封装视口配置与 [`Viewport3DHostController`] 的高层桥接对象。
#[derive(Debug, Clone)]
pub struct ViewportBridge {
    config: ViewportBridgeConfig,
    controller: Viewport3DHostController,
}

impl ViewportBridge {
    /// 按给定配置初始化桥接控制器。
    #[must_use]
    pub fn new(config: ViewportBridgeConfig) -> Self {
        let controller = config.build_host_controller();
        Self { config, controller }
    }

    /// 返回桥接配置只读引用。
    #[must_use]
    pub const fn config(&self) -> &ViewportBridgeConfig {
        &self.config
    }

    /// 返回底层 [`Viewport3DHostController`] 只读引用。
    #[must_use]
    pub const fn controller(&self) -> &Viewport3DHostController {
        &self.controller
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

    /// 通过通用 [`SceneRenderer`] 同步一帧场景到宿主视口控制器。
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
        self.controller
            .set_ground_grid(visible, up_axis, elevation);
    }

    /// 开关模型 AABB 包围盒框线叠加。
    pub fn set_aabb_bounds(&self, visible: bool) {
        self.controller.set_aabb_bounds(visible);
    }

    /// 读取宿主桥接运行时诊断快照（attach/detach/vram）。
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
