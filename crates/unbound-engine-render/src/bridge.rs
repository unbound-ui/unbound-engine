//! `unbound-3d-host` 离屏视口桥接配置与控制器封装。

use unbound_3d_core::{CameraState, LightingConfig, MeshData, RenderQualityTier};
use unbound_3d_host::{Unbound3DViewportPass, Viewport3DHostController};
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

    /// 将网格、相机与光照状态同步至宿主视口控制器。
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
}
