//! L3 门面跨子系统组合桥接适配器（严守 L1 零互依红线）。
//!
//! 所有涉及两个及以上 L1 子系统的协同桥接均收敛于 L3 `unbound-engine` 门面：
//! - [`PhysicsCameraObstacleAdapter`]：将 `unbound-engine-physics` 的 `SphereCast` 桥接至
//!   `unbound-engine-render` 的 [`CameraObstacleQuery`]，驱动非对称阻尼防穿模弹簧臂；
//! - [`camera_state_view_proj`] / [`sync_camera_state_to_ui`]：将 `RenderExtract` 阶段最终
//!   相机状态同步为 `unbound-engine-ui` 的 `active_view_proj`，保证 3D 渲染与 3D-to-2D 挂点同源。

use unbound_engine_core::{Entity, Mat4, Vec3};
use unbound_engine_physics::{PhysicsWorld, QueryFilterConfig};
use unbound_engine_render::{CameraObstacleQuery, CameraProjection, SpringArmState};
use unbound_engine_ui::UiRuntime;

/// 将 [`PhysicsWorld`] 的球体扫掠查询桥接至 [`CameraObstacleQuery`] 的零开销 L3 适配器。
///
/// 默认通过 [`QueryFilterConfig::camera_obstacles`] 自动排除目标角色自身、触发器（Sensor）与动态刚体，
/// 确保 `unbound-engine-render` 与 `unbound-engine-physics` 保持严格平级零互依。
#[derive(Debug, Clone, Copy)]
pub struct PhysicsCameraObstacleAdapter<'a> {
    physics: &'a PhysicsWorld,
    filter: QueryFilterConfig,
}

impl<'a> PhysicsCameraObstacleAdapter<'a> {
    /// 以默认相机遮挡过滤器构造球体扫掠适配器，可选排除被追踪角色实体自身。
    #[must_use]
    pub const fn new(physics: &'a PhysicsWorld, exclude_character: Option<Entity>) -> Self {
        Self {
            physics,
            filter: QueryFilterConfig::camera_obstacles(exclude_character),
        }
    }

    /// 以显式自定义 [`QueryFilterConfig`] 构造球体扫掠适配器。
    #[must_use]
    pub const fn with_filter(physics: &'a PhysicsWorld, filter: QueryFilterConfig) -> Self {
        Self { physics, filter }
    }

    /// 返回当前生效的空间查询过滤器。
    #[must_use]
    pub const fn filter(&self) -> &QueryFilterConfig {
        &self.filter
    }
}

impl CameraObstacleQuery for PhysicsCameraObstacleAdapter<'_> {
    fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32> {
        self.physics.camera_sphere_cast_distance(
            origin,
            direction,
            max_distance,
            probe_radius,
            &self.filter,
        )
    }
}

/// 使用 [`PhysicsWorld`] 球体扫掠一步推进防穿模弹簧臂并返回最终相机世界坐标。
pub fn resolve_spring_arm_with_physics(
    spring_arm: &mut SpringArmState,
    physics: &PhysicsWorld,
    exclude_character: Option<Entity>,
    anchor: Vec3,
    arm_direction: Vec3,
    delta_seconds: f32,
) -> Vec3 {
    let adapter = PhysicsCameraObstacleAdapter::new(physics, exclude_character);
    spring_arm.resolve(anchor, arm_direction, delta_seconds, &adapter)
}

/// 根据渲染相机位置、注视点、上向量、投影参数与视口宽高比计算右手坐标系 `view_proj` 矩阵。
#[must_use]
pub fn camera_state_view_proj(
    position: Vec3,
    target: Vec3,
    up: Vec3,
    near: f32,
    far: f32,
    projection: CameraProjection,
    aspect_ratio: f32,
) -> Mat4 {
    let safe_aspect = if aspect_ratio.is_finite() && aspect_ratio > 1e-4 {
        aspect_ratio
    } else {
        16.0 / 9.0
    };
    let safe_near = if near.is_finite() && near > 1e-4 {
        near
    } else {
        0.1
    };
    let safe_far = if far.is_finite() && far > safe_near + 1e-3 {
        far
    } else {
        safe_near + 200.0
    };
    let safe_up = if up.is_finite() && up.length_squared() > 1e-6 {
        up.normalize()
    } else {
        Vec3::Y
    };
    let safe_target = if (target - position).length_squared() > 1e-8 {
        target
    } else {
        position + Vec3::NEG_Z
    };

    let view = Mat4::look_at_rh(position, safe_target, safe_up);
    let proj = match projection {
        CameraProjection::Perspective { fov_y_rad } => {
            let safe_fov = if fov_y_rad.is_finite() && fov_y_rad > 1e-3 && fov_y_rad < 3.1 {
                fov_y_rad
            } else {
                std::f32::consts::FRAC_PI_4
            };
            Mat4::perspective_rh(safe_fov, safe_aspect, safe_near, safe_far)
        }
        CameraProjection::Orthographic { half_height } => {
            let hh = if half_height.is_finite() && half_height > 1e-4 {
                half_height
            } else {
                5.0
            };
            let hw = hh * safe_aspect;
            Mat4::orthographic_rh(-hw, hw, -hh, hh, safe_near, safe_far)
        }
    };
    proj * view
}

/// 将相机参数转换为 `view_proj` 矩阵并同步写入 [`UiRuntime::active_view_proj`]，
/// 确保 `Stage::RenderExtract` 阶段的 3D-to-2D 挂点投影与主渲染相机完全同源。
pub fn sync_camera_state_to_ui(
    ui: &mut UiRuntime,
    position: Vec3,
    target: Vec3,
    up: Vec3,
    near: f32,
    far: f32,
    projection: CameraProjection,
) -> Mat4 {
    let aspect = if ui.viewport_size.y > 0.0 {
        ui.viewport_size.x / ui.viewport_size.y
    } else {
        16.0 / 9.0
    };
    let view_proj = camera_state_view_proj(position, target, up, near, far, projection, aspect);
    ui.active_view_proj = Some(view_proj);
    view_proj
}
