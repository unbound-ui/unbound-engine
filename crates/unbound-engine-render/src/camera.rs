//! 平滑跟随相机、3D 死区、越肩自适应收拢、目标锁定俯仰钳位、多频谐波震屏、
//! 依赖倒置防穿模弹簧臂与主/辅相机 `alpha` 插值提取。

use std::cmp::Reverse;
use std::f32::consts::{FRAC_PI_4, PI, TAU};

use unbound_3d_core::{CameraProjection, CameraState, RenderLayerMask};
use unbound_engine_core::{
    CameraTarget, Entity, GlobalTransform, Parent, PreviousTransform, Transform, Vec3, World,
};

use crate::visibility::RenderLayer;

/// 目标锁定与轨道相机的最小俯仰角（角度制，防贴地翻转）。
pub const LOCK_ON_MIN_PITCH_DEG: f32 = -55.0;
/// 目标锁定与轨道相机的最大俯仰角（角度制，防万向节锁死与越顶翻转）。
pub const LOCK_ON_MAX_PITCH_DEG: f32 = 75.0;
/// 目标锁定与轨道相机的最小俯仰角（弧度制，对应 `-55°`）。
pub const LOCK_ON_MIN_PITCH_RAD: f32 = LOCK_ON_MIN_PITCH_DEG * PI / 180.0;
/// 目标锁定与轨道相机的最大俯仰角（弧度制，对应 `+75°`）。
pub const LOCK_ON_MAX_PITCH_RAD: f32 = LOCK_ON_MAX_PITCH_DEG * PI / 180.0;

/// 震屏脉冲预设档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShakePreset {
    /// 轻度冲击反馈。
    LightHit,
    /// 重度冲击反馈。
    HeavyHit,
    /// 强力冲击反馈。
    Ultimate,
}

impl ShakePreset {
    /// 返回预设对应的初始震屏强度。
    #[must_use]
    pub const fn intensity(self) -> f32 {
        match self {
            Self::LightHit => 0.35,
            Self::HeavyHit => 0.85,
            Self::Ultimate => 1.65,
        }
    }
}

/// 对相机注视目标施加水平（`deadzone_xz`）与垂直（`deadzone_y`）死区，抑制角色微动引发的镜头抖动。
///
/// 当目标相对当前注视点的偏移落在死区内时，返回保持不动的坐标；超出死区边界后按净超出量
/// 连续平滑推拉，避免离开死区瞬间产生跳变。
#[must_use]
pub fn apply_camera_deadzone(
    current_focus: Vec3,
    target_focus: Vec3,
    deadzone_xz: f32,
    deadzone_y: f32,
) -> Vec3 {
    let cur = sanitize_vec3(current_focus, Vec3::ZERO);
    let target = sanitize_vec3(target_focus, cur);
    let dz_xz = sanitize_non_negative(deadzone_xz);
    let dz_y = sanitize_non_negative(deadzone_y);

    let delta = target - cur;
    let horiz_dist = delta.x.hypot(delta.z);
    let (next_x, next_z) = if horiz_dist <= dz_xz || horiz_dist <= 1e-8 {
        (cur.x, cur.z)
    } else {
        let ratio = (horiz_dist - dz_xz) / horiz_dist;
        (cur.x + delta.x * ratio, cur.z + delta.z * ratio)
    };

    let abs_dy = delta.y.abs();
    let next_y = if abs_dy <= dz_y {
        cur.y
    } else {
        cur.y + delta.y.signum() * (abs_dy - dz_y)
    };

    Vec3::new(next_x, next_y, next_z)
}

/// 将任意俯仰角（弧度）安全钳位至目标锁定允许区间 `[-55°, +75°]`，防万向锁与贴地翻转。
#[inline]
#[must_use]
pub fn clamp_lock_on_pitch(pitch_rad: f32) -> f32 {
    if pitch_rad.is_finite() {
        pitch_rad.clamp(LOCK_ON_MIN_PITCH_RAD, LOCK_ON_MAX_PITCH_RAD)
    } else {
        0.0
    }
}

/// 跟随相机的阻尼、死区、投影与震屏配置参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraConfig {
    /// 默认相机相对注视点的偏移。
    pub default_offset: Vec3,
    /// 指数阻尼追随速度系数（越大越贴合目标）。
    pub smoothing_speed: f32,
    /// 水平（XZ 平面）跟随死区半径（米，`0.0` 表示关闭死区）。
    pub deadzone_xz: f32,
    /// 垂直（Y 轴）跟随死区半高（米，`0.0` 表示关闭死区）。
    pub deadzone_y: f32,
    /// 震屏每秒线性衰减速率。
    pub shake_decay: f32,
    /// 震屏强度硬上限，防止叠加失控。
    pub max_shake: f32,
    /// 主震屏相位角频率（弧度/秒）。
    pub shake_frequency: f32,
    /// 垂直方向震屏振幅占比。
    pub vertical_shake_ratio: f32,
    /// 垂直视角 FOV（弧度）。
    pub fov_y_rad: f32,
    /// 近裁剪面距离。
    pub near: f32,
    /// 远裁剪面距离。
    pub far: f32,
}

impl Default for FollowCameraConfig {
    fn default() -> Self {
        Self {
            default_offset: Vec3::new(0.0, 18.0, 14.0),
            smoothing_speed: 10.0,
            deadzone_xz: 0.0,
            deadzone_y: 0.0,
            shake_decay: 4.5,
            max_shake: 3.0,
            shake_frequency: 42.0,
            vertical_shake_ratio: 0.35,
            fov_y_rad: FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
    }
}

impl FollowCameraConfig {
    /// 配置水平与垂直跟随死区（米）。
    #[must_use]
    pub const fn with_deadzone(mut self, deadzone_xz: f32, deadzone_y: f32) -> Self {
        self.deadzone_xz = deadzone_xz;
        self.deadzone_y = deadzone_y;
        self
    }
}

/// 平滑第三人称斜俯视跟随相机与震屏衰减控制器。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraRig {
    focus: Vec3,
    offset: Vec3,
    shake_intensity: f32,
    shake_phase: f32,
    config: FollowCameraConfig,
}

impl Default for FollowCameraRig {
    fn default() -> Self {
        Self::with_config(FollowCameraConfig::default())
    }
}

impl FollowCameraRig {
    /// 使用指定配置构造跟随相机控制器。
    #[must_use]
    pub const fn with_config(config: FollowCameraConfig) -> Self {
        Self {
            focus: Vec3::ZERO,
            offset: config.default_offset,
            shake_intensity: 0.0,
            shake_phase: 0.0,
            config,
        }
    }

    /// 返回当前生效的相机配置。
    #[must_use]
    pub const fn config(&self) -> FollowCameraConfig {
        self.config
    }

    /// 返回当前平滑后的注视点位置。
    #[must_use]
    pub const fn focus(&self) -> Vec3 {
        self.focus
    }

    /// 返回当前平滑后的相机偏移量。
    #[must_use]
    pub const fn offset(&self) -> Vec3 {
        self.offset
    }

    /// 立即对齐至给定目标，跳过插值延迟。
    pub fn snap_to(&mut self, target: CameraTarget) {
        self.focus = sanitize_vec3(target.focus, self.focus);
        self.offset = sanitize_vec3(target.offset, self.config.default_offset);
        self.shake_intensity = sanitize_shake(target.shake_intensity, self.config.max_shake);
    }

    /// 触发一次额外震屏脉冲（与当前强度取最大值防止叠加溢出）。
    pub fn add_shake(&mut self, intensity: f32) {
        if intensity.is_finite() && intensity > 0.0 {
            let max_shake = sanitize_positive(self.config.max_shake, 3.0);
            self.shake_intensity = self.shake_intensity.max(intensity).min(max_shake);
        }
    }

    /// 按语义预设触发震屏反馈。
    pub fn trigger_shake_preset(&mut self, preset: ShakePreset) {
        self.add_shake(preset.intensity());
    }

    /// 返回当前剩余震屏强度。
    #[must_use]
    pub const fn shake_intensity(&self) -> f32 {
        self.shake_intensity
    }

    /// 立即清空残余震屏（用于暂停、切换场景或 PIE 切换静默）。
    pub fn clear_shake(&mut self) {
        self.shake_intensity = 0.0;
    }

    /// PIE 退出或场景重建时彻底重置相机运行时状态（零位置、偏移与震屏相位残留）。
    pub fn reset_for_pie(&mut self) {
        self.focus = Vec3::ZERO;
        self.offset = self.config.default_offset;
        self.shake_intensity = 0.0;
        self.shake_phase = 0.0;
    }

    /// 按帧耗时应用 3D 死区并平滑追随目标，同时严格单调衰减震屏。
    pub fn update(&mut self, target: CameraTarget, delta_seconds: f32) {
        let dt = sanitize_dt(delta_seconds);
        let speed = sanitize_positive(self.config.smoothing_speed, 10.0);
        let blend = (1.0 - (-speed * dt).exp()).clamp(0.0, 1.0);

        let safe_focus = sanitize_vec3(target.focus, self.focus);
        let deadzoned_focus = apply_camera_deadzone(
            self.focus,
            safe_focus,
            self.config.deadzone_xz,
            self.config.deadzone_y,
        );
        let safe_offset = sanitize_vec3(target.offset, self.offset);
        self.focus = self.focus.lerp(deadzoned_focus, blend);
        self.offset = self.offset.lerp(safe_offset, blend);

        let max_shake = sanitize_positive(self.config.max_shake, 3.0);
        let incoming_shake = sanitize_shake(target.shake_intensity, max_shake);
        self.shake_intensity = self.shake_intensity.max(incoming_shake);

        if self.shake_intensity > 1e-4 {
            let freq = sanitize_positive(self.config.shake_frequency, 42.0);
            let decay = sanitize_positive(self.config.shake_decay, 4.5);
            self.shake_phase += dt * freq;
            // 回绕相位避免长时间运行后浮点精度劣化。
            if self.shake_phase > TAU * 64.0 {
                self.shake_phase -= TAU * 64.0;
            }
            self.shake_intensity = (self.shake_intensity - decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }
    }

    /// 输出供 `unbound-3d-core` / `unbound-3d-host` 消费的 [`CameraState`]。
    #[must_use]
    pub fn camera_state(&self) -> CameraState {
        let shake = compute_harmonic_shake(
            self.shake_intensity,
            self.shake_phase,
            self.config.vertical_shake_ratio,
        );
        let focus = self.focus + shake;
        let position = focus + self.offset;

        CameraState {
            position: position.to_array(),
            target: focus.to_array(),
            up: [0.0, 1.0, 0.0],
            near: sanitize_positive(self.config.near, 0.1),
            far: sanitize_positive(self.config.far, 200.0),
            projection: CameraProjection::Perspective {
                fov_y_rad: sanitize_positive(self.config.fov_y_rad, FRAC_PI_4),
            },
        }
    }
}

/// 依赖倒置的相机遮挡探针契约（由物理子系统在组合层实现，避免 `render` 依赖 `physics`）。
pub trait CameraObstacleQuery {
    /// 从 `origin` 沿单位方向 `direction` 发射半径为 `probe_radius` 的球体扫掠，
    /// 若在 `max_distance` 内命中静态阻挡体，返回最近命中距离（米）。
    fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32>;
}

/// 默认无遮挡查询实现（无物理场景或纯 CPU 单元测试兜底）。
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObstacleQuery;

impl CameraObstacleQuery for NoObstacleQuery {
    fn sphere_cast(
        &self,
        _origin: Vec3,
        _direction: Vec3,
        _max_distance: f32,
        _probe_radius: f32,
    ) -> Option<f32> {
        None
    }
}

/// 非对称阻尼防穿模弹簧臂配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmConfig {
    /// 期望臂长（米）。
    pub desired_arm_len: f32,
    /// 最小允许臂长（米，防相机贴近角色穿模）。
    pub min_arm_len: f32,
    /// 遮挡解除时的指数回弹速度系数（帧率无关：`1 - exp(-return_speed * dt)`）。
    pub return_speed: f32,
    /// 球体扫掠探针半径（米）。
    pub probe_radius: f32,
}

impl Default for SpringArmConfig {
    fn default() -> Self {
        Self {
            desired_arm_len: 5.0,
            min_arm_len: 0.6,
            return_speed: 6.0,
            probe_radius: 0.2,
        }
    }
}

impl SpringArmConfig {
    /// 按架构规范公式 `(near * 1.5).max(0.20)` 计算防近裁剪面穿模的推荐探针半径。
    #[inline]
    #[must_use]
    pub fn probe_radius_for_near(near: f32) -> f32 {
        (sanitize_positive(near, 0.1) * 1.5).max(0.20)
    }
}

/// 非对称阻尼弹簧臂状态（遇遮挡瞬间拉近，遮挡解除按指数阻尼平滑回弹）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringArmState {
    current_arm_len: f32,
    config: SpringArmConfig,
}

impl Default for SpringArmState {
    fn default() -> Self {
        Self::new(SpringArmConfig::default())
    }
}

impl SpringArmState {
    /// 以给定配置构造弹簧臂状态。
    #[must_use]
    pub fn new(config: SpringArmConfig) -> Self {
        let desired = sanitize_positive(config.desired_arm_len, 5.0);
        let min_len = sanitize_positive(config.min_arm_len, 0.6).min(desired);
        Self {
            current_arm_len: desired.max(min_len),
            config: SpringArmConfig {
                desired_arm_len: desired,
                min_arm_len: min_len,
                return_speed: sanitize_positive(config.return_speed, 6.0),
                probe_radius: sanitize_positive(config.probe_radius, 0.2),
            },
        }
    }

    /// 返回当前生效的弹簧臂配置。
    #[inline]
    #[must_use]
    pub const fn config(&self) -> SpringArmConfig {
        self.config
    }

    /// 返回当前生效臂长（米）。
    #[inline]
    #[must_use]
    pub const fn current_arm_len(&self) -> f32 {
        self.current_arm_len
    }

    /// 返回当前臂长与期望臂长的比值（`[0.0, 1.0]`，可供越肩偏置自适应收拢）。
    #[inline]
    #[must_use]
    pub fn arm_ratio(&self) -> f32 {
        (self.current_arm_len / self.config.desired_arm_len).clamp(0.0, 1.0)
    }

    /// 按当前 `arm_ratio` 比例自适应收拢越肩偏移向量，避免近墙时横向偏置导致穿模或切出主角。
    #[inline]
    #[must_use]
    pub fn scaled_shoulder_offset(&self, desired_shoulder_offset: Vec3) -> Vec3 {
        sanitize_vec3(desired_shoulder_offset, Vec3::ZERO) * self.arm_ratio()
    }

    /// 立即重置臂长至期望长度（传送/重生/PIE 切换使用）。
    pub fn snap_to_desired(&mut self) {
        self.current_arm_len = self.config.desired_arm_len;
    }

    /// PIE 退出或场景重建时重置弹簧臂运行时状态至期望臂长。
    pub fn reset_for_pie(&mut self) {
        self.snap_to_desired();
    }

    /// 根据遮挡查询与帧间隔推进弹簧臂，返回本帧最终生效的相机位置。
    pub fn resolve(
        &mut self,
        anchor: Vec3,
        arm_direction: Vec3,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> Vec3 {
        let safe_anchor = sanitize_vec3(anchor, Vec3::ZERO);
        let dir = if arm_direction.is_finite() && arm_direction.length_squared() > 1e-8 {
            arm_direction.normalize()
        } else {
            Vec3::new(0.0, 0.4, 0.916_515_1).normalize()
        };
        let dt = sanitize_dt(delta_seconds);

        let target_len = query
            .sphere_cast(
                safe_anchor,
                dir,
                self.config.desired_arm_len,
                self.config.probe_radius,
            )
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(self.config.desired_arm_len, |hit| {
                hit.clamp(self.config.min_arm_len, self.config.desired_arm_len)
            });

        if target_len < self.current_arm_len {
            // 遇遮挡瞬间拉近，杜绝近裁剪面穿模。
            self.current_arm_len = target_len;
        } else {
            // 遮挡消失时按帧率无关指数阻尼平滑回弹。
            let blend = (1.0 - (-self.config.return_speed * dt).exp()).clamp(0.0, 1.0);
            self.current_arm_len += (target_len - self.current_arm_len) * blend;
        }
        self.current_arm_len = self
            .current_arm_len
            .clamp(self.config.min_arm_len, self.config.desired_arm_len);

        safe_anchor + dir * self.current_arm_len
    }

    /// 推进防穿模弹簧臂并叠加按 `arm_ratio` 自适应收拢的横向越肩偏移（含侧向二次扫掠防侧墙穿模）。
    ///
    /// 返回 `(最终相机位置, 实际生效的横向越肩世界偏移向量)`。
    pub fn resolve_with_shoulder(
        &mut self,
        anchor: Vec3,
        arm_direction: Vec3,
        camera_right: Vec3,
        shoulder_offset: f32,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> (Vec3, Vec3) {
        let arm_tip = self.resolve(anchor, arm_direction, delta_seconds, query);
        let safe_shoulder = if shoulder_offset.is_finite() {
            shoulder_offset
        } else {
            0.0
        };
        let scaled_lateral = safe_shoulder * self.arm_ratio();
        if scaled_lateral.abs() <= 1e-6
            || !camera_right.is_finite()
            || camera_right.length_squared() <= 1e-8
        {
            return (arm_tip, Vec3::ZERO);
        }

        let lat_dir = if scaled_lateral >= 0.0 {
            camera_right.normalize()
        } else {
            -camera_right.normalize()
        };
        let desired_lat_dist = scaled_lateral.abs();
        let actual_lat_dist = query
            .sphere_cast(arm_tip, lat_dir, desired_lat_dist, self.config.probe_radius)
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(desired_lat_dist, |hit| hit.clamp(0.0, desired_lat_dist));
        let applied_offset = lat_dir * actual_lat_dist;
        (arm_tip + applied_offset, applied_offset)
    }
}

/// 第三人称目标锁定与越肩轨道相机配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetLockConfig {
    /// 最小允许俯仰角（弧度，硬钳位至不低于 `-55°`）。
    pub min_pitch_rad: f32,
    /// 最大允许俯仰角（弧度，硬钳位至不高于 `+75°`）。
    pub max_pitch_rad: f32,
    /// 目标锁定时的最大偏航角速度（弧度/秒）。
    pub max_yaw_speed_rad: f32,
    /// 目标锁定时的最大俯仰角速度（弧度/秒）。
    pub max_pitch_speed_rad: f32,
    /// 满臂长时的期望横向越肩偏移（米，随 `arm_ratio` 自适应收拢）。
    pub shoulder_offset: f32,
    /// 水平（XZ 平面）跟随死区半径（米）。
    pub deadzone_xz: f32,
    /// 垂直（Y 轴）跟随死区半高（米）。
    pub deadzone_y: f32,
    /// 锚点指数阻尼追随速度系数。
    pub focus_smoothing_speed: f32,
    /// 震屏每秒线性衰减速率。
    pub shake_decay: f32,
    /// 震屏强度硬上限。
    pub max_shake: f32,
    /// 主震屏相位角频率（弧度/秒）。
    pub shake_frequency: f32,
    /// 垂直方向震屏振幅占比。
    pub vertical_shake_ratio: f32,
    /// 垂直视角 FOV（弧度）。
    pub fov_y_rad: f32,
    /// 近裁剪面距离。
    pub near: f32,
    /// 远裁剪面距离。
    pub far: f32,
}

impl Default for TargetLockConfig {
    fn default() -> Self {
        Self {
            min_pitch_rad: LOCK_ON_MIN_PITCH_RAD,
            max_pitch_rad: LOCK_ON_MAX_PITCH_RAD,
            max_yaw_speed_rad: 6.0,
            max_pitch_speed_rad: 5.0,
            shoulder_offset: 0.45,
            deadzone_xz: 0.0,
            deadzone_y: 0.0,
            focus_smoothing_speed: 12.0,
            shake_decay: 4.5,
            max_shake: 3.0,
            shake_frequency: 42.0,
            vertical_shake_ratio: 0.35,
            fov_y_rad: FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
    }
}

/// 集成 3D 死区、越肩自适应收拢弹簧臂与目标锁定俯仰钳位（`[-55°, +75°]`）的确定性轨道相机。
///
/// 球坐标约定（右手系 Y-up）：
/// - `yaw_rad = 0, pitch_rad = 0` 时弹簧臂指向 `+Z`，相机位于锚点后方并面向 `-Z`；
/// - `pitch_rad > 0` 表示相机抬升向下俯视，`pitch_rad < 0` 表示相机降低向上仰视，
///   始终严格钳位在 `[-55°, +75°]` 以防万向锁与贴地翻转。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TargetLockCameraRig {
    focus: Vec3,
    yaw_rad: f32,
    pitch_rad: f32,
    initial_yaw_rad: f32,
    initial_pitch_rad: f32,
    locked_target: Option<Vec3>,
    spring_arm: SpringArmState,
    shake_intensity: f32,
    shake_phase: f32,
    last_applied_shoulder: Vec3,
    config: TargetLockConfig,
}

impl Default for TargetLockCameraRig {
    fn default() -> Self {
        Self::new(SpringArmConfig::default(), TargetLockConfig::default())
    }
}

impl TargetLockCameraRig {
    /// 以指定弹簧臂与目标锁定配置构造第三人称轨道相机控制器。
    #[must_use]
    pub fn new(arm_config: SpringArmConfig, mut config: TargetLockConfig) -> Self {
        let min_p = clamp_lock_on_pitch(config.min_pitch_rad);
        let max_p = clamp_lock_on_pitch(config.max_pitch_rad);
        config.min_pitch_rad = min_p.min(max_p);
        config.max_pitch_rad = min_p.max(max_p);
        let initial_pitch =
            (15.0_f32 * PI / 180.0).clamp(config.min_pitch_rad, config.max_pitch_rad);
        Self {
            focus: Vec3::ZERO,
            yaw_rad: 0.0,
            pitch_rad: initial_pitch,
            initial_yaw_rad: 0.0,
            initial_pitch_rad: initial_pitch,
            locked_target: None,
            spring_arm: SpringArmState::new(arm_config),
            shake_intensity: 0.0,
            shake_phase: 0.0,
            last_applied_shoulder: Vec3::ZERO,
            config,
        }
    }

    /// 返回当前平滑后的注视锚点。
    #[inline]
    #[must_use]
    pub const fn focus(&self) -> Vec3 {
        self.focus
    }

    /// 返回当前偏航角（弧度，`(-PI, PI]`）。
    #[inline]
    #[must_use]
    pub const fn yaw_rad(&self) -> f32 {
        self.yaw_rad
    }

    /// 返回当前俯仰角（弧度，严格位于 `[-55°, +75°]` 内）。
    #[inline]
    #[must_use]
    pub const fn pitch_rad(&self) -> f32 {
        self.pitch_rad
    }

    /// 返回当前锁定目标世界坐标（未锁定时为 `None`）。
    #[inline]
    #[must_use]
    pub const fn locked_target(&self) -> Option<Vec3> {
        self.locked_target
    }

    /// 返回内部弹簧臂状态只读引用。
    #[inline]
    #[must_use]
    pub const fn spring_arm(&self) -> &SpringArmState {
        &self.spring_arm
    }

    /// 返回当前弹簧臂长度比值 `arm_ratio`（`[0.0, 1.0]`）。
    #[inline]
    #[must_use]
    pub fn arm_ratio(&self) -> f32 {
        self.spring_arm.arm_ratio()
    }

    /// 返回最近一帧实际生效的横向越肩世界偏移向量。
    #[inline]
    #[must_use]
    pub const fn last_applied_shoulder(&self) -> Vec3 {
        self.last_applied_shoulder
    }

    /// 返回当前剩余震屏强度。
    #[inline]
    #[must_use]
    pub const fn shake_intensity(&self) -> f32 {
        self.shake_intensity
    }

    /// 返回当前配置副本。
    #[inline]
    #[must_use]
    pub const fn config(&self) -> TargetLockConfig {
        self.config
    }

    /// 直接设置偏航与俯仰角（俯仰角自动严格钳位在配置区间与 `[-55°, +75°]` 内）。
    pub fn set_angles(&mut self, yaw_rad: f32, pitch_rad: f32) {
        if yaw_rad.is_finite() {
            self.yaw_rad = wrap_angle_pi(yaw_rad);
        }
        if pitch_rad.is_finite() {
            self.pitch_rad = self.clamp_pitch(pitch_rad);
        }
    }

    /// 施加自由旋转角增量（受俯仰硬钳位保护）。
    pub fn apply_look_delta(&mut self, delta_yaw_rad: f32, delta_pitch_rad: f32) {
        if delta_yaw_rad.is_finite() {
            self.yaw_rad = wrap_angle_pi(self.yaw_rad + delta_yaw_rad);
        }
        if delta_pitch_rad.is_finite() {
            self.pitch_rad = self.clamp_pitch(self.pitch_rad + delta_pitch_rad);
        }
    }

    /// 设置或清除锁定目标世界坐标（自动过滤非有限坐标）。
    pub fn set_locked_target(&mut self, target: Option<Vec3>) {
        self.locked_target = target.filter(|v| v.is_finite());
    }

    /// 解除目标锁定。
    pub fn clear_lock(&mut self) {
        self.locked_target = None;
    }

    /// 触发额外震屏脉冲。
    pub fn add_shake(&mut self, intensity: f32) {
        if intensity.is_finite() && intensity > 0.0 {
            let max_shake = sanitize_positive(self.config.max_shake, 3.0);
            self.shake_intensity = self.shake_intensity.max(intensity).min(max_shake);
        }
    }

    /// 立即清空残余震屏。
    pub fn clear_shake(&mut self) {
        self.shake_intensity = 0.0;
    }

    /// 传送、重生或场景切换时立即对齐锚点与姿态，并清空震屏与重置弹簧臂。
    pub fn snap_to(&mut self, focus: Vec3, yaw_rad: f32, pitch_rad: f32) {
        self.focus = sanitize_vec3(focus, self.focus);
        self.set_angles(yaw_rad, pitch_rad);
        self.spring_arm.snap_to_desired();
        self.clear_shake();
        self.last_applied_shoulder = Vec3::ZERO;
    }

    /// PIE 退出或场景重建时彻底清空运行时状态（锚点、角度、锁定目标、弹簧臂与震屏零残留）。
    pub fn reset_for_pie(&mut self) {
        self.focus = Vec3::ZERO;
        self.yaw_rad = self.initial_yaw_rad;
        self.pitch_rad = self.initial_pitch_rad;
        self.locked_target = None;
        self.spring_arm.reset_for_pie();
        self.shake_intensity = 0.0;
        self.shake_phase = 0.0;
        self.last_applied_shoulder = Vec3::ZERO;
    }

    /// 推进一帧第三人称锁定/越肩相机解算，返回可直接提交渲染与 UI 3D 投影的 [`CameraState`]。
    pub fn update(
        &mut self,
        anchor_target: Vec3,
        delta_seconds: f32,
        query: &dyn CameraObstacleQuery,
    ) -> CameraState {
        let dt = sanitize_dt(delta_seconds);
        let speed = sanitize_positive(self.config.focus_smoothing_speed, 12.0);
        let blend = (1.0 - (-speed * dt).exp()).clamp(0.0, 1.0);

        let safe_anchor = sanitize_vec3(anchor_target, self.focus);
        let deadzoned = apply_camera_deadzone(
            self.focus,
            safe_anchor,
            self.config.deadzone_xz,
            self.config.deadzone_y,
        );
        self.focus = self.focus.lerp(deadzoned, blend);

        if let Some(lock_pos) = self.locked_target {
            let to_target = lock_pos - self.focus;
            if to_target.is_finite() && to_target.length_squared() > 1e-8 {
                let desired_arm = -to_target.normalize();
                let horiz = desired_arm.x.hypot(desired_arm.z);
                if horiz > 1e-5 {
                    let desired_yaw = desired_arm.x.atan2(desired_arm.z);
                    let yaw_diff = wrap_angle_pi(desired_yaw - self.yaw_rad);
                    let max_yaw_step = sanitize_positive(self.config.max_yaw_speed_rad, 6.0) * dt;
                    self.yaw_rad =
                        wrap_angle_pi(self.yaw_rad + yaw_diff.clamp(-max_yaw_step, max_yaw_step));
                }

                let desired_pitch = self.clamp_pitch(desired_arm.y.clamp(-1.0, 1.0).asin());
                let pitch_diff = desired_pitch - self.pitch_rad;
                let max_pitch_step = sanitize_positive(self.config.max_pitch_speed_rad, 5.0) * dt;
                let next_pitch = self.pitch_rad + pitch_diff.clamp(-max_pitch_step, max_pitch_step);
                self.pitch_rad = self.clamp_pitch(next_pitch);
            }
        }

        let (sin_y, cos_y) = self.yaw_rad.sin_cos();
        let (sin_p, cos_p) = self.pitch_rad.sin_cos();
        let arm_dir = Vec3::new(sin_y * cos_p, sin_p, cos_y * cos_p);
        let camera_right = Vec3::new(cos_y, 0.0, -sin_y);

        let (cam_pos, applied_shoulder) = self.spring_arm.resolve_with_shoulder(
            self.focus,
            arm_dir,
            camera_right,
            self.config.shoulder_offset,
            dt,
            query,
        );
        self.last_applied_shoulder = applied_shoulder;

        if self.shake_intensity > 1e-4 {
            let freq = sanitize_positive(self.config.shake_frequency, 42.0);
            let decay = sanitize_positive(self.config.shake_decay, 4.5);
            self.shake_phase += dt * freq;
            if self.shake_phase > TAU * 64.0 {
                self.shake_phase -= TAU * 64.0;
            }
            self.shake_intensity = (self.shake_intensity - decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }

        let shake = compute_harmonic_shake(
            self.shake_intensity,
            self.shake_phase,
            self.config.vertical_shake_ratio,
        );
        let final_pos = cam_pos + shake;
        let final_target = self.focus + applied_shoulder + shake;
        let near = sanitize_positive(self.config.near, 0.1);
        let far = sanitize_positive(self.config.far, 200.0).max(near + 0.1);

        CameraState {
            position: final_pos.to_array(),
            target: final_target.to_array(),
            up: [0.0, 1.0, 0.0],
            near,
            far,
            projection: CameraProjection::Perspective {
                fov_y_rad: sanitize_positive(self.config.fov_y_rad, FRAC_PI_4),
            },
        }
    }

    #[inline]
    fn clamp_pitch(&self, pitch_rad: f32) -> f32 {
        clamp_lock_on_pitch(pitch_rad).clamp(self.config.min_pitch_rad, self.config.max_pitch_rad)
    }
}

/// 使用固定步长插值因子 `alpha` 合成平滑的 [`CameraTarget`]，根除高刷微抖动。
#[must_use]
pub fn interpolate_camera_target(
    prev_focus: Vec3,
    cur_focus: Vec3,
    offset: Vec3,
    shake_intensity: f32,
    alpha: f32,
) -> CameraTarget {
    let t = if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let a = sanitize_vec3(prev_focus, Vec3::ZERO);
    let b = sanitize_vec3(cur_focus, a);
    CameraTarget {
        focus: a.lerp(b, t),
        offset: sanitize_vec3(offset, FollowCameraConfig::default().default_offset),
        shake_intensity: if shake_intensity.is_finite() && shake_intensity > 0.0 {
            shake_intensity
        } else {
            0.0
        },
    }
}

/// 相机在渲染管线中的角色分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CameraRole {
    /// 主视口相机（按最高优先级择优）。
    #[default]
    Primary,
    /// 辅助相机（小地图、画中画、编辑器辅助视口等）。
    Secondary,
}

/// 挂载在 ECS 相机实体上的渲染相机组件。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderCamera {
    /// 相机角色（主相机或辅助相机）。
    pub role: CameraRole,
    /// 是否激活参与本帧提取。
    pub active: bool,
    /// 优先级（数值越大越优先）。
    pub priority: i32,
    /// 该相机可见的 32 位渲染层掩码（向后兼容旧版 [`RenderLayer`] 写法）。
    pub render_layers: RenderLayer,
    /// 该相机可见的 64 位 [`RenderLayerMask`] 渲染层掩码（与 `unbound-3d` GTAO/Pass 层掩码契约对齐）。
    pub layer_mask: RenderLayerMask,
    /// 透视或正交投影参数。
    pub projection: CameraProjection,
    /// 近裁剪面距离。
    pub near: f32,
    /// 远裁剪面距离。
    pub far: f32,
    /// 局部前向注视偏移（当 `look_at` 为 `None` 时沿相机旋转施加该偏移计算注视点）。
    pub local_look_offset: Vec3,
    /// 可选显式世界空间注视目标（`Some` 时覆盖 `local_look_offset`）。
    pub look_at: Option<Vec3>,
    /// 世界上轴方向。
    pub up: Vec3,
}

impl Default for RenderCamera {
    fn default() -> Self {
        Self::primary()
    }
}

impl RenderCamera {
    /// 构造默认透视主相机。
    #[must_use]
    pub fn primary() -> Self {
        Self {
            role: CameraRole::Primary,
            active: true,
            priority: 0,
            render_layers: RenderLayer::ALL,
            layer_mask: RenderLayerMask::ALL,
            projection: CameraProjection::default(),
            near: 0.1,
            far: 200.0,
            local_look_offset: Vec3::NEG_Z,
            look_at: None,
            up: Vec3::Y,
        }
    }

    /// 构造默认透视辅助相机。
    #[must_use]
    pub fn secondary(priority: i32) -> Self {
        Self {
            role: CameraRole::Secondary,
            priority,
            ..Self::primary()
        }
    }

    /// 设置显式世界空间注视目标。
    #[must_use]
    pub const fn with_look_at(mut self, target: Vec3) -> Self {
        self.look_at = Some(target);
        self
    }

    /// 设置相机优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// 设置相机可见 32 位渲染层掩码（同步升宽至 64 位 [`RenderLayerMask`]）。
    #[must_use]
    pub const fn with_render_layers(mut self, layers: RenderLayer) -> Self {
        self.render_layers = layers;
        self.layer_mask = RenderLayerMask::from_raw(layers.bits() as u64);
        self
    }

    /// 设置相机可见 64 位 [`RenderLayerMask`] 渲染层掩码（低 32 位同步镜像至 `render_layers`）。
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: RenderLayerMask) -> Self {
        self.layer_mask = layer_mask;
        self.render_layers = RenderLayer::from_bits(layer_mask.raw() as u32);
        self
    }

    /// 解析相机生效的 64 位 [`RenderLayerMask`]（优先保留显式 64 位配置，兼容直接修改 `render_layers`）。
    #[inline]
    #[must_use]
    pub const fn effective_layer_mask(&self) -> RenderLayerMask {
        if self.layer_mask.raw() != RenderLayerMask::ALL.raw() {
            self.layer_mask
        } else if self.render_layers.bits() != RenderLayer::ALL.bits() {
            RenderLayerMask::from_raw(self.render_layers.bits() as u64)
        } else {
            RenderLayerMask::ALL
        }
    }

    /// 设置投影模式。
    #[must_use]
    pub const fn with_projection(mut self, projection: CameraProjection) -> Self {
        self.projection = projection;
        self
    }

    /// 设置近远裁剪面。
    #[must_use]
    pub const fn with_clip_planes(mut self, near: f32, far: f32) -> Self {
        self.near = near;
        self.far = far;
        self
    }
}

/// 经 `RenderExtract` 插值提取后的单台相机快照。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExtractedCamera {
    /// 来源 ECS 实体（由独立控制器注入时为 `None`）。
    pub entity: Option<Entity>,
    /// 相机角色。
    pub role: CameraRole,
    /// 相机优先级。
    pub priority: i32,
    /// 相机可见 32 位渲染层掩码（向后兼容）。
    pub render_layers: RenderLayer,
    /// 相机可见 64 位 [`RenderLayerMask`] 渲染层掩码（透传至 `RetainedRenderWorld` 与 `ViewportBridge`）。
    pub layer_mask: RenderLayerMask,
    /// 直接供 `unbound-3d-core` / `unbound-3d-host` 消费的 [`CameraState`]。
    pub state: CameraState,
}

/// 帧末提取的主/辅相机集合资源（存放于 `unbound-engine-core::Resources`）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtractedCameras {
    /// 本帧生效的主相机（按最高优先级择优）。
    pub primary: Option<ExtractedCamera>,
    /// 本帧全部激活辅助相机（按优先级降序、实体位序升序确定性排列）。
    pub secondary: Vec<ExtractedCamera>,
}

impl ExtractedCameras {
    /// 返回主相机的 [`CameraState`] 快照（若存在）。
    #[inline]
    #[must_use]
    pub fn primary_state(&self) -> Option<CameraState> {
        self.primary.map(|c| c.state)
    }

    /// 返回主相机生效的 64 位 [`RenderLayerMask`]（若存在）。
    #[inline]
    #[must_use]
    pub fn primary_layer_mask(&self) -> Option<RenderLayerMask> {
        self.primary.map(|c| c.layer_mask)
    }

    /// 返回本帧提取到的相机总数（主相机 + 辅助相机）。
    #[inline]
    #[must_use]
    pub fn total_count(&self) -> usize {
        usize::from(self.primary.is_some()) + self.secondary.len()
    }

    /// PIE 退出或场景重建时清空本帧提取的主/辅相机缓存（零残留）。
    pub fn reset_for_pie(&mut self) {
        self.primary = None;
        self.secondary.clear();
    }
}

/// 从 ECS 世界确定性提取全部激活的主/辅相机，并按 `alpha` 执行 `PreviousTransform` 插值。
#[must_use]
pub fn extract_cameras(world: &World, alpha: f32) -> ExtractedCameras {
    let safe_alpha = if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        1.0
    };

    let entities = world.query_entities_sorted::<&RenderCamera>();
    let mut primaries: Vec<ExtractedCamera> = Vec::new();
    let mut secondaries: Vec<ExtractedCamera> = Vec::new();

    for entity in entities {
        let Ok(cam_ref) = world.get::<RenderCamera>(entity) else {
            continue;
        };
        if !cam_ref.active {
            continue;
        }
        let cam = *cam_ref;
        drop(cam_ref);

        let transform = resolve_camera_transform(world, entity, safe_alpha);
        let position = sanitize_vec3(transform.translation, Vec3::new(0.0, 1.5, 4.0));
        let target = if let Some(explicit) = cam.look_at {
            sanitize_vec3(explicit, Vec3::ZERO)
        } else {
            let local_off = if cam.local_look_offset.is_finite()
                && cam.local_look_offset.length_squared() > 1e-8
            {
                cam.local_look_offset
            } else {
                Vec3::NEG_Z
            };
            position + transform.rotation * local_off
        };
        let up = if cam.up.is_finite() && cam.up.length_squared() > 1e-8 {
            cam.up.normalize()
        } else {
            Vec3::Y
        };
        let near = sanitize_positive(cam.near, 0.1);
        let far = sanitize_positive(cam.far, 200.0).max(near + 0.1);

        let effective_mask = cam.effective_layer_mask();
        let extracted = ExtractedCamera {
            entity: Some(entity),
            role: cam.role,
            priority: cam.priority,
            render_layers: cam.render_layers,
            layer_mask: effective_mask,
            state: CameraState {
                position: position.to_array(),
                target: target.to_array(),
                up: up.to_array(),
                near,
                far,
                projection: cam.projection,
            },
        };

        match cam.role {
            CameraRole::Primary => primaries.push(extracted),
            CameraRole::Secondary => secondaries.push(extracted),
        }
    }

    primaries.sort_by_key(|c| {
        (
            Reverse(c.priority),
            c.entity.map_or(u64::MAX, |e| e.to_bits().get()),
        )
    });
    secondaries.sort_by_key(|c| {
        (
            Reverse(c.priority),
            c.entity.map_or(u64::MAX, |e| e.to_bits().get()),
        )
    });

    ExtractedCameras {
        primary: primaries.into_iter().next(),
        secondary: secondaries,
    }
}

fn resolve_camera_transform(world: &World, entity: Entity, alpha: f32) -> Transform {
    let has_parent = world.get::<Parent>(entity).is_ok();
    let global = world.get::<GlobalTransform>(entity).ok().map(|g| *g);
    let local = world.get::<Transform>(entity).ok().map(|t| *t);
    let prev = world.get::<PreviousTransform>(entity).ok().map(|p| p.0);

    if !has_parent
        && let Some(prev_t) = prev
        && let Some(cur_t) = local.or_else(|| global.map(|g| g.to_transform()))
    {
        return prev_t.lerp(cur_t, alpha);
    }

    if let Some(g) = global {
        return g.to_transform();
    }
    local.unwrap_or(Transform::IDENTITY)
}

fn compute_harmonic_shake(intensity: f32, phase: f32, vertical_shake_ratio: f32) -> Vec3 {
    let s = intensity.max(0.0);
    // 采用平滑非线性幅度曲线，使余震收敛更自然且保持随强度单调变化。
    let amp = s * (0.4 + 0.6 * s.min(1.0));
    let shake_x = (phase.sin() + 0.35 * (phase * 2.13).sin()) * amp;
    let shake_z = ((phase * 1.37).cos() + 0.30 * (phase * 2.71).sin()) * amp;
    let vertical_ratio = vertical_shake_ratio.clamp(0.0, 1.0);
    let shake_y = (phase * 1.91).sin() * amp * vertical_ratio;
    Vec3::new(shake_x, shake_y, shake_z)
}

fn wrap_angle_pi(angle_rad: f32) -> f32 {
    if !angle_rad.is_finite() {
        return 0.0;
    }
    let mut a = (angle_rad + PI).rem_euclid(TAU) - PI;
    if a <= -PI {
        a += TAU;
    }
    a
}

fn sanitize_dt(delta_seconds: f32) -> f32 {
    if delta_seconds.is_finite() && delta_seconds > 0.0 {
        delta_seconds.min(0.25)
    } else {
        0.0
    }
}

fn sanitize_positive(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        fallback
    }
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_shake(value: f32, max_shake: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value.min(max_shake)
    } else {
        0.0
    }
}

fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}
