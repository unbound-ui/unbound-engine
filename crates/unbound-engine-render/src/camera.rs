//! 平滑跟随相机与多频谐波震屏控制器。

use unbound_3d_core::{CameraProjection, CameraState};
use unbound_engine_core::{CameraTarget, Vec3};

/// 震屏脉冲预设档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShakePreset {
    /// 轻度受击反馈（普通碰撞或小型受击）。
    LightHit,
    /// 重度受击反馈（精英怪击中或玩家受伤）。
    HeavyHit,
    /// 终极冲击反馈（Boss 技能落地或大型清屏）。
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

/// 跟随相机的阻尼、投影与震屏配置参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraConfig {
    /// 默认相机相对注视点的偏移。
    pub default_offset: Vec3,
    /// 指数阻尼追随速度系数（越大越贴合目标）。
    pub smoothing_speed: f32,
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
            shake_decay: 4.5,
            max_shake: 3.0,
            shake_frequency: 42.0,
            vertical_shake_ratio: 0.35,
            fov_y_rad: std::f32::consts::FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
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

    /// 立即清空残余震屏（用于暂停、升级选卡与重开静默）。
    pub fn clear_shake(&mut self) {
        self.shake_intensity = 0.0;
    }

    /// 按帧耗时平滑追随目标并严格单调衰减震屏。
    pub fn update(&mut self, target: CameraTarget, delta_seconds: f32) {
        let dt = sanitize_dt(delta_seconds);
        let speed = sanitize_positive(self.config.smoothing_speed, 10.0);
        let blend = (1.0 - (-speed * dt).exp()).clamp(0.0, 1.0);

        let safe_focus = sanitize_vec3(target.focus, self.focus);
        let safe_offset = sanitize_vec3(target.offset, self.offset);
        self.focus = self.focus.lerp(safe_focus, blend);
        self.offset = self.offset.lerp(safe_offset, blend);

        let max_shake = sanitize_positive(self.config.max_shake, 3.0);
        let incoming_shake = sanitize_shake(target.shake_intensity, max_shake);
        self.shake_intensity = self.shake_intensity.max(incoming_shake);

        if self.shake_intensity > 1e-4 {
            let freq = sanitize_positive(self.config.shake_frequency, 42.0);
            let decay = sanitize_positive(self.config.shake_decay, 4.5);
            self.shake_phase += dt * freq;
            // 回绕相位避免长时间运行后浮点精度劣化。
            if self.shake_phase > std::f32::consts::TAU * 64.0 {
                self.shake_phase -= std::f32::consts::TAU * 64.0;
            }
            self.shake_intensity = (self.shake_intensity - decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }
    }

    /// 输出供 `unbound-3d-core` / `unbound-3d-host` 消费的 [`CameraState`]。
    #[must_use]
    pub fn camera_state(&self) -> CameraState {
        let s = self.shake_intensity.max(0.0);
        // 采用平滑非线性幅度曲线，使余震收敛更自然且保持随强度单调变化。
        let amp = s * (0.4 + 0.6 * s.min(1.0));
        let p = self.shake_phase;

        let shake_x = (p.sin() + 0.35 * (p * 2.13).sin()) * amp;
        let shake_z = ((p * 1.37).cos() + 0.30 * (p * 2.71).sin()) * amp;
        let vertical_ratio = self.config.vertical_shake_ratio.clamp(0.0, 1.0);
        let shake_y = (p * 1.91).sin() * amp * vertical_ratio;

        let focus = self.focus + Vec3::new(shake_x, shake_y, shake_z);
        let position = focus + self.offset;

        CameraState {
            position: position.to_array(),
            target: focus.to_array(),
            up: [0.0, 1.0, 0.0],
            near: sanitize_positive(self.config.near, 0.1),
            far: sanitize_positive(self.config.far, 200.0),
            projection: CameraProjection::Perspective {
                fov_y_rad: sanitize_positive(self.config.fov_y_rad, std::f32::consts::FRAC_PI_4),
            },
        }
    }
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
