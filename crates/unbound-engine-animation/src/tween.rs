//! 封闭强类型 `TweenTarget` 补间系统：纯 CPU 确定性固定步长推进，无字符串反射。

use std::f32::consts::{FRAC_PI_2, PI};

use glam::{Quat, Vec3, Vec4};
use unbound_engine_core::Transform;

use crate::error::AnimationError;
use crate::skeleton::slerp_shortest_arc;

/// 常见纯函数缓动曲线枚举（纯 `f32 -> f32` 确定性求值）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ease {
    /// 线性匀速。
    #[default]
    Linear,
    /// 二次缓入。
    QuadIn,
    /// 二次缓出。
    QuadOut,
    /// 二次缓入缓出。
    QuadInOut,
    /// 三次缓入。
    CubicIn,
    /// 三次缓出。
    CubicOut,
    /// 三次缓入缓出。
    CubicInOut,
    /// 正弦缓入。
    SineIn,
    /// 正弦缓出。
    SineOut,
    /// 正弦缓入缓出。
    SineInOut,
    /// 指数缓入。
    ExpoIn,
    /// 指数缓出。
    ExpoOut,
    /// 过冲回弹缓出。
    BackOut,
}

impl Ease {
    /// 在归一化进度 `t ∈ [0.0, 1.0]` 上计算缓动值。
    #[must_use]
    pub fn sample(self, t: f32) -> f32 {
        let x = t.clamp(0.0, 1.0);
        match self {
            Self::Linear => x,
            Self::QuadIn => x * x,
            Self::QuadOut => 1.0 - (1.0 - x) * (1.0 - x),
            Self::QuadInOut => {
                if x < 0.5 {
                    2.0 * x * x
                } else {
                    1.0 - (-2.0 * x + 2.0).powi(2) * 0.5
                }
            }
            Self::CubicIn => x * x * x,
            Self::CubicOut => 1.0 - (1.0 - x).powi(3),
            Self::CubicInOut => {
                if x < 0.5 {
                    4.0 * x * x * x
                } else {
                    1.0 - (-2.0 * x + 2.0).powi(3) * 0.5
                }
            }
            Self::SineIn => 1.0 - (x * FRAC_PI_2).cos(),
            Self::SineOut => (x * FRAC_PI_2).sin(),
            Self::SineInOut => -((PI * x).cos() - 1.0) * 0.5,
            Self::ExpoIn => {
                if x <= 0.0 {
                    0.0
                } else {
                    2.0_f32.powf(10.0 * x - 10.0)
                }
            }
            Self::ExpoOut => {
                if x >= 1.0 {
                    1.0
                } else {
                    1.0 - 2.0_f32.powf(-10.0 * x)
                }
            }
            Self::BackOut => {
                let c1 = 1.70158_f32;
                let c3 = c1 + 1.0;
                1.0 + c3 * (x - 1.0).powi(3) + c1 * (x - 1.0).powi(2)
            }
        }
    }
}

/// 补间循环与往返模式。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TweenLoopMode {
    /// 单次播放，结束后停留在终点。
    #[default]
    Once,
    /// 从头循环；`max_loops` 为 `None` 表示无限循环。
    Loop {
        /// 可选最大循环次数。
        max_loops: Option<u32>,
    },
    /// 往返循环（0 -> 1 -> 0）；`max_half_cycles` 为 `None` 表示无限往返。
    PingPong {
        /// 可选最大半周期数（2 表示完整往返一次）。
        max_half_cycles: Option<u32>,
    },
}

/// 封闭强类型补间目标枚举，彻底规避字符串反射的脆弱性与运行时拼写错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TweenTarget {
    /// 驱动实体 `Transform::translation`（期望 `TweenValue::Vec3`）。
    Translation,
    /// 驱动实体 `Transform::rotation`（期望 `TweenValue::Quat`）。
    Rotation,
    /// 驱动实体 `Transform::scale`（期望 `TweenValue::Vec3`）。
    Scale,
    /// 驱动实体等比缩放（期望 `TweenValue::Scalar`）。
    UniformScale,
    /// 驱动材质不透明度（期望 `TweenValue::Scalar`）。
    MaterialOpacity,
    /// 驱动材质自发光强度（期望 `TweenValue::Scalar`）。
    MaterialEmissiveIntensity,
    /// 驱动材质基础色 RGBA（期望 `TweenValue::Vec4`）。
    MaterialBaseColor,
    /// 驱动材质粗糙度（期望 `TweenValue::Scalar`）。
    MaterialRoughness,
    /// 驱动材质金属度（期望 `TweenValue::Scalar`）。
    MaterialMetallic,
    /// 驱动动画层混合权重（期望 `TweenValue::Scalar`）。
    LayerWeight(usize),
}

impl TweenTarget {
    /// 返回该目标期望的值类型英文名。
    #[must_use]
    pub const fn expected_value_kind(self) -> &'static str {
        match self {
            Self::Translation | Self::Scale => "Vec3",
            Self::Rotation => "Quat",
            Self::MaterialBaseColor => "Vec4",
            Self::UniformScale
            | Self::MaterialOpacity
            | Self::MaterialEmissiveIntensity
            | Self::MaterialRoughness
            | Self::MaterialMetallic
            | Self::LayerWeight(_) => "Scalar",
        }
    }
}

/// 强类型补间值。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TweenValue {
    /// 标量浮点值。
    Scalar(f32),
    /// 三维向量值。
    Vec3(Vec3),
    /// 四维向量 / RGBA 颜色值。
    Vec4(Vec4),
    /// 旋转四元数（插值时自动走最短弧并归一化）。
    Quat(Quat),
}

impl TweenValue {
    /// 返回值类型英文名。
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Scalar(_) => "Scalar",
            Self::Vec3(_) => "Vec3",
            Self::Vec4(_) => "Vec4",
            Self::Quat(_) => "Quat",
        }
    }

    /// 在同类起止值间按系数 `t` 插值（不强制截断 `t` 以支持 `BackOut` 过冲曲线）。
    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        match (self, other) {
            (Self::Scalar(a), Self::Scalar(b)) => Self::Scalar(a + (b - a) * t),
            (Self::Vec3(a), Self::Vec3(b)) => Self::Vec3(a + (b - a) * t),
            (Self::Vec4(a), Self::Vec4(b)) => Self::Vec4(a + (b - a) * t),
            (Self::Quat(a), Self::Quat(b)) => Self::Quat(slerp_shortest_arc(a, b, t)),
            _ => self,
        }
    }
}

/// 纯 CPU 材质补间参数组件，供上层渲染桥接读取而无需依赖 GPU。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MaterialTweenParams {
    /// 不透明度 `[0.0, 1.0]`。
    pub opacity: f32,
    /// 自发光强度。
    pub emissive_intensity: f32,
    /// 基础色 RGBA。
    pub base_color: Vec4,
    /// 粗糙度 `[0.0, 1.0]`。
    pub roughness: f32,
    /// 金属度 `[0.0, 1.0]`。
    pub metallic: f32,
}

impl Default for MaterialTweenParams {
    fn default() -> Self {
        Self {
            opacity: 1.0,
            emissive_intensity: 0.0,
            base_color: Vec4::ONE,
            roughness: 0.5,
            metallic: 0.0,
        }
    }
}

/// 单个确定性补间任务。
#[derive(Debug, Clone, PartialEq)]
pub struct Tween {
    /// 封闭强类型目标。
    target: TweenTarget,
    /// 起始值。
    from: TweenValue,
    /// 结束值。
    to: TweenValue,
    /// 单周期时长（秒）。
    duration: f32,
    /// 缓动曲线。
    ease: Ease,
    /// 循环/往返模式。
    loop_mode: TweenLoopMode,
    /// 累计推进时间（秒）。
    elapsed: f32,
    /// 是否已完成。
    finished: bool,
}

impl Tween {
    /// 构造并校验类型匹配与时长的强类型补间。
    pub fn new(
        target: TweenTarget,
        from: TweenValue,
        to: TweenValue,
        duration: f32,
        ease: Ease,
        loop_mode: TweenLoopMode,
    ) -> Result<Self, AnimationError> {
        if !duration.is_finite() || duration <= 0.0 {
            return Err(AnimationError::InvalidTweenDuration(duration));
        }
        let expected = target.expected_value_kind();
        if from.kind_name() != expected {
            return Err(AnimationError::TweenValueTypeMismatch {
                expected,
                actual: from.kind_name(),
            });
        }
        if to.kind_name() != expected {
            return Err(AnimationError::TweenValueTypeMismatch {
                expected,
                actual: to.kind_name(),
            });
        }
        Ok(Self {
            target,
            from,
            to,
            duration,
            ease,
            loop_mode,
            elapsed: 0.0,
            finished: false,
        })
    }

    /// 返回补间目标。
    #[must_use]
    pub const fn target(&self) -> TweenTarget {
        self.target
    }

    /// 返回补间是否已完成。
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// 返回当前归一化线性进度 `[0.0, 1.0]`（含循环与往返折算）。
    #[must_use]
    pub fn progress(&self) -> f32 {
        let cycles = self.elapsed / self.duration;
        match self.loop_mode {
            TweenLoopMode::Once => cycles.clamp(0.0, 1.0),
            TweenLoopMode::Loop { max_loops } => {
                if let Some(limit) = max_loops
                    && self.elapsed >= self.duration * (limit as f32)
                {
                    return 1.0;
                }
                cycles.fract()
            }
            TweenLoopMode::PingPong { max_half_cycles } => {
                if let Some(limit) = max_half_cycles
                    && self.elapsed >= self.duration * (limit as f32)
                {
                    return if limit.is_multiple_of(2) { 0.0 } else { 1.0 };
                }
                let half_index = cycles.floor() as u64;
                let frac = cycles.fract();
                if half_index.is_multiple_of(2) {
                    frac
                } else {
                    1.0 - frac
                }
            }
        }
    }

    /// 计算当前补间输出值。
    #[must_use]
    pub fn current_value(&self) -> TweenValue {
        let eased = self.ease.sample(self.progress());
        self.from.lerp(self.to, eased)
    }

    /// 按固定步长 `dt` 确定性推进补间并返回当前值。
    pub fn advance(&mut self, dt: f32) -> TweenValue {
        if !self.finished && dt.is_finite() && dt > 0.0 {
            self.elapsed += dt;
            match self.loop_mode {
                TweenLoopMode::Once => {
                    if self.elapsed >= self.duration {
                        self.elapsed = self.duration;
                        self.finished = true;
                    }
                }
                TweenLoopMode::Loop { max_loops } => {
                    if let Some(limit) = max_loops {
                        let max_time = self.duration * (limit as f32);
                        if self.elapsed >= max_time {
                            self.elapsed = max_time;
                            self.finished = true;
                        }
                    }
                }
                TweenLoopMode::PingPong { max_half_cycles } => {
                    if let Some(limit) = max_half_cycles {
                        let max_time = self.duration * (limit as f32);
                        if self.elapsed >= max_time {
                            self.elapsed = max_time;
                            self.finished = true;
                        }
                    }
                }
            }
        }
        self.current_value()
    }

    /// 重置补间进度至初始状态。
    pub fn reset(&mut self) {
        self.elapsed = 0.0;
        self.finished = false;
    }
}

/// ECS 补间播放器组件，按注册顺序确定性推进并应用强类型补间。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct TweenPlayer {
    /// 活跃补间队列。
    tweens: Vec<Tween>,
}

impl TweenPlayer {
    /// 创建空补间播放器。
    #[must_use]
    pub const fn new() -> Self {
        Self { tweens: Vec::new() }
    }

    /// 注册一个补间任务。
    pub fn add(&mut self, tween: Tween) {
        self.tweens.push(tween);
    }

    /// 返回当前补间列表切片。
    #[must_use]
    pub fn tweens(&self) -> &[Tween] {
        &self.tweens
    }

    /// 按固定步长确定性推进全部补间。
    pub fn advance_all(&mut self, dt: f32) {
        for tween in &mut self.tweens {
            tween.advance(dt);
        }
    }

    /// 将变换类补间结果写回 `Transform`，返回是否有改动。
    pub fn apply_to_transform(&self, transform: &mut Transform) -> bool {
        let mut changed = false;
        for tween in &self.tweens {
            match (tween.target(), tween.current_value()) {
                (TweenTarget::Translation, TweenValue::Vec3(v)) => {
                    transform.translation = v;
                    changed = true;
                }
                (TweenTarget::Rotation, TweenValue::Quat(q)) => {
                    transform.rotation = q;
                    changed = true;
                }
                (TweenTarget::Scale, TweenValue::Vec3(v)) => {
                    transform.scale = v;
                    changed = true;
                }
                (TweenTarget::UniformScale, TweenValue::Scalar(s)) => {
                    transform.scale = Vec3::splat(s);
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    /// 将材质类补间结果写回 `MaterialTweenParams`，返回是否有改动。
    pub fn apply_to_material(&self, material: &mut MaterialTweenParams) -> bool {
        let mut changed = false;
        for tween in &self.tweens {
            match (tween.target(), tween.current_value()) {
                (TweenTarget::MaterialOpacity, TweenValue::Scalar(v)) => {
                    material.opacity = v;
                    changed = true;
                }
                (TweenTarget::MaterialEmissiveIntensity, TweenValue::Scalar(v)) => {
                    material.emissive_intensity = v;
                    changed = true;
                }
                (TweenTarget::MaterialBaseColor, TweenValue::Vec4(v)) => {
                    material.base_color = v;
                    changed = true;
                }
                (TweenTarget::MaterialRoughness, TweenValue::Scalar(v)) => {
                    material.roughness = v;
                    changed = true;
                }
                (TweenTarget::MaterialMetallic, TweenValue::Scalar(v)) => {
                    material.metallic = v;
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    /// 重置队列内全部补间任务进度（保留任务定义，供 PIE 退出复位使用）。
    pub fn reset_all(&mut self) {
        for tween in &mut self.tweens {
            tween.reset();
        }
    }

    /// 清空全部补间任务。
    pub fn clear(&mut self) {
        self.tweens.clear();
    }

    /// 清理已完成的补间任务。
    pub fn prune_finished(&mut self) {
        self.tweens.retain(|t| !t.is_finished());
    }
}

#[cfg(test)]
mod tests {
    use glam::{Quat, Vec3, Vec4};
    use unbound_engine_core::Transform;

    use crate::error::AnimationError;

    use super::{
        Ease, MaterialTweenParams, Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue,
    };

    #[test]
    fn tween_rejects_mismatched_value_type_and_non_positive_duration() {
        let bad_type = Tween::new(
            TweenTarget::Translation,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        );
        assert!(matches!(
            bad_type,
            Err(AnimationError::TweenValueTypeMismatch {
                expected: "Vec3",
                actual: "Scalar"
            })
        ));

        let bad_dur = Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            0.0,
            Ease::Linear,
            TweenLoopMode::Once,
        );
        assert!(matches!(
            bad_dur,
            Err(AnimationError::InvalidTweenDuration(_))
        ));
    }

    #[test]
    fn tween_fixed_step_deterministic_with_ping_pong_and_easing() {
        let mut tween = match Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            1.0,
            Ease::QuadIn,
            TweenLoopMode::PingPong {
                max_half_cycles: Some(2),
            },
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid tween: {err}"),
        };

        // 0.5s 时 QuadIn(0.5) = 0.25。
        let v_half = tween.advance(0.5);
        assert_eq!(v_half, TweenValue::Scalar(0.25));
        assert!(!tween.is_finished());

        // 1.5s 时往返折返至进度 0.5，QuadIn(0.5) = 0.25。
        let v_back = tween.advance(1.0);
        assert_eq!(v_back, TweenValue::Scalar(0.25));
        assert!(!tween.is_finished());

        // 2.0s 时完成 2 个半周期，停回起点 0.0。
        let v_end = tween.advance(0.5);
        assert_eq!(v_end, TweenValue::Scalar(0.0));
        assert!(tween.is_finished());
    }

    #[test]
    fn tween_player_drives_transform_and_material_deterministically() {
        let mut player = TweenPlayer::new();
        let t_pos = match Tween::new(
            TweenTarget::Translation,
            TweenValue::Vec3(Vec3::ZERO),
            TweenValue::Vec3(Vec3::new(0.0, 10.0, 0.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid translation tween: {err}"),
        };
        let t_rot = match Tween::new(
            TweenTarget::Rotation,
            TweenValue::Quat(Quat::from_rotation_y(0.0)),
            TweenValue::Quat(-Quat::from_rotation_y(1.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid rotation tween: {err}"),
        };
        let t_color = match Tween::new(
            TweenTarget::MaterialBaseColor,
            TweenValue::Vec4(Vec4::new(0.0, 0.0, 0.0, 1.0)),
            TweenValue::Vec4(Vec4::new(1.0, 0.5, 0.25, 1.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid color tween: {err}"),
        };

        player.add(t_pos);
        player.add(t_rot);
        player.add(t_color);
        player.advance_all(0.5);

        let mut transform = Transform::IDENTITY;
        let mut material = MaterialTweenParams::default();
        assert!(player.apply_to_transform(&mut transform));
        assert!(player.apply_to_material(&mut material));

        assert!((transform.translation - Vec3::new(0.0, 5.0, 0.0)).length() < 1e-5);
        let expected_q = Quat::from_rotation_y(0.5);
        assert!((transform.rotation.dot(expected_q).abs() - 1.0).abs() < 1e-5);
        assert!((material.base_color - Vec4::new(0.5, 0.25, 0.125, 1.0)).length() < 1e-5);
    }
}
