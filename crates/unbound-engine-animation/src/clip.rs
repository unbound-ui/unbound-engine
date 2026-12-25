//! 动画剪辑、关键帧轨道采样（`STEP` / `LINEAR` / `CUBICSPLINE`）与确定性事件扫描。

use std::collections::BTreeMap;

use glam::{Quat, Vec3, Vec4};

use crate::error::AnimationError;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

/// glTF 2.0 动画采样插值模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Interpolation {
    /// 阶跃插值：保持前一关键帧值直至下一关键帧。
    Step,
    /// 线性插值：平移/缩放线性插值，旋转强制最短弧四元数球面插值。
    Linear,
    /// 三次埃尔米特样条插值：入/出切线严格乘以区段时长 `dt`。
    CubicSpline,
}

/// `Vec3` 关键帧三次样条三元组（入切线、值、出切线）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicVec3Keyframe {
    /// 入切线 $a_k$。
    pub in_tangent: Vec3,
    /// 关键帧值 $v_k$。
    pub value: Vec3,
    /// 出切线 $b_k$。
    pub out_tangent: Vec3,
}

/// `Quat` 关键帧三次样条三元组（以 `Vec4` 存放原始四元数分量与切线）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicQuatKeyframe {
    /// 入切线 $a_k$（xyzw）。
    pub in_tangent: Vec4,
    /// 关键帧值 $v_k$（xyzw）。
    pub value: Vec4,
    /// 出切线 $b_k$（xyzw）。
    pub out_tangent: Vec4,
}

/// `Vec3` 关键帧轨道（用于平移或缩放）。
#[derive(Debug, Clone, PartialEq)]
pub struct Vec3Track {
    /// 升序时间戳数组（秒）。
    times: Vec<f32>,
    /// 插值模式。
    interpolation: Interpolation,
    /// `Step`/`Linear` 值数组（`CubicSpline` 时为空）。
    values: Vec<Vec3>,
    /// `CubicSpline` 三元组数组（非 `CubicSpline` 时为空）。
    cubic: Vec<CubicVec3Keyframe>,
}

impl Vec3Track {
    /// 构造 `Step` 或 `Linear` 模式的 `Vec3` 轨道。
    pub fn new_linear_or_step(
        times: Vec<f32>,
        values: Vec<Vec3>,
        interpolation: Interpolation,
    ) -> Result<Self, AnimationError> {
        if interpolation == Interpolation::CubicSpline {
            return Err(AnimationError::InvalidAccessor {
                reason: "use new_cubic_spline for CUBICSPLINE Vec3Track".to_string(),
            });
        }
        if times.is_empty() || times.len() != values.len() {
            return Err(AnimationError::InvalidAccessor {
                reason: "Vec3Track times and values must be non-empty and equal length".to_string(),
            });
        }
        Ok(Self {
            times,
            interpolation,
            values,
            cubic: Vec::new(),
        })
    }

    /// 构造 `CubicSpline` 模式的 `Vec3` 轨道。
    pub fn new_cubic_spline(
        times: Vec<f32>,
        cubic: Vec<CubicVec3Keyframe>,
    ) -> Result<Self, AnimationError> {
        if times.is_empty() || times.len() != cubic.len() {
            return Err(AnimationError::InvalidAccessor {
                reason: "Vec3Track cubic keyframes must be non-empty and match times".to_string(),
            });
        }
        Ok(Self {
            times,
            interpolation: Interpolation::CubicSpline,
            values: Vec::new(),
            cubic,
        })
    }

    /// 返回轨道插值模式。
    #[must_use]
    pub const fn interpolation(&self) -> Interpolation {
        self.interpolation
    }

    /// 返回轨道最大时间戳。
    #[must_use]
    pub fn max_time(&self) -> f32 {
        self.times.last().copied().unwrap_or(0.0)
    }

    /// 在指定时间 `time` 采样 `Vec3` 值。
    #[must_use]
    pub fn sample(&self, time: f32) -> Vec3 {
        let len = self.times.len();
        if len == 0 {
            return Vec3::ZERO;
        }
        if len == 1 || time <= self.times[0] {
            return match self.interpolation {
                Interpolation::CubicSpline => self.cubic[0].value,
                Interpolation::Step | Interpolation::Linear => self.values[0],
            };
        }
        let last = len - 1;
        if time >= self.times[last] {
            return match self.interpolation {
                Interpolation::CubicSpline => self.cubic[last].value,
                Interpolation::Step | Interpolation::Linear => self.values[last],
            };
        }

        let (idx, dt, s) = find_segment(&self.times, time);
        match self.interpolation {
            Interpolation::Step => self.values[idx],
            Interpolation::Linear => self.values[idx].lerp(self.values[idx + 1], s),
            Interpolation::CubicSpline => {
                // 封死经典坑三：CUBICSPLINE 的入/出切线必须严格乘以区段时长 dt。
                let k0 = self.cubic[idx];
                let k1 = self.cubic[idx + 1];
                hermite_vec3(k0.value, k0.out_tangent, k1.value, k1.in_tangent, dt, s)
            }
        }
    }
}

/// `Quat` 关键帧轨道（用于旋转）。
#[derive(Debug, Clone, PartialEq)]
pub struct QuatTrack {
    /// 升序时间戳数组（秒）。
    times: Vec<f32>,
    /// 插值模式。
    interpolation: Interpolation,
    /// `Step`/`Linear` 单位四元数数组。
    values: Vec<Quat>,
    /// `CubicSpline` 三元组数组。
    cubic: Vec<CubicQuatKeyframe>,
}

impl QuatTrack {
    /// 构造 `Step` 或 `Linear` 模式的 `Quat` 轨道。
    pub fn new_linear_or_step(
        times: Vec<f32>,
        values: Vec<Quat>,
        interpolation: Interpolation,
    ) -> Result<Self, AnimationError> {
        if interpolation == Interpolation::CubicSpline {
            return Err(AnimationError::InvalidAccessor {
                reason: "use new_cubic_spline for CUBICSPLINE QuatTrack".to_string(),
            });
        }
        if times.is_empty() || times.len() != values.len() {
            return Err(AnimationError::InvalidAccessor {
                reason: "QuatTrack times and values must be non-empty and equal length".to_string(),
            });
        }
        let normalized = values.into_iter().map(normalize_quat_safe).collect();
        Ok(Self {
            times,
            interpolation,
            values: normalized,
            cubic: Vec::new(),
        })
    }

    /// 构造 `CubicSpline` 模式的 `Quat` 轨道。
    pub fn new_cubic_spline(
        times: Vec<f32>,
        cubic: Vec<CubicQuatKeyframe>,
    ) -> Result<Self, AnimationError> {
        if times.is_empty() || times.len() != cubic.len() {
            return Err(AnimationError::InvalidAccessor {
                reason: "QuatTrack cubic keyframes must be non-empty and match times".to_string(),
            });
        }
        Ok(Self {
            times,
            interpolation: Interpolation::CubicSpline,
            values: Vec::new(),
            cubic,
        })
    }

    /// 返回轨道插值模式。
    #[must_use]
    pub const fn interpolation(&self) -> Interpolation {
        self.interpolation
    }

    /// 返回轨道最大时间戳。
    #[must_use]
    pub fn max_time(&self) -> f32 {
        self.times.last().copied().unwrap_or(0.0)
    }

    /// 在指定时间 `time` 采样单位四元数。
    #[must_use]
    pub fn sample(&self, time: f32) -> Quat {
        let len = self.times.len();
        if len == 0 {
            return Quat::IDENTITY;
        }
        if len == 1 || time <= self.times[0] {
            return match self.interpolation {
                Interpolation::CubicSpline => {
                    normalize_quat_safe(Quat::from_vec4(self.cubic[0].value))
                }
                Interpolation::Step | Interpolation::Linear => normalize_quat_safe(self.values[0]),
            };
        }
        let last = len - 1;
        if time >= self.times[last] {
            return match self.interpolation {
                Interpolation::CubicSpline => {
                    normalize_quat_safe(Quat::from_vec4(self.cubic[last].value))
                }
                Interpolation::Step | Interpolation::Linear => {
                    normalize_quat_safe(self.values[last])
                }
            };
        }

        let (idx, dt, s) = find_segment(&self.times, time);
        match self.interpolation {
            Interpolation::Step => normalize_quat_safe(self.values[idx]),
            // 封死经典坑二：四元数线性插值强制最短弧取反并归一化。
            Interpolation::Linear => slerp_shortest_arc(self.values[idx], self.values[idx + 1], s),
            Interpolation::CubicSpline => {
                // 封死经典坑三与坑二：切线严格乘以 dt，并对结果四元数做安全归一化。
                let k0 = self.cubic[idx];
                let k1 = self.cubic[idx + 1];
                let v = hermite_vec4(k0.value, k0.out_tangent, k1.value, k1.in_tangent, dt, s);
                normalize_quat_safe(Quat::from_vec4(v))
            }
        }
    }
}

/// 单个关节的动画通道集合（缺失的子通道在采样时自动回退至骨骼默认 TRS）。
#[derive(Debug, Clone, PartialEq)]
pub struct JointChannel {
    /// 目标关节索引。
    pub joint_index: usize,
    /// 可选平移轨道。
    pub translation: Option<Vec3Track>,
    /// 可选旋转轨道。
    pub rotation: Option<QuatTrack>,
    /// 可选缩放轨道。
    pub scale: Option<Vec3Track>,
}

impl JointChannel {
    /// 创建空关节通道。
    #[must_use]
    pub const fn new(joint_index: usize) -> Self {
        Self {
            joint_index,
            translation: None,
            rotation: None,
            scale: None,
        }
    }

    /// 返回该关节通道的最大时间戳。
    #[must_use]
    pub fn max_time(&self) -> f32 {
        let mut max_t = 0.0_f32;
        if let Some(ref track) = self.translation {
            max_t = max_t.max(track.max_time());
        }
        if let Some(ref track) = self.rotation {
            max_t = max_t.max(track.max_time());
        }
        if let Some(ref track) = self.scale {
            max_t = max_t.max(track.max_time());
        }
        max_t
    }
}

/// 动画事件标记（按时间戳排序，在 `FixedUpdate` 半开区间 `[prev_t, cur_t)` 确定性扫描）。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationEventMarker {
    /// 事件触发时间戳（秒）。
    pub time: f32,
    /// 英文事件标识符（如 `"footstep_left"`、`"attack_hit"`）。
    pub event_id: String,
}

impl AnimationEventMarker {
    /// 构造动画事件标记。
    #[must_use]
    pub fn new(time: f32, event_id: impl Into<String>) -> Self {
        let sanitized_time = if time.is_finite() {
            time.max(0.0)
        } else {
            0.0
        };
        Self {
            time: sanitized_time,
            event_id: event_id.into(),
        }
    }
}

/// 动画剪辑资产，包含确定性通道映射与有序事件轨。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationClip {
    /// 剪辑名称。
    pub name: String,
    /// 剪辑总时长（秒）。
    pub duration: f32,
    /// 关节索引到通道的确定性映射（严禁使用 `HashMap`）。
    pub channels: BTreeMap<usize, JointChannel>,
    /// 按时间升序排列的动画事件标记。
    pub events: Vec<AnimationEventMarker>,
}

impl AnimationClip {
    /// 创建新动画剪辑。
    pub fn new(
        name: impl Into<String>,
        duration: f32,
        channels: BTreeMap<usize, JointChannel>,
    ) -> Result<Self, AnimationError> {
        if !duration.is_finite() || duration < 0.0 {
            return Err(AnimationError::InvalidClipDuration(duration));
        }
        Ok(Self {
            name: name.into(),
            duration,
            channels,
            events: Vec::new(),
        })
    }

    /// 添加动画事件标记并保持时间确定性升序。
    pub fn add_event(&mut self, marker: AnimationEventMarker) {
        self.events.push(marker);
        self.events.sort_by(|a, b| {
            a.time
                .total_cmp(&b.time)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
    }

    /// 将播放时间归一化到 `[0.0, duration]`（循环模式回绕，非循环模式钳制）。
    #[must_use]
    pub fn normalize_time(&self, time: f32, looping: bool) -> f32 {
        if self.duration <= 0.0 || !time.is_finite() {
            return 0.0;
        }
        if looping {
            time.rem_euclid(self.duration)
        } else {
            time.clamp(0.0, self.duration)
        }
    }

    /// 按钳制时间 `time ∈ [0.0, duration]` 采样单个关节局部 TRS（不执行循环回绕，
    /// 供 Root Motion 跨越末帧 `duration` 时准确读取末帧位姿）。
    #[must_use]
    pub fn sample_joint_clamped(
        &self,
        skeleton: &Skeleton,
        joint_index: usize,
        time: f32,
    ) -> JointTransform {
        let mut target = skeleton
            .joint(joint_index)
            .map_or(JointTransform::IDENTITY, |joint| joint.default_local);
        let sample_t = if self.duration <= 0.0 || !time.is_finite() {
            0.0
        } else {
            time.clamp(0.0, self.duration)
        };
        if let Some(channel) = self.channels.get(&joint_index) {
            if let Some(ref t_track) = channel.translation {
                target.translation = t_track.sample(sample_t);
            }
            if let Some(ref r_track) = channel.rotation {
                target.rotation = r_track.sample(sample_t);
            }
            if let Some(ref s_track) = channel.scale {
                target.scale = s_track.sample(sample_t);
            }
        }
        target
    }

    /// 采样整个骨骼的局部姿态。
    ///
    /// 封死经典坑四：所有未提供轨道的关节及其缺失的 T/R/S 分量均严格回退至
    /// `Skeleton` 节点的默认 TRS，绝不回退为单位矩阵。
    #[must_use]
    pub fn sample(&self, skeleton: &Skeleton, time: f32, looping: bool) -> Vec<JointTransform> {
        let sample_t = self.normalize_time(time, looping);
        let mut poses = skeleton.default_local_poses();

        for (&joint_idx, channel) in &self.channels {
            if let Some(target) = poses.get_mut(joint_idx) {
                if let Some(ref t_track) = channel.translation {
                    target.translation = t_track.sample(sample_t);
                }
                if let Some(ref r_track) = channel.rotation {
                    target.rotation = r_track.sample(sample_t);
                }
                if let Some(ref s_track) = channel.scale {
                    target.scale = s_track.sample(sample_t);
                }
            }
        }

        poses
    }

    /// 在半开区间 `[prev_time, cur_time)` 内确定性收集触发的动画事件。
    ///
    /// 若处于循环模式且发生回绕（`cur_time < prev_time`），拆分为
    /// `[prev_time, duration)` 与 `[0.0, cur_time)` 两段扫描，确保 0 点与末帧事件不重不漏。
    #[must_use]
    pub fn collect_events(
        &self,
        prev_time: f32,
        cur_time: f32,
        looping: bool,
    ) -> Vec<&AnimationEventMarker> {
        if self.events.is_empty()
            || !self.duration.is_finite()
            || self.duration <= 0.0
            || !prev_time.is_finite()
            || !cur_time.is_finite()
        {
            return Vec::new();
        }
        let mut fired = Vec::new();
        if looping && cur_time < prev_time {
            for marker in &self.events {
                if marker.time >= prev_time && marker.time < self.duration {
                    fired.push(marker);
                }
            }
            for marker in &self.events {
                if marker.time >= 0.0 && marker.time < cur_time {
                    fired.push(marker);
                }
            }
        } else if cur_time > prev_time {
            for marker in &self.events {
                if marker.time >= prev_time && marker.time < cur_time {
                    fired.push(marker);
                }
            }
        }
        fired
    }

    /// Deterministically collects animation events fired while advancing by positive `step`
    /// from `prev_time` to `cur_time` over half-open intervals `[prev_time, cur_time)`.
    ///
    /// For looping clips, handles both single-boundary wraps and large steps spanning one
    /// or more full clip cycles without dropping or duplicating boundary markers.
    #[must_use]
    pub fn collect_events_for_step(
        &self,
        prev_time: f32,
        step: f32,
        cur_time: f32,
        looping: bool,
    ) -> Vec<&AnimationEventMarker> {
        if self.events.is_empty()
            || !self.duration.is_finite()
            || self.duration <= 0.0
            || !prev_time.is_finite()
            || !cur_time.is_finite()
            || !step.is_finite()
            || step <= 0.0
        {
            return Vec::new();
        }
        if !looping {
            return self.collect_events(prev_time, cur_time, false);
        }

        let raw_wraps = ((prev_time + step - cur_time) / self.duration).round();
        let total_wraps = if raw_wraps.is_finite() && raw_wraps > 0.0 {
            raw_wraps as usize
        } else {
            0
        };

        if total_wraps == 0 {
            return self.collect_events(prev_time, cur_time, false);
        }

        let mut fired = Vec::new();
        for marker in &self.events {
            if marker.time >= prev_time && marker.time < self.duration {
                fired.push(marker);
            }
        }
        for _ in 1..total_wraps {
            for marker in &self.events {
                if marker.time >= 0.0 && marker.time < self.duration {
                    fired.push(marker);
                }
            }
        }
        for marker in &self.events {
            if marker.time >= 0.0 && marker.time < cur_time {
                fired.push(marker);
            }
        }
        fired
    }
}

/// 二分定位时间所在区间，返回 `(start_idx, dt, normalized_s)`。
fn find_segment(times: &[f32], time: f32) -> (usize, f32, f32) {
    let next_idx = times.partition_point(|&t| t <= time);
    let idx = next_idx
        .saturating_sub(1)
        .min(times.len().saturating_sub(2));
    let t0 = times[idx];
    let t1 = times[idx + 1];
    let dt = t1 - t0;
    if dt <= 1e-12 || !dt.is_finite() {
        return (idx, 0.0, 0.0);
    }
    let s = ((time - t0) / dt).clamp(0.0, 1.0);
    (idx, dt, s)
}

/// glTF 2.0 规范三次埃尔米特样条公式（`Vec3` 版本，切线乘 `dt`）。
fn hermite_vec3(v0: Vec3, out_tangent: Vec3, v1: Vec3, in_tangent: Vec3, dt: f32, s: f32) -> Vec3 {
    let s2 = s * s;
    let s3 = s2 * s;
    let h00 = 2.0 * s3 - 3.0 * s2 + 1.0;
    let h10 = s3 - 2.0 * s2 + s;
    let h01 = -2.0 * s3 + 3.0 * s2;
    let h11 = s3 - s2;
    v0 * h00 + out_tangent * (dt * h10) + v1 * h01 + in_tangent * (dt * h11)
}

/// glTF 2.0 规范三次埃尔米特样条公式（`Vec4` 版本，切线乘 `dt`）。
fn hermite_vec4(v0: Vec4, out_tangent: Vec4, v1: Vec4, in_tangent: Vec4, dt: f32, s: f32) -> Vec4 {
    let s2 = s * s;
    let s3 = s2 * s;
    let h00 = 2.0 * s3 - 3.0 * s2 + 1.0;
    let h10 = s3 - 2.0 * s2 + s;
    let h01 = -2.0 * s3 + 3.0 * s2;
    let h11 = s3 - s2;
    v0 * h00 + out_tangent * (dt * h10) + v1 * h01 + in_tangent * (dt * h11)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use glam::{Mat4, Quat, Vec3};

    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{
        AnimationClip, AnimationEventMarker, CubicVec3Keyframe, Interpolation, JointChannel,
        QuatTrack, Vec3Track,
    };

    #[test]
    fn pitfall_cubic_spline_scales_tangents_by_dt() {
        // 使用非单位区段时长 dt = 2.5，验证中点 s = 0.5 严格包含 dt * tangent 项。
        let dt = 2.5_f32;
        let v0 = Vec3::new(0.0, 0.0, 0.0);
        let b0 = Vec3::new(0.0, 4.0, 0.0);
        let v1 = Vec3::new(10.0, 0.0, 0.0);
        let a1 = Vec3::new(0.0, -4.0, 0.0);

        let track = match Vec3Track::new_cubic_spline(
            vec![0.0, dt],
            vec![
                CubicVec3Keyframe {
                    in_tangent: Vec3::ZERO,
                    value: v0,
                    out_tangent: b0,
                },
                CubicVec3Keyframe {
                    in_tangent: a1,
                    value: v1,
                    out_tangent: Vec3::ZERO,
                },
            ],
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid cubic spline track: {err}"),
        };

        // s = 0.5 时：h00=0.5, h01=0.5, h10=0.125, h11=-0.125。
        // y = 0 + 4.0 * (2.5 * 0.125) + 0 + (-4.0) * (2.5 * -0.125) = 1.25 + 1.25 = 2.5。
        // 若漏乘 dt，错误值将是 1.0 而非 2.5。
        let mid = track.sample(dt * 0.5);
        assert!((mid.x - 5.0).abs() < 1e-5);
        assert!((mid.y - 2.5).abs() < 1e-5);
        assert!(mid.z.abs() < 1e-5);
    }

    #[test]
    fn pitfall_missing_channels_fallback_to_default_trs() {
        let default_trs = JointTransform::from_trs(
            Vec3::new(1.5, 2.5, -3.0),
            Quat::from_rotation_z(0.75),
            Vec3::new(2.0, 3.0, 4.0),
        );
        let skeleton =
            match Skeleton::new(vec![Joint::new("root", None, default_trs, Mat4::IDENTITY)]) {
                Ok(s) => s,
                Err(err) => panic!("expected valid skeleton: {err}"),
            };

        // 仅提供平移轨道，缺失旋转与缩放轨道。
        let t_track = match Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(10.0, 0.0, 0.0), Vec3::new(20.0, 0.0, 0.0)],
            Interpolation::Linear,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid translation track: {err}"),
        };
        let mut channel = JointChannel::new(0);
        channel.translation = Some(t_track);

        let mut channels = BTreeMap::new();
        channels.insert(0, channel);
        let clip = match AnimationClip::new("partial_channel", 1.0, channels) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };

        let sampled = clip.sample(&skeleton, 0.5, false);
        assert!((sampled[0].translation - Vec3::new(15.0, 0.0, 0.0)).length() < 1e-5);
        // 缺失的旋转与缩放必须严格回退至节点默认 TRS，绝非单位旋转/单位缩放。
        assert!((sampled[0].rotation.dot(default_trs.rotation).abs() - 1.0).abs() < 1e-5);
        assert!((sampled[0].scale - default_trs.scale).length() < 1e-5);
    }

    #[test]
    fn pitfall_quat_track_linear_uses_shortest_arc() {
        let q0 = Quat::from_rotation_y(0.2);
        let q1_neg = -Quat::from_rotation_y(0.6);
        let track = match QuatTrack::new_linear_or_step(
            vec![0.0, 1.0],
            vec![q0, q1_neg],
            Interpolation::Linear,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid quat track: {err}"),
        };
        let mid = track.sample(0.5);
        let expected = Quat::from_rotation_y(0.4);
        assert!((mid.dot(expected).abs() - 1.0).abs() < 1e-5);
    }

    #[test]
    fn event_scan_half_open_across_loop_wraps_deterministically() {
        let mut clip = match AnimationClip::new("loop_events", 1.0, BTreeMap::new()) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };
        clip.add_event(AnimationEventMarker::new(0.0, "start"));
        clip.add_event(AnimationEventMarker::new(0.5, "mid"));
        clip.add_event(AnimationEventMarker::new(0.99, "end"));

        // 使用二进制精确步长 0.125s（每周期 8 步，10 周期共 80 步）避免 f32 累计超界误入第 11 周期。
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut prev = 0.0_f32;
        let dt = 0.125_f32;
        for _ in 0..80 {
            let next = (prev + dt).rem_euclid(clip.duration);
            for ev in clip.collect_events(prev, next, true) {
                *counts.entry(ev.event_id.clone()).or_insert(0) += 1;
            }
            prev = next;
        }
        assert_eq!(counts.get("start"), Some(&10));
        assert_eq!(counts.get("mid"), Some(&10));
        assert_eq!(counts.get("end"), Some(&10));
    }
}
