//! 分层动画播放器：多槽衰减 Crossfade、Bone Mask 上下半身融合与确定性事件触发。

use glam::Mat4;

use crate::clip::AnimationClip;
use crate::error::AnimationError;
use crate::pose::SkeletonPose;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

/// 动画播放模式。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PlaybackMode {
    /// 循环播放。
    Loop,
    /// 播放一次后停留在末帧（零回绕）。
    OnceClamp,
    /// 播放一次后在指定时长内自动淡出。
    OnceAutoFadeOut {
        /// 自动淡出时长（秒）。
        fade_out_duration: f32,
    },
}

/// 骨骼遮罩，为每个关节指定 `[0.0, 1.0]` 的混合权重（用于上半身/下半身独立融合）。
#[derive(Debug, Clone, PartialEq)]
pub struct BoneMask {
    /// 与 `Skeleton::joint_count()` 对齐的关节权重数组。
    weights: Vec<f32>,
}

impl BoneMask {
    /// 全骨骼生效遮罩（权重全为 `1.0`）。
    #[must_use]
    pub fn all(joint_count: usize) -> Self {
        Self {
            weights: vec![1.0; joint_count],
        }
    }

    /// 全骨骼禁用遮罩（权重全为 `0.0`）。
    #[must_use]
    pub fn none(joint_count: usize) -> Self {
        Self {
            weights: vec![0.0; joint_count],
        }
    }

    /// 从自定义权重向量构造遮罩，自动钳制到 `[0.0, 1.0]`。
    #[must_use]
    pub fn from_weights(weights: Vec<f32>) -> Self {
        Self {
            weights: weights.into_iter().map(|w| w.clamp(0.0, 1.0)).collect(),
        }
    }

    /// 按骨骼名称列表构造遮罩，命中骨骼权重为 `1.0`，其余为 `0.0`。
    #[must_use]
    pub fn from_joint_names(skeleton: &Skeleton, names: &[&str]) -> Self {
        let mut weights = vec![0.0; skeleton.joint_count()];
        for &name in names {
            if let Some(idx) = skeleton.joint_index(name) {
                weights[idx] = 1.0;
            }
        }
        Self { weights }
    }

    /// 按指定根骨骼构造整棵子树遮罩（例如 `"spine_upper"` 覆盖整个上半身）。
    pub fn from_subtree(skeleton: &Skeleton, root_bone_name: &str) -> Result<Self, AnimationError> {
        let root_idx = skeleton
            .joint_index(root_bone_name)
            .ok_or_else(|| AnimationError::BoneNotFound(root_bone_name.to_string()))?;
        let mut weights = vec![0.0; skeleton.joint_count()];
        for (idx, slot) in weights.iter_mut().enumerate() {
            if skeleton.is_descendant_of(idx, root_idx) {
                *slot = 1.0;
            }
        }
        Ok(Self { weights })
    }

    /// 设置单个关节权重（越界时静默忽略）。
    pub fn set_weight(&mut self, joint_index: usize, weight: f32) {
        if let Some(slot) = self.weights.get_mut(joint_index) {
            *slot = weight.clamp(0.0, 1.0);
        }
    }

    /// 查询单个关节权重（越界时返回 `0.0`）。
    #[must_use]
    pub fn weight(&self, joint_index: usize) -> f32 {
        self.weights.get(joint_index).copied().unwrap_or(0.0)
    }

    /// 返回权重切片。
    #[must_use]
    pub fn weights(&self) -> &[f32] {
        &self.weights
    }
}

/// 在 `FixedUpdate` 阶段确定性触发的动画事件载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiredAnimationEvent {
    /// 触发该事件的动画层索引。
    pub layer_index: usize,
    /// 触发该事件的剪辑索引。
    pub clip_index: usize,
    /// 英文事件标识符。
    pub event_id: String,
}

/// 动画层内部的单个播放槽位（支持多槽并行 Crossfade 淡入/淡出）。
#[derive(Debug, Clone, PartialEq)]
pub struct ClipPlayback {
    /// 剪辑在 `AnimationPlayer::clips` 中的索引。
    pub clip_index: usize,
    /// 当前播放时间戳（秒）。
    pub time: f32,
    /// 播放倍速。
    pub speed: f32,
    /// 播放模式。
    pub mode: PlaybackMode,
    /// 当前槽位混合权重 `[0.0, 1.0]`。
    pub weight: f32,
    /// 目标混合权重（淡入为 `1.0`，淡出为 `0.0`）。
    target_weight: f32,
    /// 权重每秒变化速率。
    fade_rate: f32,
    /// 是否正在淡出（归零后自动回收）。
    fading_out: bool,
}

impl ClipPlayback {
    /// 构造立即全权播放的槽位。
    #[must_use]
    fn new_immediate(clip_index: usize, mode: PlaybackMode, speed: f32) -> Self {
        Self {
            clip_index,
            time: 0.0,
            speed,
            mode,
            weight: 1.0,
            target_weight: 1.0,
            fade_rate: 0.0,
            fading_out: false,
        }
    }

    /// 构造淡入槽位。
    #[must_use]
    fn new_fade_in(clip_index: usize, mode: PlaybackMode, speed: f32, duration: f32) -> Self {
        if duration <= 1e-6 || !duration.is_finite() {
            return Self::new_immediate(clip_index, mode, speed);
        }
        Self {
            clip_index,
            time: 0.0,
            speed,
            mode,
            weight: 0.0,
            target_weight: 1.0,
            fade_rate: 1.0 / duration,
            fading_out: false,
        }
    }

    /// 启动淡出过程。
    fn start_fade_out(&mut self, duration: f32) {
        self.fading_out = true;
        self.target_weight = 0.0;
        if duration <= 1e-6 || !duration.is_finite() {
            self.weight = 0.0;
            self.fade_rate = 0.0;
        } else {
            let current = self.weight.max(1e-6);
            self.fade_rate = current / duration;
        }
    }
}

/// 单个动画层，内部支持多槽衰减 Crossfade 与可选 `BoneMask`。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationLayer {
    /// 层名称。
    pub name: String,
    /// 层整体混合权重 `[0.0, 1.0]`。
    pub weight: f32,
    /// 可选骨骼遮罩；为 `None` 时覆盖全部骨骼。
    pub mask: Option<BoneMask>,
    /// 当前层活跃与淡出中的播放槽位列表。
    slots: Vec<ClipPlayback>,
}

impl AnimationLayer {
    /// 创建空动画层。
    #[must_use]
    pub fn new(name: impl Into<String>, weight: f32, mask: Option<BoneMask>) -> Self {
        Self {
            name: name.into(),
            weight: weight.clamp(0.0, 1.0),
            mask,
            slots: Vec::new(),
        }
    }

    /// 立即切换播放指定剪辑（清空旧槽位）。
    pub fn play(&mut self, clip_index: usize, mode: PlaybackMode, speed: f32) {
        self.slots.clear();
        self.slots
            .push(ClipPlayback::new_immediate(clip_index, mode, speed));
    }

    /// 启动平滑 Crossfade：所有现有槽位按当前权重淡出，新剪辑同时淡入。
    pub fn crossfade(&mut self, clip_index: usize, duration: f32, mode: PlaybackMode, speed: f32) {
        if self.slots.is_empty() || duration <= 1e-6 || !duration.is_finite() {
            self.play(clip_index, mode, speed);
            return;
        }
        for slot in &mut self.slots {
            slot.start_fade_out(duration);
        }
        self.slots
            .push(ClipPlayback::new_fade_in(clip_index, mode, speed, duration));
    }

    /// 返回当前层内活跃槽位切片。
    #[must_use]
    pub fn slots(&self) -> &[ClipPlayback] {
        &self.slots
    }

    /// 按固定步长 `dt` 推进层内所有槽位时间与淡入淡出权重，并收集触发事件。
    pub fn advance(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
    ) -> Vec<FiredAnimationEvent> {
        let mut events = Vec::new();
        if !dt.is_finite() || dt <= 0.0 {
            return events;
        }

        for slot in &mut self.slots {
            let Some(clip) = clips.get(slot.clip_index) else {
                continue;
            };
            let prev_t = slot.time;
            let raw_next = prev_t + dt * slot.speed;
            let looping = matches!(slot.mode, PlaybackMode::Loop);

            let next_t = if clip.duration <= 0.0 {
                0.0
            } else if looping {
                raw_next.rem_euclid(clip.duration)
            } else {
                raw_next.clamp(0.0, clip.duration)
            };

            // 仅在正向推进时扫描半开区间 [prev_t, next_t) 事件。
            if slot.speed > 0.0 {
                let collected = clip.collect_events(prev_t, next_t, looping);
                for marker in collected {
                    events.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: marker.event_id.clone(),
                    });
                }
            }

            slot.time = next_t;

            // 非循环自动淡出模式到达末帧后自动开始淡出。
            if let PlaybackMode::OnceAutoFadeOut { fade_out_duration } = slot.mode
                && !slot.fading_out
                && clip.duration > 0.0
                && slot.time >= clip.duration
            {
                slot.start_fade_out(fade_out_duration);
            }

            // 确定性推进淡入/淡出权重。
            if slot.fade_rate > 0.0 {
                if slot.weight < slot.target_weight {
                    slot.weight = (slot.weight + slot.fade_rate * dt).min(slot.target_weight);
                } else if slot.weight > slot.target_weight {
                    slot.weight = (slot.weight - slot.fade_rate * dt).max(slot.target_weight);
                }
            }
        }

        self.slots
            .retain(|slot| !(slot.fading_out && slot.weight <= 1e-6));

        events
    }

    /// 采样并归一化混合当前层的所有活跃槽位。
    #[must_use]
    pub fn sample(
        &self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Option<Vec<JointTransform>> {
        if self.slots.is_empty() || self.weight <= 1e-6 {
            return None;
        }

        let mut active: Vec<(f32, Vec<JointTransform>)> = Vec::new();
        let mut total_weight = 0.0_f32;
        for slot in &self.slots {
            if slot.weight <= 1e-6 {
                continue;
            }
            let Some(clip) = clips.get(slot.clip_index) else {
                continue;
            };
            let looping = matches!(slot.mode, PlaybackMode::Loop);
            let sampled = clip.sample(skeleton, slot.time, looping);
            total_weight += slot.weight;
            active.push((slot.weight, sampled));
        }

        if active.is_empty() || total_weight <= 1e-6 {
            return None;
        }

        let joint_count = skeleton.joint_count();
        let mut blended = Vec::with_capacity(joint_count);
        for j in 0..joint_count {
            let mut acc_t = glam::Vec3::ZERO;
            let mut acc_s = glam::Vec3::ZERO;
            let mut acc_r = glam::Quat::IDENTITY;
            let mut running_w = 0.0_f32;

            for (slot_w, pose) in &active {
                let norm_w = *slot_w / total_weight;
                let trs = pose[j];
                acc_t += trs.translation * norm_w;
                acc_s += trs.scale * norm_w;

                if running_w <= 1e-6 {
                    acc_r = normalize_quat_safe(trs.rotation);
                    running_w = norm_w;
                } else {
                    running_w += norm_w;
                    let blend_factor = (norm_w / running_w).clamp(0.0, 1.0);
                    acc_r = slerp_shortest_arc(acc_r, trs.rotation, blend_factor);
                }
            }

            blended.push(JointTransform::from_trs(acc_t, acc_r, acc_s));
        }

        Some(blended)
    }
}

/// 分层动画播放器（Animancer 思路），管理剪辑库与多层 Crossfade + Bone Mask 融合。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationPlayer {
    /// 剪辑库。
    clips: Vec<AnimationClip>,
    /// 从底层到高层的有序动画层（0 号为基础全身层）。
    layers: Vec<AnimationLayer>,
}

impl AnimationPlayer {
    /// 使用剪辑库构造播放器，默认自带 0 号全权重 `"base"` 层。
    #[must_use]
    pub fn new(clips: Vec<AnimationClip>) -> Self {
        Self {
            clips,
            layers: vec![AnimationLayer::new("base", 1.0, None)],
        }
    }

    /// 新增一个叠加动画层并返回其层索引。
    pub fn add_layer(
        &mut self,
        name: impl Into<String>,
        weight: f32,
        mask: Option<BoneMask>,
    ) -> usize {
        let idx = self.layers.len();
        self.layers.push(AnimationLayer::new(name, weight, mask));
        idx
    }

    /// 查询剪辑切片。
    #[must_use]
    pub fn clips(&self) -> &[AnimationClip] {
        &self.clips
    }

    /// 查询所有动画层切片。
    #[must_use]
    pub fn layers(&self) -> &[AnimationLayer] {
        &self.layers
    }

    /// 修改指定层的整体权重。
    pub fn set_layer_weight(
        &mut self,
        layer_index: usize,
        weight: f32,
    ) -> Result<(), AnimationError> {
        let layer_count = self.layers.len();
        let layer = self
            .layers
            .get_mut(layer_index)
            .ok_or(AnimationError::InvalidLayerIndex {
                index: layer_index,
                layer_count,
            })?;
        layer.weight = weight.clamp(0.0, 1.0);
        Ok(())
    }

    /// 在指定层立即播放指定剪辑。
    pub fn play(
        &mut self,
        layer_index: usize,
        clip_index: usize,
        mode: PlaybackMode,
        speed: f32,
    ) -> Result<(), AnimationError> {
        let clip_count = self.clips.len();
        if clip_index >= clip_count {
            return Err(AnimationError::InvalidClipIndex {
                index: clip_index,
                clip_count,
            });
        }
        let layer_count = self.layers.len();
        let layer = self
            .layers
            .get_mut(layer_index)
            .ok_or(AnimationError::InvalidLayerIndex {
                index: layer_index,
                layer_count,
            })?;
        layer.play(clip_index, mode, speed);
        Ok(())
    }

    /// 在指定层向目标剪辑发起平滑 Crossfade。
    pub fn crossfade(
        &mut self,
        layer_index: usize,
        clip_index: usize,
        duration: f32,
        mode: PlaybackMode,
        speed: f32,
    ) -> Result<(), AnimationError> {
        let clip_count = self.clips.len();
        if clip_index >= clip_count {
            return Err(AnimationError::InvalidClipIndex {
                index: clip_index,
                clip_count,
            });
        }
        let layer_count = self.layers.len();
        let layer = self
            .layers
            .get_mut(layer_index)
            .ok_or(AnimationError::InvalidLayerIndex {
                index: layer_index,
                layer_count,
            })?;
        layer.crossfade(clip_index, duration, mode, speed);
        Ok(())
    }

    /// 计算所有层的 Bone Mask 融合结果，产出最终局部姿态数组。
    #[must_use]
    pub fn evaluate_local_poses(&self, skeleton: &Skeleton) -> Vec<JointTransform> {
        let mut result = skeleton.default_local_poses();

        for layer in &self.layers {
            let Some(layer_pose) = layer.sample(skeleton, &self.clips) else {
                continue;
            };
            let layer_w = layer.weight.clamp(0.0, 1.0);
            for (joint_idx, (dst, src)) in result.iter_mut().zip(layer_pose.iter()).enumerate() {
                let mask_w = layer
                    .mask
                    .as_ref()
                    .map_or(1.0, |mask| mask.weight(joint_idx));
                let effective_w = (layer_w * mask_w).clamp(0.0, 1.0);
                if effective_w >= 1.0 - 1e-6 {
                    *dst = *src;
                } else if effective_w > 1e-6 {
                    *dst = dst.blend(*src, effective_w);
                }
            }
        }

        result
    }

    /// `FixedUpdate` 阶段调用：推进全部层时间与 Crossfade、收集确定性事件，并更新 `SkeletonPose`。
    pub fn step_fixed(
        &mut self,
        dt: f32,
        skeleton: &Skeleton,
        pose: &mut SkeletonPose,
        root_world: Mat4,
    ) -> Result<Vec<FiredAnimationEvent>, AnimationError> {
        let mut fired = Vec::new();
        for (layer_idx, layer) in self.layers.iter_mut().enumerate() {
            fired.extend(layer.advance(layer_idx, dt, &self.clips));
        }
        let local_poses = self.evaluate_local_poses(skeleton);
        pose.commit_fixed_local_poses(skeleton, &local_poses)?;
        pose.evaluate(skeleton, root_world);
        Ok(fired)
    }

    /// `Update` / `RenderExtract` 阶段调用：按 `alpha` 插值前后两帧局部姿态并刷新矩阵。
    pub fn update_interpolated(
        &self,
        skeleton: &Skeleton,
        pose: &mut SkeletonPose,
        alpha: f32,
        root_world: Mat4,
    ) {
        pose.evaluate_interpolated(skeleton, alpha, root_world);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use glam::{Mat4, Quat, Vec3};

    use crate::clip::{AnimationClip, Interpolation, JointChannel, Vec3Track};
    use crate::pose::SkeletonPose;
    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{AnimationPlayer, BoneMask, PlaybackMode};

    fn build_upper_lower_skeleton() -> Skeleton {
        // 0: pelvis (root) -> 1: left_leg (lower), 2: spine_upper -> 3: right_arm (upper)
        let joints = vec![
            Joint::new("pelvis", None, JointTransform::IDENTITY, Mat4::IDENTITY),
            Joint::new(
                "left_leg",
                Some(0),
                JointTransform::IDENTITY,
                Mat4::IDENTITY,
            ),
            Joint::new(
                "spine_upper",
                Some(0),
                JointTransform::IDENTITY,
                Mat4::IDENTITY,
            ),
            Joint::new(
                "right_arm",
                Some(2),
                JointTransform::IDENTITY,
                Mat4::IDENTITY,
            ),
        ];
        match Skeleton::new(joints) {
            Ok(s) => s,
            Err(err) => panic!("expected valid humanoid skeleton: {err}"),
        }
    }

    fn const_translation_clip(
        name: &str,
        duration: f32,
        joint_positions: &[(usize, Vec3)],
    ) -> AnimationClip {
        let mut channels = BTreeMap::new();
        for &(joint_idx, pos) in joint_positions {
            let track = match Vec3Track::new_linear_or_step(
                vec![0.0, duration],
                vec![pos, pos],
                Interpolation::Linear,
            ) {
                Ok(t) => t,
                Err(err) => panic!("expected valid track: {err}"),
            };
            let mut ch = JointChannel::new(joint_idx);
            ch.translation = Some(track);
            channels.insert(joint_idx, ch);
        }
        match AnimationClip::new(name, duration, channels) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        }
    }

    #[test]
    fn crossfade_blends_smoothly_and_supports_consecutive_interrupts() {
        let skeleton = build_upper_lower_skeleton();
        let clip_a = const_translation_clip("idle", 1.0, &[(0, Vec3::new(0.0, 0.0, 0.0))]);
        let clip_b = const_translation_clip("run", 1.0, &[(0, Vec3::new(10.0, 0.0, 0.0))]);
        let clip_c = const_translation_clip("dash", 1.0, &[(0, Vec3::new(20.0, 0.0, 0.0))]);

        let mut player = AnimationPlayer::new(vec![clip_a, clip_b, clip_c]);
        let mut pose = SkeletonPose::from_skeleton(&skeleton);

        assert!(player.play(0, 0, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!(pose.local_poses()[0].translation.x.abs() < 1e-5);

        // 0.4s Crossfade 到 clip_b，在半程 0.2s 时应处于 (0 + 10) / 2 = 5.0。
        assert!(player.crossfade(0, 1, 0.4, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.2, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 5.0).abs() < 1e-4);

        // 半程连续打断切入 clip_c，旧姿态不应跳变。
        let before_interrupt = pose.local_poses()[0].translation.x;
        assert!(player.crossfade(0, 2, 0.4, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.01, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        let after_one_tick = pose.local_poses()[0].translation.x;
        assert!((after_one_tick - before_interrupt).abs() < 0.6);

        // 淡出完成后仅剩 clip_c 全权播放。
        for _ in 0..50 {
            assert!(
                player
                    .step_fixed(0.02, &skeleton, &mut pose, Mat4::IDENTITY)
                    .is_ok()
            );
        }
        assert!((pose.local_poses()[0].translation.x - 20.0).abs() < 1e-4);
        assert_eq!(player.layers()[0].slots().len(), 1);
    }

    #[test]
    fn bone_mask_blends_upper_and_lower_body_independently() {
        let skeleton = build_upper_lower_skeleton();
        // 下半身跑动剪辑：left_leg=(0,0,5), spine_upper=(0,1,0), right_arm=(0,0,0)
        let run_clip = const_translation_clip(
            "run",
            1.0,
            &[
                (1, Vec3::new(0.0, 0.0, 5.0)),
                (2, Vec3::new(0.0, 1.0, 0.0)),
                (3, Vec3::new(0.0, 0.0, 0.0)),
            ],
        );
        // 上半身挥砍剪辑：left_leg=(99,99,99) 应被遮罩屏蔽，spine_upper=(0,2,0), right_arm=(4,0,0)
        let slash_clip = const_translation_clip(
            "slash",
            1.0,
            &[
                (1, Vec3::new(99.0, 99.0, 99.0)),
                (2, Vec3::new(0.0, 2.0, 0.0)),
                (3, Vec3::new(4.0, 0.0, 0.0)),
            ],
        );

        let upper_mask = match BoneMask::from_subtree(&skeleton, "spine_upper") {
            Ok(m) => m,
            Err(err) => panic!("expected valid upper mask: {err}"),
        };

        let mut player = AnimationPlayer::new(vec![run_clip, slash_clip]);
        let upper_layer = player.add_layer("upper_body", 1.0, Some(upper_mask));
        assert!(player.play(0, 0, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .play(upper_layer, 1, PlaybackMode::OnceClamp, 1.0)
                .is_ok()
        );

        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );

        // 下半身 left_leg 完全保持 run_clip 的值，不受 slash_clip 污染。
        assert!((pose.local_poses()[1].translation - Vec3::new(0.0, 0.0, 5.0)).length() < 1e-5);
        // 上半身 spine_upper 与 right_arm 完全由 slash_clip 驱动。
        assert!((pose.local_poses()[2].translation - Vec3::new(0.0, 2.0, 0.0)).length() < 1e-5);
        assert!((pose.local_poses()[3].translation - Vec3::new(4.0, 0.0, 0.0)).length() < 1e-5);
        // 确保旋转仍保持单位四元数。
        assert!((pose.local_poses()[3].rotation.dot(Quat::IDENTITY).abs() - 1.0).abs() < 1e-5);
    }
}
