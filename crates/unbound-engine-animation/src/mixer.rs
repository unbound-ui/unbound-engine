//! 分层动画播放器：多槽衰减 Crossfade、非循环 `auto_fade_out` 回落基础槽、Bone Mask 融合、Root Motion 与确定性事件触发。

use glam::Mat4;

use crate::clip::AnimationClip;
use crate::error::AnimationError;
use crate::pose::SkeletonPose;
use crate::root_motion::{
    RootMotionConfig, RootMotionDelta, extract_clip_root_motion, strip_root_motion_from_pose,
};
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

/// 动画层混合模式（覆盖融合或相对参考姿态的叠加分层）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LayerBlendMode {
    /// 标准覆盖混合：按层权重与骨骼遮罩执行平移/缩放线性插值与旋转最短弧球面插值。
    #[default]
    Override,
    /// 叠加姿态分层：提取相对参考姿态（默认骨骼 bind pose）的局部增量并按权重叠加。
    Additive,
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
            weights: weights.into_iter().map(sanitize_weight).collect(),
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
            *slot = sanitize_weight(weight);
        }
    }

    /// Builder-style helper that sets a single joint weight and returns `self`.
    #[must_use]
    pub fn with_weight(mut self, joint_index: usize, weight: f32) -> Self {
        self.set_weight(joint_index, weight);
        self
    }

    /// Returns the number of joint slots in this mask.
    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Returns `true` when this mask contains no joint slots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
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

    /// Sets a single joint weight with explicit bounds validation.
    pub fn try_set_weight(
        &mut self,
        joint_index: usize,
        weight: f32,
    ) -> Result<(), AnimationError> {
        let joint_count = self.weights.len();
        let slot = self
            .weights
            .get_mut(joint_index)
            .ok_or(AnimationError::InvalidJointIndex {
                index: joint_index,
                joint_count,
            })?;
        *slot = sanitize_weight(weight);
        Ok(())
    }

    /// Returns `true` when the mask is empty or every joint weight is effectively zero.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.weights
            .iter()
            .all(|&weight| sanitize_weight(weight) <= 1e-6)
    }

    /// Returns the maximum sanitized joint weight, or `0.0` when empty.
    #[must_use]
    pub fn max_weight(&self) -> f32 {
        self.weights
            .iter()
            .map(|&weight| sanitize_weight(weight))
            .fold(0.0_f32, f32::max)
    }

    /// Returns the sum of all sanitized joint weights, or `0.0` when empty.
    #[must_use]
    pub fn total_weight(&self) -> f32 {
        self.weights
            .iter()
            .map(|&weight| sanitize_weight(weight))
            .sum()
    }

    /// Deterministically validates that this mask length matches `skeleton.joint_count()`.
    pub fn validate_for_skeleton(&self, skeleton: &Skeleton) -> Result<(), AnimationError> {
        let joint_count = skeleton.joint_count();
        if self.weights.len() != joint_count {
            return Err(AnimationError::InvalidBoneMaskLength {
                mask_len: self.weights.len(),
                joint_count,
            });
        }
        Ok(())
    }

    /// Returns a sanitized copy of this mask fitted to `skeleton.joint_count()`.
    ///
    /// Out-of-bounds trailing entries are truncated, and missing entries (including an empty
    /// mask) are deterministically padded with `0.0`.
    #[must_use]
    pub fn fit_to_skeleton(&self, skeleton: &Skeleton) -> Self {
        let joint_count = skeleton.joint_count();
        let mut weights = Vec::with_capacity(joint_count);
        for idx in 0..joint_count {
            weights.push(sanitize_weight(self.weight(idx)));
        }
        Self { weights }
    }

    /// Returns a safely peak-normalized copy of this mask so the highest active joint reaches
    /// `1.0`, or an all-zero mask of the same length when empty or all-zero.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let peak = self.max_weight();
        if !peak.is_finite() || peak <= 1e-6 {
            return Self::none(self.weights.len());
        }
        let inv_peak = 1.0 / peak;
        let weights = self
            .weights
            .iter()
            .map(|&weight| sanitize_weight(sanitize_weight(weight) * inv_peak))
            .collect();
        Self { weights }
    }

    /// Returns an L1 sum-normalized copy of this mask whose sanitized weights sum to `1.0`,
    /// or an all-zero mask of the same length when empty or all-zero.
    #[must_use]
    pub fn normalized_sum(&self) -> Self {
        let total = self.total_weight();
        if !total.is_finite() || total <= 1e-6 {
            return Self::none(self.weights.len());
        }
        let inv_total = 1.0 / total;
        let weights = self
            .weights
            .iter()
            .map(|&weight| sanitize_weight(sanitize_weight(weight) * inv_total))
            .collect();
        Self { weights }
    }

    /// Deterministically normalizes a stack of layer masks per joint so the combined weight
    /// on any joint never exceeds `1.0` (preserving relative ratios when sum > `1.0`).
    #[must_use]
    pub fn normalize_layer_weights(masks: &[Self], joint_count: usize) -> Vec<Self> {
        if masks.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Vec<f32>> = vec![vec![0.0; joint_count]; masks.len()];
        for joint_idx in 0..joint_count {
            let mut sum = 0.0_f32;
            for (layer_idx, mask) in masks.iter().enumerate() {
                let w = sanitize_weight(mask.weight(joint_idx));
                out[layer_idx][joint_idx] = w;
                sum += w;
            }
            if sum.is_finite() && sum > 1.0 {
                let inv_sum = 1.0 / sum;
                for layer_weights in &mut out {
                    layer_weights[joint_idx] = sanitize_weight(layer_weights[joint_idx] * inv_sum);
                }
            }
        }
        out.into_iter().map(|weights| Self { weights }).collect()
    }
}

/// Sanitizes playback speed, mapping non-finite values to `0.0`.
#[inline]
fn sanitize_speed(speed: f32) -> f32 {
    if speed.is_finite() { speed } else { 0.0 }
}

/// Sanitizes a blend or mask weight into `[0.0, 1.0]`, mapping `NaN` to `0.0`.
#[inline]
fn sanitize_weight(weight: f32) -> f32 {
    if weight.is_nan() {
        0.0
    } else {
        weight.clamp(0.0, 1.0)
    }
}

/// Replaces non-finite vector components with the corresponding fallback component.
#[inline]
fn sanitize_vec3(v: glam::Vec3, fallback: glam::Vec3) -> glam::Vec3 {
    glam::Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

/// Blends `base` and `overlay` joint poses per bone using `mask` and `layer_weight`.
///
/// Invalid or `NaN` weights are sanitized into `[0.0, 1.0]`. Translations and scales use
/// linear interpolation, rotations use shortest-arc spherical linear interpolation, and
/// all output transforms are guaranteed finite with normalized unit quaternions.
#[must_use]
pub fn blend_poses_masked(
    base: &[JointTransform],
    overlay: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
) -> Vec<JointTransform> {
    let global_w = sanitize_weight(layer_weight);
    let mut out = Vec::with_capacity(base.len());
    for (idx, base_pose) in base.iter().enumerate() {
        let base_t = sanitize_vec3(base_pose.translation, glam::Vec3::ZERO);
        let base_r = normalize_quat_safe(base_pose.rotation);
        let base_s = sanitize_vec3(base_pose.scale, glam::Vec3::ONE);

        let mask_w = sanitize_weight(mask.weight(idx));
        let effective_w = sanitize_weight(global_w * mask_w);
        let Some(overlay_pose) = overlay.get(idx) else {
            out.push(JointTransform {
                translation: base_t,
                rotation: base_r,
                scale: base_s,
            });
            continue;
        };

        if effective_w <= 0.0 {
            out.push(JointTransform {
                translation: base_t,
                rotation: base_r,
                scale: base_s,
            });
            continue;
        }

        let over_t = sanitize_vec3(overlay_pose.translation, glam::Vec3::ZERO);
        let over_r = normalize_quat_safe(overlay_pose.rotation);
        let over_s = sanitize_vec3(overlay_pose.scale, glam::Vec3::ONE);

        if effective_w >= 1.0 {
            out.push(JointTransform {
                translation: over_t,
                rotation: over_r,
                scale: over_s,
            });
        } else {
            out.push(JointTransform {
                translation: base_t.lerp(over_t, effective_w),
                rotation: slerp_shortest_arc(base_r, over_r, effective_w),
                scale: base_s.lerp(over_s, effective_w),
            });
        }
    }
    out
}

/// Applies a single joint's additive delta (relative to `reference`) onto `base` with `weight ∈ [0, 1]`.
#[inline]
fn blend_joint_additive(
    base: JointTransform,
    additive: JointTransform,
    reference: JointTransform,
    weight: f32,
) -> JointTransform {
    let w = sanitize_weight(weight);
    let base_t = sanitize_vec3(base.translation, glam::Vec3::ZERO);
    let base_r = normalize_quat_safe(base.rotation);
    let base_s = sanitize_vec3(base.scale, glam::Vec3::ONE);
    if w <= 1e-6 {
        return JointTransform {
            translation: base_t,
            rotation: base_r,
            scale: base_s,
        };
    }

    let add_t = sanitize_vec3(additive.translation, glam::Vec3::ZERO);
    let add_r = normalize_quat_safe(additive.rotation);
    let add_s = sanitize_vec3(additive.scale, glam::Vec3::ONE);

    let ref_t = sanitize_vec3(reference.translation, glam::Vec3::ZERO);
    let ref_r = normalize_quat_safe(reference.rotation);
    let ref_s = sanitize_vec3(reference.scale, glam::Vec3::ONE);

    let delta_t = sanitize_vec3(add_t - ref_t, glam::Vec3::ZERO);
    let out_t = sanitize_vec3(base_t + delta_t * w, base_t);

    let delta_r = normalize_quat_safe(ref_r.conjugate() * add_r);
    let scaled_r = slerp_shortest_arc(glam::Quat::IDENTITY, delta_r, w);
    let out_r = normalize_quat_safe(base_r * scaled_r);

    let delta_s = sanitize_vec3(add_s - ref_s, glam::Vec3::ZERO);
    let out_s = sanitize_vec3(base_s + delta_s * w, base_s);

    JointTransform {
        translation: out_t,
        rotation: out_r,
        scale: out_s,
    }
}

/// Applies an additive pose layer (`additive - reference`) onto `base` per bone using `mask`
/// and `layer_weight`.
///
/// When `additive == reference` (identity additive pose) or effective weight is `0.0`, the
/// sanitized `base` pose is preserved unchanged. All outputs are guaranteed finite with
/// shortest-arc normalized unit quaternions.
#[must_use]
pub fn blend_poses_additive(
    base: &[JointTransform],
    additive: &[JointTransform],
    reference: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
) -> Vec<JointTransform> {
    let global_w = sanitize_weight(layer_weight);
    let mut out = Vec::with_capacity(base.len());
    for (idx, &base_pose) in base.iter().enumerate() {
        let mask_w = sanitize_weight(mask.weight(idx));
        let effective_w = sanitize_weight(global_w * mask_w);
        let Some(&add_pose) = additive.get(idx) else {
            out.push(base_pose.sanitized());
            continue;
        };
        let ref_pose = reference
            .get(idx)
            .copied()
            .unwrap_or(JointTransform::IDENTITY);
        out.push(blend_joint_additive(
            base_pose,
            add_pose,
            ref_pose,
            effective_w,
        ));
    }
    out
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

/// 非循环自动淡出完成后自动回落的基础槽位描述。
#[derive(Debug, Clone, Copy, PartialEq)]
struct FallbackClip {
    clip_index: usize,
    mode: PlaybackMode,
    speed: f32,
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
            speed: sanitize_speed(speed),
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
        let clean_speed = sanitize_speed(speed);
        if duration <= 1e-6 || !duration.is_finite() {
            return Self::new_immediate(clip_index, mode, clean_speed);
        }
        Self {
            clip_index,
            time: 0.0,
            speed: clean_speed,
            mode,
            weight: 0.0,
            target_weight: 1.0,
            fade_rate: 1.0 / duration,
            fading_out: false,
        }
    }

    /// 返回该槽位是否正处于淡出阶段。
    #[must_use]
    pub const fn is_fading_out(&self) -> bool {
        self.fading_out
    }

    /// 启动淡出过程。
    fn start_fade_out(&mut self, duration: f32) {
        self.fading_out = true;
        self.target_weight = 0.0;
        let current = sanitize_weight(self.weight);
        self.weight = current;
        if duration <= 1e-6 || !duration.is_finite() || current <= 1e-6 {
            self.weight = 0.0;
            self.fade_rate = 0.0;
        } else {
            self.fade_rate = current / duration;
        }
    }
}

/// 确定性推进单槽播放时间，并在循环边界消除 `f32` 累加微小漂移（确保 `1/60s` 与 `0.1s` 均零漏零重）。
fn advance_playback_time(prev_t: f32, dt: f32, speed: f32, duration: f32, looping: bool) -> f32 {
    if !duration.is_finite() || duration <= 0.0 || !prev_t.is_finite() {
        return 0.0;
    }
    let clean_speed = sanitize_speed(speed);
    if !dt.is_finite() || dt <= 0.0 || clean_speed == 0.0 {
        return if looping {
            prev_t.rem_euclid(duration)
        } else {
            prev_t.clamp(0.0, duration)
        };
    }
    let step = dt * clean_speed;
    let raw_next = prev_t + step;
    if !looping {
        return raw_next.clamp(0.0, duration);
    }
    if speed > 0.0 {
        let snap_eps = 1e-5_f32 * duration.max(1.0);
        if raw_next >= duration {
            let rem = raw_next.rem_euclid(duration);
            if step > snap_eps * 2.0 && (rem <= snap_eps || (duration - rem) <= snap_eps) {
                return 0.0;
            }
            return rem;
        }
        if step > snap_eps * 2.0 && (duration - raw_next) <= snap_eps {
            return 0.0;
        }
        return raw_next;
    }
    raw_next.rem_euclid(duration)
}

/// 单个动画层，内部支持多槽衰减 Crossfade、基础槽回落与可选 `BoneMask`。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationLayer {
    /// 层名称。
    pub name: String,
    /// 层整体混合权重 `[0.0, 1.0]`。
    pub weight: f32,
    /// 层混合模式（覆盖或叠加）。
    pub blend_mode: LayerBlendMode,
    /// 可选骨骼遮罩；为 `None` 时覆盖全部骨骼。
    pub mask: Option<BoneMask>,
    /// 当前层活跃与淡出中的播放槽位列表。
    slots: Vec<ClipPlayback>,
    /// 非循环自动淡出结束时自动回落的基础槽位配置。
    fallback_clip: Option<FallbackClip>,
}

impl AnimationLayer {
    /// 创建空覆盖动画层。
    #[must_use]
    pub fn new(name: impl Into<String>, weight: f32, mask: Option<BoneMask>) -> Self {
        Self {
            name: name.into(),
            weight: sanitize_weight(weight),
            blend_mode: LayerBlendMode::Override,
            mask,
            slots: Vec::new(),
            fallback_clip: None,
        }
    }

    /// 创建空叠加姿态动画层（相对骨骼默认 bind pose 计算局部增量）。
    #[must_use]
    pub fn new_additive(name: impl Into<String>, weight: f32, mask: Option<BoneMask>) -> Self {
        Self {
            name: name.into(),
            weight: sanitize_weight(weight),
            blend_mode: LayerBlendMode::Additive,
            mask,
            slots: Vec::new(),
            fallback_clip: None,
        }
    }

    /// 设置层混合模式并返回自身。
    #[must_use]
    pub const fn with_blend_mode(mut self, blend_mode: LayerBlendMode) -> Self {
        self.blend_mode = blend_mode;
        self
    }

    /// 显式配置该层在 `OnceAutoFadeOut` 播完后自动淡入回落的基础剪辑。
    pub fn set_fallback_clip(&mut self, clip_index: usize, mode: PlaybackMode, speed: f32) {
        self.fallback_clip = Some(FallbackClip {
            clip_index,
            mode,
            speed: sanitize_speed(speed),
        });
    }

    /// 清除该层的自动回落基础剪辑配置。
    pub fn clear_fallback_clip(&mut self) {
        self.fallback_clip = None;
    }

    /// 清空层内全部运行态播放槽位与回落缓存（用于 PIE 退出复位，保留层配置）。
    pub fn reset_runtime(&mut self) {
        self.slots.clear();
        self.fallback_clip = None;
    }

    /// 立即切换播放指定剪辑（清空旧槽位）。
    pub fn play(&mut self, clip_index: usize, mode: PlaybackMode, speed: f32) {
        self.slots.clear();
        self.fallback_clip = None;
        self.slots
            .push(ClipPlayback::new_immediate(clip_index, mode, speed));
    }

    /// 启动平滑 Crossfade：所有现有槽位按当前权重淡出，新剪辑同时淡入。
    ///
    /// 若新剪辑模式为 `PlaybackMode::OnceAutoFadeOut` 且层内尚未显式指定回落剪辑，
    /// 将自动捕获当前活跃的 `PlaybackMode::Loop` 基础槽位，待非循环剪辑播完后自动平滑回落。
    pub fn crossfade(&mut self, clip_index: usize, duration: f32, mode: PlaybackMode, speed: f32) {
        if matches!(mode, PlaybackMode::OnceAutoFadeOut { .. }) && self.fallback_clip.is_none() {
            if let Some(base_slot) = self
                .slots
                .iter()
                .rev()
                .find(|slot| !slot.fading_out && matches!(slot.mode, PlaybackMode::Loop))
            {
                self.fallback_clip = Some(FallbackClip {
                    clip_index: base_slot.clip_index,
                    mode: base_slot.mode,
                    speed: base_slot.speed,
                });
            }
        } else if matches!(mode, PlaybackMode::Loop) {
            self.fallback_clip = None;
        }

        if self.slots.is_empty() || duration <= 1e-6 || !duration.is_finite() {
            self.slots.clear();
            self.slots
                .push(ClipPlayback::new_immediate(clip_index, mode, speed));
            return;
        }
        for slot in &mut self.slots {
            slot.start_fade_out(duration);
        }
        self.slots
            .retain(|slot| !(slot.fading_out && sanitize_weight(slot.weight) <= 1e-6));
        if self.slots.is_empty() {
            self.slots
                .push(ClipPlayback::new_immediate(clip_index, mode, speed));
        } else {
            self.slots
                .push(ClipPlayback::new_fade_in(clip_index, mode, speed, duration));
        }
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
        let (events, _, _) = self.advance_internal(layer_index, dt, clips, None);
        events
    }

    /// 按固定步长 `dt` 推进层内槽位，同时提取按多槽归一化权重混合的局部 Root Motion 增量。
    pub fn advance_with_root_motion(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
        skeleton: &Skeleton,
        root_motion: RootMotionConfig,
    ) -> (Vec<FiredAnimationEvent>, RootMotionDelta) {
        let (events, delta, _) =
            self.advance_internal(layer_index, dt, clips, Some((skeleton, root_motion)));
        (events, delta)
    }

    /// 内部统一推进实现：同步完成事件扫描、Root Motion 提取与覆盖度、`auto_fade_out` 回落与权重衰减。
    fn advance_internal(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
        root_motion: Option<(&Skeleton, RootMotionConfig)>,
    ) -> (Vec<FiredAnimationEvent>, RootMotionDelta, f32) {
        let mut events = Vec::new();
        if !dt.is_finite() || dt <= 0.0 {
            return (events, RootMotionDelta::ZERO, 0.0);
        }

        let mut rm_contributions: Vec<(f32, RootMotionDelta)> = Vec::new();
        let mut rm_weight_sum = 0.0_f32;
        let mut auto_fallback_fade: Option<f32> = None;

        for slot in &mut self.slots {
            let Some(clip) = clips.get(slot.clip_index) else {
                continue;
            };
            let prev_t = if slot.time.is_finite() {
                slot.time.max(0.0)
            } else {
                0.0
            };
            let prev_w = sanitize_weight(slot.weight);
            slot.weight = prev_w;
            let clean_speed = sanitize_speed(slot.speed);
            slot.speed = clean_speed;
            let looping = matches!(slot.mode, PlaybackMode::Loop);

            let next_t = advance_playback_time(prev_t, dt, clean_speed, clip.duration, looping);

            // Scan half-open [prev_t, next_t) markers on forward advancement, including full wraps.
            if clean_speed > 0.0 {
                let collected =
                    clip.collect_events_for_step(prev_t, dt * clean_speed, next_t, looping);
                for marker in collected {
                    events.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: marker.event_id.clone(),
                    });
                }
            }

            let slot_rm = root_motion.map(|(skeleton, cfg)| {
                extract_clip_root_motion(clip, skeleton, cfg, prev_t, dt, clean_speed, looping)
            });

            slot.time = next_t;

            // Trigger auto fade-out once a non-looping clip reaches its end (including 0-duration).
            if let PlaybackMode::OnceAutoFadeOut { fade_out_duration } = slot.mode
                && !slot.fading_out
                && (clip.duration <= 0.0 || slot.time >= clip.duration)
            {
                slot.start_fade_out(fade_out_duration);
                auto_fallback_fade = Some(fade_out_duration);
            }

            // Deterministically advance fade-in / fade-out weights with NaN/negative guards.
            if slot.fade_rate.is_finite() && slot.fade_rate > 0.0 {
                let target = sanitize_weight(slot.target_weight);
                if slot.weight < target {
                    slot.weight = (slot.weight + slot.fade_rate * dt).min(target);
                } else if slot.weight > target {
                    slot.weight = (slot.weight - slot.fade_rate * dt).max(target);
                }
            }
            slot.weight = sanitize_weight(slot.weight);

            if let Some(delta) = slot_rm {
                let rm_w = if prev_w > 1e-6 { prev_w } else { slot.weight };
                if rm_w > 1e-6 {
                    rm_weight_sum += rm_w;
                    rm_contributions.push((rm_w, delta));
                }
            }
        }

        // 若非循环剪辑触发了 auto_fade_out 且层内已无非淡出槽位，自动淡入回落基础槽位。
        if let Some(fade_dur) = auto_fallback_fade
            && self.slots.iter().all(|slot| slot.fading_out)
            && let Some(fallback) = self.fallback_clip
        {
            let mut fb_slot = ClipPlayback::new_fade_in(
                fallback.clip_index,
                fallback.mode,
                fallback.speed,
                fade_dur,
            );
            if fb_slot.fade_rate > 0.0 {
                fb_slot.weight =
                    (fb_slot.weight + fb_slot.fade_rate * dt).min(fb_slot.target_weight);
            }
            self.slots.push(fb_slot);
        }

        self.slots
            .retain(|slot| !(slot.fading_out && sanitize_weight(slot.weight) <= 1e-6));

        let mut blended_rm = RootMotionDelta::ZERO;
        if rm_weight_sum.is_finite() && rm_weight_sum > 1e-6 {
            for (w, delta) in rm_contributions {
                blended_rm.accumulate(delta.scaled(w / rm_weight_sum));
            }
        }

        (events, blended_rm, sanitize_weight(rm_weight_sum))
    }

    /// 采样并归一化混合当前层的所有活跃槽位，同时返回层内槽位有效覆盖度 `coverage ∈ [0, 1]`。
    ///
    /// 当层内仅剩淡出中的单槽（例如叠加层 `OnceAutoFadeOut` 正在归零）时，`coverage` 随权重
    /// 平滑衰减至 `0.0`，避免归一化后权重保持 `1.0` 导致末帧突跳。
    #[must_use]
    pub fn sample_with_coverage(
        &self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Option<(Vec<JointTransform>, f32)> {
        if self.slots.is_empty() || sanitize_weight(self.weight) <= 1e-6 {
            return None;
        }

        let mut active: Vec<(f32, Vec<JointTransform>)> = Vec::new();
        let mut total_weight = 0.0_f32;
        for slot in &self.slots {
            let slot_w = sanitize_weight(slot.weight);
            if slot_w <= 1e-6 {
                continue;
            }
            let Some(clip) = clips.get(slot.clip_index) else {
                continue;
            };
            let looping = matches!(slot.mode, PlaybackMode::Loop);
            let sampled = clip.sample(skeleton, slot.time, looping);
            total_weight += slot_w;
            active.push((slot_w, sampled));
        }

        if active.is_empty() || !total_weight.is_finite() || total_weight <= 1e-6 {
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
                let norm_w = sanitize_weight(*slot_w / total_weight);
                let trs = pose[j];
                let clean_t = sanitize_vec3(trs.translation, glam::Vec3::ZERO);
                let clean_s = sanitize_vec3(trs.scale, glam::Vec3::ONE);
                let clean_r = normalize_quat_safe(trs.rotation);
                acc_t += clean_t * norm_w;
                acc_s += clean_s * norm_w;

                if running_w <= 1e-6 {
                    acc_r = clean_r;
                    running_w = norm_w;
                } else {
                    running_w += norm_w;
                    let blend_factor = sanitize_weight(norm_w / running_w);
                    acc_r = slerp_shortest_arc(acc_r, clean_r, blend_factor);
                }
            }

            blended.push(JointTransform::from_trs(acc_t, acc_r, acc_s));
        }

        Some((blended, sanitize_weight(total_weight)))
    }

    /// 采样并归一化混合当前层的所有活跃槽位。
    #[must_use]
    pub fn sample(
        &self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Option<Vec<JointTransform>> {
        self.sample_with_coverage(skeleton, clips)
            .map(|(pose, _)| pose)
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

    /// 新增一个覆盖动画层并返回其层索引。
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

    /// 新增一个叠加姿态动画层（`LayerBlendMode::Additive`）并返回其层索引。
    pub fn add_additive_layer(
        &mut self,
        name: impl Into<String>,
        weight: f32,
        mask: Option<BoneMask>,
    ) -> usize {
        let idx = self.layers.len();
        self.layers
            .push(AnimationLayer::new_additive(name, weight, mask));
        idx
    }

    /// 修改指定层的混合模式（覆盖或叠加）。
    pub fn set_layer_blend_mode(
        &mut self,
        layer_index: usize,
        blend_mode: LayerBlendMode,
    ) -> Result<(), AnimationError> {
        let layer_count = self.layers.len();
        let layer = self
            .layers
            .get_mut(layer_index)
            .ok_or(AnimationError::InvalidLayerIndex {
                index: layer_index,
                layer_count,
            })?;
        layer.blend_mode = blend_mode;
        Ok(())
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

    /// 返回全部动画层当前活跃槽位总数（用于 PIE 清零与状态诊断）。
    #[must_use]
    pub fn active_slot_count(&self) -> usize {
        self.layers.iter().map(|layer| layer.slots.len()).sum()
    }

    /// 清空全部动画层的运行态播放槽位与自动回落缓存（保留剪辑库与层结构，供 PIE 退出复位）。
    pub fn reset_runtime(&mut self) {
        for layer in &mut self.layers {
            layer.reset_runtime();
        }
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
        layer.weight = sanitize_weight(weight);
        Ok(())
    }

    /// 为指定层显式设置非循环 `OnceAutoFadeOut` 播完后的自动回落基础剪辑。
    pub fn set_layer_fallback(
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
        layer.set_fallback_clip(clip_index, mode, speed);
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

    /// 计算所有层的覆盖/叠加与 Bone Mask 融合结果，产出最终局部姿态数组。
    #[must_use]
    pub fn evaluate_local_poses(&self, skeleton: &Skeleton) -> Vec<JointTransform> {
        let reference = skeleton.default_local_poses();
        let mut result = reference.clone();

        for layer in &self.layers {
            if layer.mask.as_ref().is_some_and(BoneMask::is_all_zero) {
                continue;
            }
            let Some((layer_pose, coverage)) = layer.sample_with_coverage(skeleton, &self.clips)
            else {
                continue;
            };
            let layer_w =
                sanitize_weight(sanitize_weight(layer.weight) * sanitize_weight(coverage));
            if layer_w <= 1e-6 {
                continue;
            }
            for (joint_idx, (dst, &src)) in result.iter_mut().zip(layer_pose.iter()).enumerate() {
                let mask_w = layer
                    .mask
                    .as_ref()
                    .map_or(1.0, |mask| sanitize_weight(mask.weight(joint_idx)));
                let effective_w = sanitize_weight(layer_w * mask_w);
                if effective_w <= 1e-6 {
                    continue;
                }
                match layer.blend_mode {
                    LayerBlendMode::Override => {
                        if effective_w >= 1.0 - 1e-6 {
                            *dst = src.sanitized();
                        } else {
                            *dst = dst.blend(src, effective_w);
                        }
                    }
                    LayerBlendMode::Additive => {
                        let ref_pose = reference
                            .get(joint_idx)
                            .copied()
                            .unwrap_or(JointTransform::IDENTITY);
                        *dst = blend_joint_additive(*dst, src, ref_pose, effective_w);
                    }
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
        let (fired, _) = self.step_fixed_with_root_motion(dt, skeleton, pose, root_world, None)?;
        Ok(fired)
    }

    /// `FixedUpdate` 阶段调用：推进全部层时间、收集确定性事件、提取可选 Root Motion 增量并更新 `SkeletonPose`。
    ///
    /// 当 `root_motion` 为 `Some(cfg)` 时，按各层对 `cfg.root_joint_index` 的有效遮罩权重混合
    /// 单帧局部增量，并在提交 `SkeletonPose` 前将已提取的根位移/偏航归零。
    pub fn step_fixed_with_root_motion(
        &mut self,
        dt: f32,
        skeleton: &Skeleton,
        pose: &mut SkeletonPose,
        root_world: Mat4,
        root_motion: Option<RootMotionConfig>,
    ) -> Result<(Vec<FiredAnimationEvent>, RootMotionDelta), AnimationError> {
        let mut fired = Vec::new();
        let mut blended_rm = RootMotionDelta::ZERO;

        for (layer_idx, layer) in self.layers.iter_mut().enumerate() {
            if let Some(cfg) = root_motion {
                let (layer_events, layer_rm, rm_coverage) =
                    layer.advance_internal(layer_idx, dt, &self.clips, Some((skeleton, cfg)));
                fired.extend(layer_events);
                if rm_coverage <= 1e-6 {
                    continue;
                }
                let mask_w = layer.mask.as_ref().map_or(1.0, |mask| {
                    sanitize_weight(mask.weight(cfg.root_joint_index))
                });
                let effective_w = sanitize_weight(
                    sanitize_weight(layer.weight) * mask_w * sanitize_weight(rm_coverage),
                );
                if effective_w <= 1e-6 {
                    continue;
                }
                match layer.blend_mode {
                    LayerBlendMode::Override => {
                        if effective_w >= 1.0 - 1e-6 {
                            blended_rm = layer_rm;
                        } else {
                            blended_rm = blended_rm.lerp(layer_rm, effective_w);
                        }
                    }
                    LayerBlendMode::Additive => {
                        blended_rm.accumulate(layer_rm.scaled(effective_w));
                    }
                }
            } else {
                fired.extend(layer.advance(layer_idx, dt, &self.clips));
            }
        }

        let mut local_poses = self.evaluate_local_poses(skeleton);
        if let Some(cfg) = root_motion {
            strip_root_motion_from_pose(&mut local_poses, skeleton, cfg);
        }
        pose.commit_fixed_local_poses(skeleton, &local_poses)?;
        pose.evaluate(skeleton, root_world);
        Ok((fired, blended_rm))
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

    #[test]
    fn once_auto_fade_out_returns_smoothly_to_base_slot_on_base_and_overlay() {
        let skeleton = build_upper_lower_skeleton();
        let idle = const_translation_clip("idle", 1.0, &[(0, Vec3::new(0.0, 0.0, 0.0))]);
        let attack = const_translation_clip("attack", 0.2, &[(0, Vec3::new(10.0, 0.0, 0.0))]);

        let mut player = AnimationPlayer::new(vec![idle, attack]);
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        assert!(player.play(0, 0, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.05, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );

        // 从 idle 切入非循环自动淡出 attack（立即切入，播完后 0.2s 自动淡出回落 idle）。
        assert!(
            player
                .crossfade(
                    0,
                    1,
                    0.0,
                    PlaybackMode::OnceAutoFadeOut {
                        fade_out_duration: 0.2,
                    },
                    1.0,
                )
                .is_ok()
        );
        // 0.1s 仍在 attack 播放中。
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 10.0).abs() < 1e-4);

        // 再推 0.1s 到达末帧 0.2s 并触发 0.2s 自动淡出：本 tick 已推进半程 0.1s，应混合到约 5.0。
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 5.0).abs() < 1e-3);

        // 再推 0.1s 完成淡出，应完全回到 idle (0.0) 且仅剩 1 个活跃基础槽位。
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!(pose.local_poses()[0].translation.x.abs() < 1e-4);
        assert_eq!(player.layers()[0].slots().len(), 1);
        assert_eq!(player.layers()[0].slots()[0].clip_index, 0);
    }
}
