use glam::Mat4;
use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::clip::AnimationClip;
use crate::error::AnimationError;
use crate::event_track::{
    AnimEventPayload, AnimNotifyPhase, AnimationEvent, EventTriggerCursor, NotifyEndReason,
};
use crate::pose::SkeletonPose;
use crate::root_motion::{
    RootMotionConfig, RootMotionDelta, extract_clip_root_motion, strip_root_motion_from_pose,
};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PlaybackMode {
    Loop,
    OnceClamp,
    OnceAutoFadeOut { fade_out_duration: f32 },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LayerBlendMode {
    #[default]
    Override,
    Additive,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoneMask {
    weights: Vec<f32>,
}

impl BoneMask {
    #[must_use]
    pub fn all(joint_count: usize) -> Self {
        Self {
            weights: vec![1.0; joint_count],
        }
    }

    #[must_use]
    pub fn none(joint_count: usize) -> Self {
        Self {
            weights: vec![0.0; joint_count],
        }
    }

    #[must_use]
    pub fn from_weights(weights: Vec<f32>) -> Self {
        Self {
            weights: weights.into_iter().map(sanitize_weight).collect(),
        }
    }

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

    pub fn set_weight(&mut self, joint_index: usize, weight: f32) {
        if let Some(slot) = self.weights.get_mut(joint_index) {
            *slot = sanitize_weight(weight);
        }
    }

    #[must_use]
    pub fn with_weight(mut self, joint_index: usize, weight: f32) -> Self {
        self.set_weight(joint_index, weight);
        self
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    #[must_use]
    pub fn weight(&self, joint_index: usize) -> f32 {
        self.weights.get(joint_index).copied().unwrap_or(0.0)
    }

    #[must_use]
    pub fn weights(&self) -> &[f32] {
        &self.weights
    }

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

    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.weights
            .iter()
            .all(|&weight| sanitize_weight(weight) <= 1e-6)
    }

    #[must_use]
    pub fn max_weight(&self) -> f32 {
        self.weights
            .iter()
            .map(|&weight| sanitize_weight(weight))
            .fold(0.0_f32, f32::max)
    }

    #[must_use]
    pub fn total_weight(&self) -> f32 {
        self.weights
            .iter()
            .map(|&weight| sanitize_weight(weight))
            .sum()
    }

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

    #[must_use]
    pub fn fit_to_skeleton(&self, skeleton: &Skeleton) -> Self {
        let joint_count = skeleton.joint_count();
        let mut weights = Vec::with_capacity(joint_count);
        for idx in 0..joint_count {
            weights.push(sanitize_weight(self.weight(idx)));
        }
        Self { weights }
    }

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

#[inline]
fn sanitize_speed(speed: f32) -> f32 {
    if speed.is_finite() { speed } else { 0.0 }
}

#[inline]
fn sanitize_weight(weight: f32) -> f32 {
    if weight.is_nan() {
        0.0
    } else {
        weight.clamp(0.0, 1.0)
    }
}

#[inline]
fn sanitize_non_negative(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_vec3(v: glam::Vec3, fallback: glam::Vec3) -> glam::Vec3 {
    glam::Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

pub(crate) fn blend_poses_masked_weights_into(
    base: &[JointTransform],
    overlay: &[JointTransform],
    mask_weights: &[f32],
    layer_weight: f32,
    out: &mut Vec<JointTransform>,
) {
    let global_w = sanitize_weight(layer_weight);
    out.clear();
    for (idx, base_pose) in base.iter().enumerate() {
        let base_t = sanitize_vec3(base_pose.translation, glam::Vec3::ZERO);
        let base_r = normalize_quat_safe(base_pose.rotation);
        let base_s = sanitize_vec3(base_pose.scale, glam::Vec3::ONE);

        let mask_w = sanitize_weight(mask_weights.get(idx).copied().unwrap_or(0.0));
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
}

pub fn blend_poses_masked_into(
    base: &[JointTransform],
    overlay: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
    out: &mut Vec<JointTransform>,
) {
    blend_poses_masked_weights_into(base, overlay, mask.weights(), layer_weight, out);
}

#[must_use]
pub fn blend_poses_masked(
    base: &[JointTransform],
    overlay: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
) -> Vec<JointTransform> {
    let mut out = Vec::with_capacity(base.len());
    blend_poses_masked_into(base, overlay, mask, layer_weight, &mut out);
    out
}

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

pub(crate) fn blend_poses_additive_weights_into(
    base: &[JointTransform],
    additive: &[JointTransform],
    reference: &[JointTransform],
    mask_weights: &[f32],
    layer_weight: f32,
    out: &mut Vec<JointTransform>,
) {
    let global_w = sanitize_weight(layer_weight);
    out.clear();
    for (idx, &base_pose) in base.iter().enumerate() {
        let mask_w = sanitize_weight(mask_weights.get(idx).copied().unwrap_or(0.0));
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
}

pub fn blend_poses_additive_into(
    base: &[JointTransform],
    additive: &[JointTransform],
    reference: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
    out: &mut Vec<JointTransform>,
) {
    blend_poses_additive_weights_into(base, additive, reference, mask.weights(), layer_weight, out);
}

#[must_use]
pub fn blend_poses_additive(
    base: &[JointTransform],
    additive: &[JointTransform],
    reference: &[JointTransform],
    mask: &BoneMask,
    layer_weight: f32,
) -> Vec<JointTransform> {
    let mut out = Vec::with_capacity(base.len());
    blend_poses_additive_into(base, additive, reference, mask, layer_weight, &mut out);
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct FiredAnimationEvent {
    pub layer_index: usize,
    pub clip_index: usize,
    pub event_id: String,
    pub payload: AnimEventPayload,
    pub phase: AnimNotifyPhase,
}

impl FiredAnimationEvent {
    pub(crate) fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.layer_index as u64);
        hasher.write_u64(self.clip_index as u64);
        hasher.write_str(&self.event_id);
        self.payload.hash_into(hasher);
        self.phase.hash_into(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FallbackClip {
    pub(crate) clip_index: usize,
    pub(crate) mode: PlaybackMode,
    pub(crate) speed: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClipPlayback {
    pub clip_index: usize,
    pub time: f32,
    pub speed: f32,
    pub mode: PlaybackMode,
    pub weight: f32,
    target_weight: f32,
    fade_rate: f32,
    fading_out: bool,
    event_cursor: EventTriggerCursor,
}

impl ClipPlayback {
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
            event_cursor: EventTriggerCursor::new(matches!(mode, PlaybackMode::Loop)),
        }
    }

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
            event_cursor: EventTriggerCursor::new(matches!(mode, PlaybackMode::Loop)),
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_snapshot_parts(
        clip_index: usize,
        time: f32,
        speed: f32,
        mode: PlaybackMode,
        weight: f32,
        target_weight: f32,
        fade_rate: f32,
        fading_out: bool,
        event_cursor: EventTriggerCursor,
    ) -> Self {
        Self {
            clip_index,
            time: sanitize_non_negative(time),
            speed: sanitize_speed(speed),
            mode,
            weight: sanitize_weight(weight),
            target_weight: sanitize_weight(target_weight),
            fade_rate: sanitize_non_negative(fade_rate),
            fading_out,
            event_cursor,
        }
    }

    #[must_use]
    pub const fn target_weight(&self) -> f32 {
        self.target_weight
    }

    #[must_use]
    pub const fn fade_rate(&self) -> f32 {
        self.fade_rate
    }

    #[must_use]
    pub const fn is_fading_out(&self) -> bool {
        self.fading_out
    }

    #[must_use]
    pub const fn event_cursor(&self) -> &EventTriggerCursor {
        &self.event_cursor
    }

    pub fn event_cursor_mut(&mut self) -> &mut EventTriggerCursor {
        &mut self.event_cursor
    }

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

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationLayer {
    pub name: String,
    pub weight: f32,
    pub blend_mode: LayerBlendMode,
    pub mask: Option<BoneMask>,
    slots: Vec<ClipPlayback>,
    fallback_clip: Option<FallbackClip>,
    pending_events: Vec<FiredAnimationEvent>,
}

impl AnimationLayer {
    #[must_use]
    pub fn new(name: impl Into<String>, weight: f32, mask: Option<BoneMask>) -> Self {
        Self {
            name: name.into(),
            weight: sanitize_weight(weight),
            blend_mode: LayerBlendMode::Override,
            mask,
            slots: Vec::new(),
            fallback_clip: None,
            pending_events: Vec::new(),
        }
    }

    #[must_use]
    pub fn new_additive(name: impl Into<String>, weight: f32, mask: Option<BoneMask>) -> Self {
        Self {
            name: name.into(),
            weight: sanitize_weight(weight),
            blend_mode: LayerBlendMode::Additive,
            mask,
            slots: Vec::new(),
            fallback_clip: None,
            pending_events: Vec::new(),
        }
    }

    #[must_use]
    pub const fn with_blend_mode(mut self, blend_mode: LayerBlendMode) -> Self {
        self.blend_mode = blend_mode;
        self
    }

    pub fn set_fallback_clip(&mut self, clip_index: usize, mode: PlaybackMode, speed: f32) {
        self.fallback_clip = Some(FallbackClip {
            clip_index,
            mode,
            speed: sanitize_speed(speed),
        });
    }

    pub fn clear_fallback_clip(&mut self) {
        self.fallback_clip = None;
    }

    pub fn reset_runtime(&mut self) {
        self.slots.clear();
        self.fallback_clip = None;
        self.pending_events.clear();
    }

    pub fn drain_pending_events(&mut self) -> Vec<FiredAnimationEvent> {
        std::mem::take(&mut self.pending_events)
    }

    pub(crate) const fn fallback_clip(&self) -> Option<FallbackClip> {
        self.fallback_clip
    }

    pub(crate) fn pending_events(&self) -> &[FiredAnimationEvent] {
        &self.pending_events
    }

    pub(crate) fn push_pending_event(&mut self, event: FiredAnimationEvent) {
        self.pending_events.push(event);
    }

    pub(crate) fn restore_runtime_parts(
        &mut self,
        weight: f32,
        blend_mode: LayerBlendMode,
        slots: Vec<ClipPlayback>,
        fallback_clip: Option<FallbackClip>,
        pending_events: Vec<FiredAnimationEvent>,
    ) {
        self.weight = sanitize_weight(weight);
        self.blend_mode = blend_mode;
        self.slots = slots;
        self.fallback_clip = fallback_clip;
        self.pending_events = pending_events;
    }

    fn flush_slots_events(
        &mut self,
        layer_index: usize,
        clips: &[AnimationClip],
        reason: NotifyEndReason,
    ) -> Vec<FiredAnimationEvent> {
        let mut flushed = Vec::new();
        for slot in &mut self.slots {
            if let Some(clip) = clips.get(slot.clip_index) {
                for ev in slot
                    .event_cursor
                    .flush_active_notifies(clip.event_track(), reason)
                {
                    flushed.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: ev.name,
                        payload: ev.payload,
                        phase: ev.phase,
                    });
                }
            }
        }
        flushed
    }

    fn reset_runtime_with_events(
        &mut self,
        layer_index: usize,
        clips: &[AnimationClip],
    ) -> Vec<FiredAnimationEvent> {
        let mut flushed = std::mem::take(&mut self.pending_events);
        for slot in &mut self.slots {
            if let Some(clip) = clips.get(slot.clip_index) {
                for ev in slot
                    .event_cursor
                    .reset_pie_state_collecting(clip.event_track())
                {
                    flushed.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: ev.name,
                        payload: ev.payload,
                        phase: ev.phase,
                    });
                }
            }
        }
        self.slots.clear();
        self.fallback_clip = None;
        flushed
    }

    pub fn play(&mut self, clip_index: usize, mode: PlaybackMode, speed: f32) {
        self.slots.clear();
        self.fallback_clip = None;
        self.slots
            .push(ClipPlayback::new_immediate(clip_index, mode, speed));
    }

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

    #[must_use]
    pub fn slots(&self) -> &[ClipPlayback] {
        &self.slots
    }

    pub fn advance(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
    ) -> Vec<FiredAnimationEvent> {
        let mut events = Vec::new();
        let mut rm_contributions = Vec::new();
        let mut event_scratch = Vec::new();
        let _ = self.advance_internal_into(
            layer_index,
            dt,
            clips,
            None,
            &mut events,
            &mut rm_contributions,
            &mut event_scratch,
        );
        events
    }

    pub fn advance_with_root_motion(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
        skeleton: &Skeleton,
        root_motion: RootMotionConfig,
    ) -> (Vec<FiredAnimationEvent>, RootMotionDelta) {
        let mut events = Vec::new();
        let mut rm_contributions = Vec::new();
        let mut event_scratch = Vec::new();
        let (delta, _) = self.advance_internal_into(
            layer_index,
            dt,
            clips,
            Some((skeleton, root_motion)),
            &mut events,
            &mut rm_contributions,
            &mut event_scratch,
        );
        (events, delta)
    }

    #[expect(clippy::too_many_arguments)]
    fn advance_internal_into(
        &mut self,
        layer_index: usize,
        dt: f32,
        clips: &[AnimationClip],
        root_motion: Option<(&Skeleton, RootMotionConfig)>,
        out_events: &mut Vec<FiredAnimationEvent>,
        rm_contributions: &mut Vec<(f32, RootMotionDelta)>,
        event_scratch: &mut Vec<AnimationEvent>,
    ) -> (RootMotionDelta, f32) {
        if !self.pending_events.is_empty() {
            out_events.extend(self.pending_events.drain(..));
        }
        if !dt.is_finite() || dt <= 0.0 {
            return (RootMotionDelta::ZERO, 0.0);
        }

        rm_contributions.clear();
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
            slot.event_cursor.set_looping(looping);

            let next_t = advance_playback_time(prev_t, dt, clean_speed, clip.duration, looping);

            if clean_speed != 0.0 {
                slot.event_cursor
                    .advance_into(clip.event_track(), dt * clean_speed, event_scratch);
                for ev in event_scratch.drain(..) {
                    out_events.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: ev.name,
                        payload: ev.payload,
                        phase: ev.phase,
                    });
                }
            }

            let slot_rm = root_motion.map(|(skeleton, cfg)| {
                extract_clip_root_motion(clip, skeleton, cfg, prev_t, dt, clean_speed, looping)
            });

            slot.time = next_t;

            if let PlaybackMode::OnceAutoFadeOut { fade_out_duration } = slot.mode
                && !slot.fading_out
                && (clip.duration <= 0.0 || slot.time >= clip.duration)
            {
                slot.start_fade_out(fade_out_duration);
                auto_fallback_fade = Some(fade_out_duration);
            }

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

        for slot in &mut self.slots {
            if slot.fading_out
                && sanitize_weight(slot.weight) <= 1e-6
                && let Some(clip) = clips.get(slot.clip_index)
            {
                slot.event_cursor
                    .notify_state_exited_into(clip.event_track(), event_scratch);
                for ev in event_scratch.drain(..) {
                    out_events.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: ev.name,
                        payload: ev.payload,
                        phase: ev.phase,
                    });
                }
            }
        }

        self.slots
            .retain(|slot| !(slot.fading_out && sanitize_weight(slot.weight) <= 1e-6));

        let mut blended_rm = RootMotionDelta::ZERO;
        if rm_weight_sum.is_finite() && rm_weight_sum > 1e-6 {
            for &(w, delta) in rm_contributions.iter() {
                blended_rm.accumulate(delta.scaled(w / rm_weight_sum));
            }
        }

        (blended_rm, sanitize_weight(rm_weight_sum))
    }

    pub fn sample_with_coverage_into(
        &self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
        slot_scratch: &mut Vec<JointTransform>,
        out: &mut Vec<JointTransform>,
    ) -> Option<f32> {
        if self.slots.is_empty() || sanitize_weight(self.weight) <= 1e-6 {
            return None;
        }

        let mut active_count = 0usize;
        let mut total_weight = 0.0_f32;
        for slot in &self.slots {
            let slot_w = sanitize_weight(slot.weight);
            if slot_w <= 1e-6 || clips.get(slot.clip_index).is_none() {
                continue;
            }
            total_weight += slot_w;
            active_count += 1;
        }

        if active_count == 0 || !total_weight.is_finite() || total_weight <= 1e-6 {
            return None;
        }

        let joint_count = skeleton.joint_count();
        slot_scratch.resize(joint_count, JointTransform::IDENTITY);
        out.clear();
        out.resize(
            joint_count,
            JointTransform {
                translation: glam::Vec3::ZERO,
                rotation: glam::Quat::IDENTITY,
                scale: glam::Vec3::ZERO,
            },
        );

        let mut running_w = 0.0_f32;
        for slot in &self.slots {
            let slot_w = sanitize_weight(slot.weight);
            if slot_w <= 1e-6 {
                continue;
            }
            let Some(clip) = clips.get(slot.clip_index) else {
                continue;
            };
            let looping = matches!(slot.mode, PlaybackMode::Loop);
            clip.sample_into(skeleton, slot.time, looping, slot_scratch);

            let norm_w = sanitize_weight(slot_w / total_weight);
            let first_slot = running_w <= 1e-6;
            let blend_factor = if first_slot {
                running_w = norm_w;
                0.0
            } else {
                running_w += norm_w;
                sanitize_weight(norm_w / running_w)
            };

            for (dst, &trs) in out.iter_mut().zip(slot_scratch.iter()) {
                let clean_t = sanitize_vec3(trs.translation, glam::Vec3::ZERO);
                let clean_s = sanitize_vec3(trs.scale, glam::Vec3::ONE);
                let clean_r = normalize_quat_safe(trs.rotation);
                dst.translation += clean_t * norm_w;
                dst.scale += clean_s * norm_w;
                if first_slot {
                    dst.rotation = clean_r;
                } else {
                    dst.rotation = slerp_shortest_arc(dst.rotation, clean_r, blend_factor);
                }
            }
        }

        for dst in out.iter_mut() {
            *dst = JointTransform::from_trs(dst.translation, dst.rotation, dst.scale);
        }

        Some(sanitize_weight(total_weight))
    }

    #[must_use]
    pub fn sample_with_coverage(
        &self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Option<(Vec<JointTransform>, f32)> {
        let mut slot_scratch = Vec::new();
        let mut out = Vec::new();
        let coverage =
            self.sample_with_coverage_into(skeleton, clips, &mut slot_scratch, &mut out)?;
        Some((out, coverage))
    }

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

#[derive(Debug, Default, Clone)]
pub struct PoseEvalScratch {
    reference: Vec<JointTransform>,
    result: Vec<JointTransform>,
    layer_pose: Vec<JointTransform>,
    slot_scratch: Vec<JointTransform>,
    rm_contributions: Vec<(f32, RootMotionDelta)>,
    event_scratch: Vec<AnimationEvent>,
}

impl PoseEvalScratch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reference: Vec::new(),
            result: Vec::new(),
            layer_pose: Vec::new(),
            slot_scratch: Vec::new(),
            rm_contributions: Vec::new(),
            event_scratch: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn buffer_ptrs_and_caps(&self) -> [(usize, usize); 4] {
        let r0 = (self.reference.as_ptr() as usize, self.reference.capacity());
        let r1 = (self.result.as_ptr() as usize, self.result.capacity());
        let r2 = (
            self.layer_pose.as_ptr() as usize,
            self.layer_pose.capacity(),
        );
        let r3 = (
            self.slot_scratch.as_ptr() as usize,
            self.slot_scratch.capacity(),
        );
        [r0, r1, r2, r3]
    }
}

impl PartialEq for PoseEvalScratch {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

fn evaluate_layers_into_scratch(
    layers: &[AnimationLayer],
    clips: &[AnimationClip],
    skeleton: &Skeleton,
    scratch: &mut PoseEvalScratch,
) {
    scratch.reference.clear();
    for joint in skeleton.joints() {
        scratch.reference.push(joint.default_local);
    }
    scratch.result.clear();
    scratch.result.extend_from_slice(&scratch.reference);

    for layer in layers {
        if layer.mask.as_ref().is_some_and(BoneMask::is_all_zero) {
            continue;
        }
        let Some(coverage) = layer.sample_with_coverage_into(
            skeleton,
            clips,
            &mut scratch.slot_scratch,
            &mut scratch.layer_pose,
        ) else {
            continue;
        };
        let raw_layer_w = sanitize_weight(layer.weight) * sanitize_weight(coverage);
        let layer_w = sanitize_weight(raw_layer_w);
        if layer_w <= 1e-6 {
            continue;
        }
        for (joint_idx, (dst, &src)) in scratch
            .result
            .iter_mut()
            .zip(scratch.layer_pose.iter())
            .enumerate()
        {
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
                    let ref_pose = scratch
                        .reference
                        .get(joint_idx)
                        .copied()
                        .unwrap_or(JointTransform::IDENTITY);
                    *dst = blend_joint_additive(*dst, src, ref_pose, effective_w);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationPlayer {
    clips: Vec<AnimationClip>,
    layers: Vec<AnimationLayer>,
    scratch: PoseEvalScratch,
}

impl AnimationPlayer {
    #[must_use]
    pub fn new(clips: Vec<AnimationClip>) -> Self {
        Self {
            clips,
            layers: vec![AnimationLayer::new("base", 1.0, None)],
            scratch: PoseEvalScratch::new(),
        }
    }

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

    #[must_use]
    pub fn clips(&self) -> &[AnimationClip] {
        &self.clips
    }

    #[must_use]
    pub fn layers(&self) -> &[AnimationLayer] {
        &self.layers
    }

    pub(crate) fn layers_mut(&mut self) -> &mut [AnimationLayer] {
        &mut self.layers
    }

    pub(crate) fn push_layer_event(&mut self, layer_index: usize, event: FiredAnimationEvent) {
        if let Some(layer) = self.layers.get_mut(layer_index) {
            layer.push_pending_event(event);
        }
    }

    #[must_use]
    pub fn active_slot_count(&self) -> usize {
        self.layers.iter().map(|layer| layer.slots.len()).sum()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.layers.len() as u64);
        for layer in &self.layers {
            hasher.write_str(&layer.name);
            hasher.write_f32(sanitize_weight(layer.weight));
            hasher.write_u32(match layer.blend_mode {
                LayerBlendMode::Override => 0,
                LayerBlendMode::Additive => 1,
            });
            hasher.write_u64(layer.slots.len() as u64);
            for slot in &layer.slots {
                hasher.write_u64(slot.clip_index as u64);
                hasher.write_f32(sanitize_non_negative(slot.time));
                hasher.write_f32(sanitize_speed(slot.speed));
                match slot.mode {
                    PlaybackMode::Loop => hasher.write_u32(0),
                    PlaybackMode::OnceClamp => hasher.write_u32(1),
                    PlaybackMode::OnceAutoFadeOut { fade_out_duration } => {
                        hasher.write_u32(2);
                        hasher.write_f32(sanitize_non_negative(fade_out_duration));
                    }
                }
                hasher.write_f32(sanitize_weight(slot.weight));
                hasher.write_f32(sanitize_weight(slot.target_weight));
                hasher.write_f32(sanitize_non_negative(slot.fade_rate));
                hasher.write_bool(slot.fading_out);
                hasher.write_bytes(&slot.event_cursor.state_hash());
            }
            match layer.fallback_clip {
                Some(fb) => {
                    hasher.write_bool(true);
                    hasher.write_u64(fb.clip_index as u64);
                    match fb.mode {
                        PlaybackMode::Loop => hasher.write_u32(0),
                        PlaybackMode::OnceClamp => hasher.write_u32(1),
                        PlaybackMode::OnceAutoFadeOut { fade_out_duration } => {
                            hasher.write_u32(2);
                            hasher.write_f32(sanitize_non_negative(fade_out_duration));
                        }
                    }
                    hasher.write_f32(sanitize_speed(fb.speed));
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u64(layer.pending_events.len() as u64);
            for ev in &layer.pending_events {
                ev.hash_into(&mut hasher);
            }
        }
        hasher.finalize()
    }

    pub fn reset_runtime(&mut self) {
        let _ = self.reset_runtime_with_events();
    }

    pub fn reset_runtime_with_events(&mut self) -> Vec<FiredAnimationEvent> {
        let mut flushed = Vec::new();
        for (layer_idx, layer) in self.layers.iter_mut().enumerate() {
            flushed.extend(layer.reset_runtime_with_events(layer_idx, &self.clips));
        }
        flushed
    }

    pub fn seek_layer(
        &mut self,
        layer_index: usize,
        target_time: f32,
    ) -> Result<Vec<FiredAnimationEvent>, AnimationError> {
        let layer_count = self.layers.len();
        let layer = self
            .layers
            .get_mut(layer_index)
            .ok_or(AnimationError::InvalidLayerIndex {
                index: layer_index,
                layer_count,
            })?;
        let mut ended = Vec::new();
        for slot in &mut layer.slots {
            if let Some(clip) = self.clips.get(slot.clip_index) {
                for ev in slot.event_cursor.seek(clip.event_track(), target_time) {
                    ended.push(FiredAnimationEvent {
                        layer_index,
                        clip_index: slot.clip_index,
                        event_id: ev.name,
                        payload: ev.payload,
                        phase: ev.phase,
                    });
                }
                slot.time = slot.event_cursor.current_time();
            }
        }
        Ok(ended)
    }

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
        let exited =
            layer.flush_slots_events(layer_index, &self.clips, NotifyEndReason::StateExited);
        layer.pending_events.extend(exited);
        layer.play(clip_index, mode, speed);
        Ok(())
    }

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
        if duration <= 1e-6 || !duration.is_finite() {
            let exited =
                layer.flush_slots_events(layer_index, &self.clips, NotifyEndReason::StateExited);
            layer.pending_events.extend(exited);
        }
        layer.crossfade(clip_index, duration, mode, speed);
        Ok(())
    }

    #[must_use]
    pub fn evaluate_local_poses(&self, skeleton: &Skeleton) -> Vec<JointTransform> {
        let mut scratch = PoseEvalScratch::new();
        evaluate_layers_into_scratch(&self.layers, &self.clips, skeleton, &mut scratch);
        scratch.result
    }

    pub fn evaluate_local_poses_into(
        &mut self,
        skeleton: &Skeleton,
        out: &mut Vec<JointTransform>,
    ) {
        evaluate_layers_into_scratch(&self.layers, &self.clips, skeleton, &mut self.scratch);
        out.clear();
        out.extend_from_slice(&self.scratch.result);
    }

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

    pub fn step_fixed_into(
        &mut self,
        dt: f32,
        skeleton: &Skeleton,
        pose: &mut SkeletonPose,
        root_world: Mat4,
        root_motion: Option<RootMotionConfig>,
        out_events: &mut Vec<FiredAnimationEvent>,
    ) -> Result<RootMotionDelta, AnimationError> {
        out_events.clear();
        let mut blended_rm = RootMotionDelta::ZERO;
        let Self {
            clips,
            layers,
            scratch,
        } = self;

        for (layer_idx, layer) in layers.iter_mut().enumerate() {
            if let Some(cfg) = root_motion {
                let (layer_rm, rm_coverage) = layer.advance_internal_into(
                    layer_idx,
                    dt,
                    clips,
                    Some((skeleton, cfg)),
                    out_events,
                    &mut scratch.rm_contributions,
                    &mut scratch.event_scratch,
                );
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
                let _ = layer.advance_internal_into(
                    layer_idx,
                    dt,
                    clips,
                    None,
                    out_events,
                    &mut scratch.rm_contributions,
                    &mut scratch.event_scratch,
                );
            }
        }

        evaluate_layers_into_scratch(layers, clips, skeleton, scratch);
        if let Some(cfg) = root_motion {
            strip_root_motion_from_pose(&mut scratch.result, skeleton, cfg);
        }
        pose.commit_fixed_local_poses(skeleton, &scratch.result)?;
        pose.evaluate(skeleton, root_world);
        Ok(blended_rm)
    }

    pub fn step_fixed_with_root_motion(
        &mut self,
        dt: f32,
        skeleton: &Skeleton,
        pose: &mut SkeletonPose,
        root_world: Mat4,
        root_motion: Option<RootMotionConfig>,
    ) -> Result<(Vec<FiredAnimationEvent>, RootMotionDelta), AnimationError> {
        let mut fired = Vec::new();
        let blended_rm =
            self.step_fixed_into(dt, skeleton, pose, root_world, root_motion, &mut fired)?;
        Ok((fired, blended_rm))
    }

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

        assert!(player.crossfade(0, 1, 0.4, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.2, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 5.0).abs() < 1e-4);

        let before_interrupt = pose.local_poses()[0].translation.x;
        assert!(player.crossfade(0, 2, 0.4, PlaybackMode::Loop, 1.0).is_ok());
        assert!(
            player
                .step_fixed(0.01, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        let after_one_tick = pose.local_poses()[0].translation.x;
        assert!((after_one_tick - before_interrupt).abs() < 0.6);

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
        let run_clip = const_translation_clip(
            "run",
            1.0,
            &[
                (1, Vec3::new(0.0, 0.0, 5.0)),
                (2, Vec3::new(0.0, 1.0, 0.0)),
                (3, Vec3::new(0.0, 0.0, 0.0)),
            ],
        );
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

        assert!((pose.local_poses()[1].translation - Vec3::new(0.0, 0.0, 5.0)).length() < 1e-5);
        assert!((pose.local_poses()[2].translation - Vec3::new(0.0, 2.0, 0.0)).length() < 1e-5);
        assert!((pose.local_poses()[3].translation - Vec3::new(4.0, 0.0, 0.0)).length() < 1e-5);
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
        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 10.0).abs() < 1e-4);

        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!((pose.local_poses()[0].translation.x - 5.0).abs() < 1e-3);

        assert!(
            player
                .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
                .is_ok()
        );
        assert!(pose.local_poses()[0].translation.x.abs() < 1e-4);
        assert_eq!(player.layers()[0].slots().len(), 1);
        assert_eq!(player.layers()[0].slots()[0].clip_index, 0);
    }

    #[test]
    fn pose_eval_scratch_reuses_buffers_and_matches_evaluate_bit_exact() {
        let skeleton = build_upper_lower_skeleton();
        let clip_a = const_translation_clip(
            "a",
            1.0,
            &[
                (0, Vec3::new(0.0, 0.0, 0.0)),
                (1, Vec3::new(0.0, 0.0, 2.0)),
                (2, Vec3::new(0.0, 1.0, 0.0)),
                (3, Vec3::new(1.0, 0.0, 0.0)),
            ],
        );
        let clip_b = const_translation_clip(
            "b",
            1.0,
            &[
                (0, Vec3::new(1.5, 0.0, 0.0)),
                (1, Vec3::new(0.0, 0.0, 5.0)),
                (2, Vec3::new(0.0, 1.5, 0.0)),
                (3, Vec3::new(3.0, 0.5, 0.0)),
            ],
        );
        let upper_mask = match BoneMask::from_subtree(&skeleton, "spine_upper") {
            Ok(m) => m,
            Err(err) => panic!("expected valid upper mask: {err}"),
        };

        let mut player = AnimationPlayer::new(vec![clip_a, clip_b]);
        let add_layer = player.add_additive_layer("upper_add", 0.5, Some(upper_mask));
        let r_play = player.play(0, 0, PlaybackMode::Loop, 1.0);
        assert!(r_play.is_ok());
        let r_fade = player.crossfade(0, 1, 2.0, PlaybackMode::Loop, 1.0);
        assert!(r_fade.is_ok());
        let r_add = player.play(add_layer, 1, PlaybackMode::Loop, 1.0);
        assert!(r_add.is_ok());

        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        let mut events = Vec::with_capacity(4);
        let dt = 1.0 / 60.0;
        let root = Mat4::IDENTITY;
        let r_warm = player.step_fixed_into(dt, &skeleton, &mut pose, root, None, &mut events);
        assert!(r_warm.is_ok());
        let warmed = player.scratch.buffer_ptrs_and_caps();
        for &(_, cap) in &warmed {
            assert!(cap >= skeleton.joint_count());
        }

        let mut out_pose = Vec::with_capacity(skeleton.joint_count());
        for _ in 0..90 {
            let r_step = player.step_fixed_into(dt, &skeleton, &mut pose, root, None, &mut events);
            assert!(r_step.is_ok());
            let expected = player.evaluate_local_poses(&skeleton);
            player.evaluate_local_poses_into(&skeleton, &mut out_pose);
            assert_eq!(out_pose.len(), expected.len());
            for (lhs, rhs) in out_pose.iter().zip(expected.iter()) {
                assert_eq!(
                    lhs.translation.to_array().map(f32::to_bits),
                    rhs.translation.to_array().map(f32::to_bits)
                );
                assert_eq!(
                    lhs.rotation.to_array().map(f32::to_bits),
                    rhs.rotation.to_array().map(f32::to_bits)
                );
                assert_eq!(
                    lhs.scale.to_array().map(f32::to_bits),
                    rhs.scale.to_array().map(f32::to_bits)
                );
            }
        }

        assert_eq!(player.scratch.buffer_ptrs_and_caps(), warmed);
    }
}
