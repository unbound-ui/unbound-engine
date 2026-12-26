use std::collections::BTreeMap;

use glam::{Quat, Vec3, Vec4};

use crate::error::AnimationError;
use crate::event_track::{
    AnimEventPayload, AnimNotifyPhase, AnimationEvent, AnimationEventTrack, AnimationNotifyState,
};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Interpolation {
    Step,
    Linear,
    CubicSpline,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicVec3Keyframe {
    pub in_tangent: Vec3,
    pub value: Vec3,
    pub out_tangent: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicQuatKeyframe {
    pub in_tangent: Vec4,
    pub value: Vec4,
    pub out_tangent: Vec4,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Vec3Track {
    times: Vec<f32>,
    interpolation: Interpolation,
    values: Vec<Vec3>,
    cubic: Vec<CubicVec3Keyframe>,
}

impl Vec3Track {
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

    #[must_use]
    pub const fn interpolation(&self) -> Interpolation {
        self.interpolation
    }

    #[must_use]
    pub fn max_time(&self) -> f32 {
        self.times.last().copied().unwrap_or(0.0)
    }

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
                let k0 = self.cubic[idx];
                let k1 = self.cubic[idx + 1];
                hermite_vec3(k0.value, k0.out_tangent, k1.value, k1.in_tangent, dt, s)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct QuatTrack {
    times: Vec<f32>,
    interpolation: Interpolation,
    values: Vec<Quat>,
    cubic: Vec<CubicQuatKeyframe>,
}

impl QuatTrack {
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

    #[must_use]
    pub const fn interpolation(&self) -> Interpolation {
        self.interpolation
    }

    #[must_use]
    pub fn max_time(&self) -> f32 {
        self.times.last().copied().unwrap_or(0.0)
    }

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
            Interpolation::Linear => slerp_shortest_arc(self.values[idx], self.values[idx + 1], s),
            Interpolation::CubicSpline => {
                let k0 = self.cubic[idx];
                let k1 = self.cubic[idx + 1];
                let v = hermite_vec4(k0.value, k0.out_tangent, k1.value, k1.in_tangent, dt, s);
                normalize_quat_safe(Quat::from_vec4(v))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct JointChannel {
    pub joint_index: usize,
    pub translation: Option<Vec3Track>,
    pub rotation: Option<QuatTrack>,
    pub scale: Option<Vec3Track>,
}

impl JointChannel {
    #[must_use]
    pub const fn new(joint_index: usize) -> Self {
        Self {
            joint_index,
            translation: None,
            rotation: None,
            scale: None,
        }
    }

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

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationEventMarker {
    pub time: f32,
    pub event_id: String,
    pub payload: AnimEventPayload,
    pub phase: AnimNotifyPhase,
}

impl AnimationEventMarker {
    #[must_use]
    pub fn new(time: f32, event_id: impl Into<String>) -> Self {
        let sanitized_time = if time.is_finite() { time.max(0.0) } else { 0.0 };
        Self {
            time: sanitized_time,
            event_id: event_id.into(),
            payload: AnimEventPayload::None,
            phase: AnimNotifyPhase::Instant,
        }
    }

    #[must_use]
    pub fn with_payload(mut self, payload: AnimEventPayload) -> Self {
        self.payload = payload.canonicalized();
        self
    }

    #[must_use]
    pub fn with_phase(mut self, phase: AnimNotifyPhase) -> Self {
        self.phase = phase.canonicalized();
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationClip {
    pub name: String,
    pub duration: f32,
    pub channels: BTreeMap<usize, JointChannel>,
    pub events: Vec<AnimationEventMarker>,
    pub event_track: AnimationEventTrack,
}

impl AnimationClip {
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
            event_track: AnimationEventTrack::new(duration),
        })
    }

    pub fn add_event(&mut self, marker: AnimationEventMarker) {
        let track_event = AnimationEvent::new(marker.time, marker.event_id.clone())
            .with_payload(marker.payload.clone())
            .with_phase(marker.phase);
        self.event_track.add_event(track_event);
        self.events.push(marker);
        self.events.sort_by(|a, b| {
            a.time
                .total_cmp(&b.time)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
    }

    pub fn add_notify_state(&mut self, notify: AnimationNotifyState) {
        self.event_track.add_notify_state(notify);
    }

    #[must_use]
    pub const fn event_track(&self) -> &AnimationEventTrack {
        &self.event_track
    }

    pub fn event_track_mut(&mut self) -> &mut AnimationEventTrack {
        &mut self.event_track
    }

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

    pub fn sample_into(
        &self,
        skeleton: &Skeleton,
        time: f32,
        looping: bool,
        out: &mut [JointTransform],
    ) {
        let sample_t = self.normalize_time(time, looping);
        for (dst, joint) in out.iter_mut().zip(skeleton.joints().iter()) {
            *dst = joint.default_local;
        }

        for (&joint_idx, channel) in &self.channels {
            if let Some(target) = out.get_mut(joint_idx) {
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
    }

    #[must_use]
    pub fn sample(&self, skeleton: &Skeleton, time: f32, looping: bool) -> Vec<JointTransform> {
        let mut poses = vec![JointTransform::IDENTITY; skeleton.joint_count()];
        self.sample_into(skeleton, time, looping, &mut poses);
        poses
    }

    pub fn collect_events_into<'a>(
        &'a self,
        prev_time: f32,
        cur_time: f32,
        looping: bool,
        out: &mut Vec<&'a AnimationEventMarker>,
    ) {
        out.clear();
        if self.events.is_empty()
            || !self.duration.is_finite()
            || self.duration <= 0.0
            || !prev_time.is_finite()
            || !cur_time.is_finite()
        {
            return;
        }
        if looping && cur_time < prev_time {
            for marker in &self.events {
                if marker.time >= prev_time && marker.time < self.duration {
                    out.push(marker);
                }
            }
            for marker in &self.events {
                if marker.time >= 0.0 && marker.time < cur_time {
                    out.push(marker);
                }
            }
        } else if cur_time > prev_time {
            for marker in &self.events {
                if marker.time >= prev_time && marker.time < cur_time {
                    out.push(marker);
                }
            }
        }
    }

    #[must_use]
    pub fn collect_events(
        &self,
        prev_time: f32,
        cur_time: f32,
        looping: bool,
    ) -> Vec<&AnimationEventMarker> {
        let mut fired = Vec::new();
        self.collect_events_into(prev_time, cur_time, looping, &mut fired);
        fired
    }

    pub fn collect_events_for_step_into<'a>(
        &'a self,
        prev_time: f32,
        step: f32,
        cur_time: f32,
        looping: bool,
        out: &mut Vec<&'a AnimationEventMarker>,
    ) {
        out.clear();
        if self.events.is_empty()
            || !self.duration.is_finite()
            || self.duration <= 0.0
            || !prev_time.is_finite()
            || !cur_time.is_finite()
            || !step.is_finite()
            || step <= 0.0
        {
            return;
        }
        if !looping {
            self.collect_events_into(prev_time, cur_time, false, out);
            return;
        }

        let raw_wraps = ((prev_time + step - cur_time) / self.duration).round();
        let total_wraps = if raw_wraps.is_finite() && raw_wraps > 0.0 {
            raw_wraps as usize
        } else {
            0
        };

        if total_wraps == 0 {
            self.collect_events_into(prev_time, cur_time, false, out);
            return;
        }

        for marker in &self.events {
            if marker.time >= prev_time && marker.time < self.duration {
                out.push(marker);
            }
        }
        for _ in 1..total_wraps {
            for marker in &self.events {
                if marker.time >= 0.0 && marker.time < self.duration {
                    out.push(marker);
                }
            }
        }
        for marker in &self.events {
            if marker.time >= 0.0 && marker.time < cur_time {
                out.push(marker);
            }
        }
    }

    #[must_use]
    pub fn collect_events_for_step(
        &self,
        prev_time: f32,
        step: f32,
        cur_time: f32,
        looping: bool,
    ) -> Vec<&AnimationEventMarker> {
        let mut fired = Vec::new();
        self.collect_events_for_step_into(prev_time, step, cur_time, looping, &mut fired);
        fired
    }
}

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

fn hermite_vec3(v0: Vec3, out_tangent: Vec3, v1: Vec3, in_tangent: Vec3, dt: f32, s: f32) -> Vec3 {
    let s2 = s * s;
    let s3 = s2 * s;
    let h00 = 2.0 * s3 - 3.0 * s2 + 1.0;
    let h10 = s3 - 2.0 * s2 + s;
    let h01 = -2.0 * s3 + 3.0 * s2;
    let h11 = s3 - s2;
    v0 * h00 + out_tangent * (dt * h10) + v1 * h01 + in_tangent * (dt * h11)
}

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
