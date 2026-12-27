use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::clip::AnimationClip;
use crate::error::AnimationError;
use crate::mixer::AnimationPlayer;
use crate::pose::SkeletonPose;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSampleWeight {
    pub clip_index: usize,
    pub weight: f32,
    pub speed: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSample1D {
    pub clip_index: usize,
    pub threshold: f32,
    pub speed: f32,
}

impl BlendSample1D {
    #[must_use]
    pub fn new(clip_index: usize, threshold: f32) -> Self {
        Self::with_speed(clip_index, threshold, 1.0)
    }

    #[must_use]
    pub fn with_speed(clip_index: usize, threshold: f32, speed: f32) -> Self {
        Self {
            clip_index,
            threshold: sanitize_coord(threshold),
            speed: sanitize_speed(speed),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendTree1D {
    samples: Vec<BlendSample1D>,
}

impl BlendTree1D {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_samples(samples: Vec<BlendSample1D>) -> Self {
        let mut tree = Self {
            samples: samples
                .into_iter()
                .map(|s| BlendSample1D::with_speed(s.clip_index, s.threshold, s.speed))
                .collect(),
        };
        tree.sort_deterministic();
        tree
    }

    pub fn add_sample(&mut self, clip_index: usize, threshold: f32) -> &mut Self {
        self.add_sample_with_speed(clip_index, threshold, 1.0)
    }

    pub fn add_sample_with_speed(
        &mut self,
        clip_index: usize,
        threshold: f32,
        speed: f32,
    ) -> &mut Self {
        self.samples
            .push(BlendSample1D::with_speed(clip_index, threshold, speed));
        self.sort_deterministic();
        self
    }

    #[must_use]
    pub fn samples(&self) -> &[BlendSample1D] {
        &self.samples
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    fn sort_deterministic(&mut self) {
        self.samples.sort_by(|a, b| {
            a.threshold
                .total_cmp(&b.threshold)
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
    }

    pub fn evaluate_weights_into(&self, param: f32, out: &mut Vec<BlendSampleWeight>) {
        out.clear();
        let Some(first) = self.samples.first() else {
            return;
        };
        if self.samples.len() == 1 {
            out.push(BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            });
            return;
        }

        let Some(last) = self.samples.last() else {
            return;
        };

        let clean_param = if param.is_nan() {
            0.0
        } else if param == f32::INFINITY {
            last.threshold
        } else if param == f32::NEG_INFINITY {
            first.threshold
        } else {
            param
        };

        if clean_param <= first.threshold {
            equal_weights_at_threshold_into(&self.samples, first.threshold, out);
            return;
        }
        if clean_param >= last.threshold {
            equal_weights_at_threshold_into(&self.samples, last.threshold, out);
            return;
        }

        let mut right_idx = self.samples.len() - 1;
        for (idx, sample) in self.samples.iter().enumerate() {
            if sample.threshold >= clean_param {
                right_idx = idx;
                break;
            }
        }

        let right = self.samples[right_idx];
        if (right.threshold - clean_param).abs() <= 1e-6 {
            equal_weights_at_threshold_into(&self.samples, right.threshold, out);
            return;
        }

        let left_idx = right_idx.saturating_sub(1);
        let left = self.samples[left_idx];
        let span = f64::from(right.threshold) - f64::from(left.threshold);
        if !span.is_finite() || span <= 1e-12 {
            equal_weights_at_threshold_into(&self.samples, left.threshold, out);
            return;
        }

        let t = ((f64::from(clean_param) - f64::from(left.threshold)) / span).clamp(0.0, 1.0);
        let w_right = t as f32;
        let w_left = (1.0 - t) as f32;
        out.push(BlendSampleWeight {
            clip_index: left.clip_index,
            weight: w_left,
            speed: left.speed,
        });
        out.push(BlendSampleWeight {
            clip_index: right.clip_index,
            weight: w_right,
            speed: right.speed,
        });
        normalize_weight_entries_in_place(out);
    }

    #[must_use]
    pub fn evaluate_weights(&self, param: f32) -> Vec<BlendSampleWeight> {
        let mut out = Vec::new();
        self.evaluate_weights_into(param, &mut out);
        out
    }

    #[must_use]
    pub fn evaluate_local_poses(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Vec<JointTransform> {
        let weights = self.evaluate_weights(param);
        blend_clips_weighted(&weights, time, looping, skeleton, clips)
    }

    #[must_use]
    pub fn evaluate_with_player(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
    ) -> Vec<JointTransform> {
        self.evaluate_local_poses(param, time, looping, skeleton, player.clips())
    }

    #[expect(clippy::too_many_arguments)]
    pub fn evaluate_into_pose(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
        pose: &mut SkeletonPose,
        root_world: Mat4,
    ) -> Result<(), AnimationError> {
        let local = self.evaluate_with_player(param, time, looping, skeleton, player);
        pose.commit_fixed_local_poses(skeleton, &local)?;
        pose.evaluate(skeleton, root_world);
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendSpace1D {
    samples: Vec<BlendSample1D>,
}

impl BlendSpace1D {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_samples(samples: Vec<BlendSample1D>) -> Self {
        let mut space = Self {
            samples: samples
                .into_iter()
                .map(|s| BlendSample1D::with_speed(s.clip_index, s.threshold, s.speed))
                .collect(),
        };
        space.sort_and_dedup();
        space
    }

    pub fn add_sample(&mut self, clip_index: usize, threshold: f32) -> &mut Self {
        self.add_sample_with_speed(clip_index, threshold, 1.0)
    }

    pub fn add_sample_with_speed(
        &mut self,
        clip_index: usize,
        threshold: f32,
        speed: f32,
    ) -> &mut Self {
        self.samples
            .push(BlendSample1D::with_speed(clip_index, threshold, speed));
        self.sort_and_dedup();
        self
    }

    #[must_use]
    pub fn samples(&self) -> &[BlendSample1D] {
        &self.samples
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    #[must_use]
    pub fn min_threshold(&self) -> Option<f32> {
        self.samples.first().map(|s| s.threshold)
    }

    #[must_use]
    pub fn max_threshold(&self) -> Option<f32> {
        self.samples.last().map(|s| s.threshold)
    }

    fn sort_and_dedup(&mut self) {
        self.samples.sort_by(|a, b| {
            a.threshold
                .total_cmp(&b.threshold)
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
        self.samples
            .dedup_by(|later, earlier| (later.threshold - earlier.threshold).abs() <= 1e-6);
    }

    pub fn evaluate_weights_into(&self, param: f32, out: &mut Vec<BlendSampleWeight>) {
        out.clear();
        let Some(first) = self.samples.first() else {
            return;
        };
        if self.samples.len() == 1 {
            out.push(BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            });
            return;
        }

        let Some(last) = self.samples.last() else {
            return;
        };

        let clamped = sanitize_query_axis(param, first.threshold, last.threshold)
            .clamp(first.threshold, last.threshold);

        if clamped <= first.threshold || (clamped - first.threshold).abs() <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            });
            return;
        }
        if clamped >= last.threshold || (last.threshold - clamped).abs() <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: last.clip_index,
                weight: 1.0,
                speed: last.speed,
            });
            return;
        }

        let mut right_idx = self.samples.len() - 1;
        for (idx, sample) in self.samples.iter().enumerate() {
            if sample.threshold >= clamped {
                right_idx = idx;
                break;
            }
        }

        let right = self.samples[right_idx];
        if (right.threshold - clamped).abs() <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: right.clip_index,
                weight: 1.0,
                speed: right.speed,
            });
            return;
        }

        let left = self.samples[right_idx.saturating_sub(1)];
        if (clamped - left.threshold).abs() <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            });
            return;
        }

        let span = f64::from(right.threshold) - f64::from(left.threshold);
        if !span.is_finite() || span <= 1e-12 {
            out.push(BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            });
            return;
        }

        let t = ((f64::from(clamped) - f64::from(left.threshold)) / span).clamp(0.0, 1.0);
        let (w_left, w_right) = exact_unit_pair(1.0 - t, t);

        if w_left <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: right.clip_index,
                weight: 1.0,
                speed: right.speed,
            });
            return;
        }
        if w_right <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            });
            return;
        }

        out.push(BlendSampleWeight {
            clip_index: left.clip_index,
            weight: w_left,
            speed: left.speed,
        });
        out.push(BlendSampleWeight {
            clip_index: right.clip_index,
            weight: w_right,
            speed: right.speed,
        });
    }

    #[must_use]
    pub fn evaluate_weights(&self, param: f32) -> Vec<BlendSampleWeight> {
        let mut out = Vec::new();
        self.evaluate_weights_into(param, &mut out);
        out
    }

    #[must_use]
    pub fn evaluate_weight_map(&self, param: f32) -> BTreeMap<usize, f32> {
        let mut map = BTreeMap::new();
        for entry in self.evaluate_weights(param) {
            *map.entry(entry.clip_index).or_insert(0.0) += entry.weight;
        }
        map
    }

    pub fn sanitize_and_normalize_weights_into(
        entries: &[BlendSampleWeight],
        merged_scratch: &mut Vec<(usize, f64, f32)>,
        out: &mut Vec<BlendSampleWeight>,
    ) {
        out.clear();
        merged_scratch.clear();
        for entry in entries {
            let clean_w = if entry.weight.is_finite() && entry.weight > 0.0 {
                f64::from(entry.weight)
            } else {
                0.0
            };
            if clean_w <= 1e-12 {
                continue;
            }
            let clean_speed = sanitize_speed(entry.speed);
            if let Some(existing) = merged_scratch
                .iter_mut()
                .find(|(idx, _, _)| *idx == entry.clip_index)
            {
                existing.1 += clean_w;
            } else {
                merged_scratch.push((entry.clip_index, clean_w, clean_speed));
            }
        }

        if merged_scratch.is_empty() {
            return;
        }

        // In-place insertion sort by clip_index (zero allocation, deterministic ascending order).
        for i in 1..merged_scratch.len() {
            let mut j = i;
            while j > 0 && merged_scratch[j - 1].0 > merged_scratch[j].0 {
                merged_scratch.swap(j - 1, j);
                j -= 1;
            }
        }

        let total: f64 = merged_scratch.iter().map(|(_, w, _)| *w).sum();
        if !total.is_finite() || total <= 1e-12 {
            return;
        }

        for item in merged_scratch.iter_mut() {
            item.1 = (item.1 / total).clamp(0.0, 1.0);
        }

        if merged_scratch.len() == 1 {
            let (clip_index, _, speed) = merged_scratch[0];
            out.push(BlendSampleWeight {
                clip_index,
                weight: 1.0,
                speed,
            });
            return;
        }

        if merged_scratch.len() == 2 {
            let (w0, w1) = exact_unit_pair(merged_scratch[0].1, merged_scratch[1].1);
            if w0 > 0.0 {
                out.push(BlendSampleWeight {
                    clip_index: merged_scratch[0].0,
                    weight: w0,
                    speed: merged_scratch[0].2,
                });
            }
            if w1 > 0.0 {
                out.push(BlendSampleWeight {
                    clip_index: merged_scratch[1].0,
                    weight: w1,
                    speed: merged_scratch[1].2,
                });
            }
            if out.len() == 1 {
                out[0].weight = 1.0;
            }
            return;
        }

        let last_idx = merged_scratch.len() - 1;
        let mut prefix_sum = 0.0_f32;

        for (idx, &(clip_index, norm_w, speed)) in merged_scratch.iter().enumerate() {
            if idx == last_idx {
                if prefix_sum < 1.0_f32 {
                    let mut rem = (1.0_f32 - prefix_sum).clamp(0.0, 1.0);
                    if prefix_sum + rem < 1.0_f32 {
                        rem = rem.next_up();
                    } else if prefix_sum + rem > 1.0_f32 {
                        rem = rem.next_down();
                    }
                    if rem > 0.0 {
                        out.push(BlendSampleWeight {
                            clip_index,
                            weight: rem,
                            speed,
                        });
                    }
                }
            } else {
                let w = (norm_w as f32).clamp(0.0, 1.0);
                if w > 0.0 && prefix_sum + w < 1.0_f32 {
                    prefix_sum += w;
                    out.push(BlendSampleWeight {
                        clip_index,
                        weight: w,
                        speed,
                    });
                }
            }
        }
        if out.len() == 1 {
            out[0].weight = 1.0;
        }
    }

    #[must_use]
    pub fn sanitize_and_normalize_weights(entries: &[BlendSampleWeight]) -> Vec<BlendSampleWeight> {
        let mut merged_scratch = Vec::new();
        let mut out = Vec::new();
        Self::sanitize_and_normalize_weights_into(entries, &mut merged_scratch, &mut out);
        out
    }

    #[must_use]
    pub fn evaluate_local_poses(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Vec<JointTransform> {
        let weights = self.evaluate_weights(param);
        blend_clips_weighted(&weights, time, looping, skeleton, clips)
    }

    #[must_use]
    pub fn evaluate_with_player(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
    ) -> Vec<JointTransform> {
        self.evaluate_local_poses(param, time, looping, skeleton, player.clips())
    }

    #[expect(clippy::too_many_arguments)]
    pub fn evaluate_into_pose(
        &self,
        param: f32,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
        pose: &mut SkeletonPose,
        root_world: Mat4,
    ) -> Result<(), AnimationError> {
        let local = self.evaluate_with_player(param, time, looping, skeleton, player);
        pose.commit_fixed_local_poses(skeleton, &local)?;
        pose.evaluate(skeleton, root_world);
        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.samples.len() as u64);
        for sample in &self.samples {
            hasher.write_u64(sample.clip_index as u64);
            hasher.write_f32(sample.threshold);
            hasher.write_f32(sample.speed);
        }
        hasher.finalize()
    }
}

#[inline]
fn exact_unit_pair(a: f64, b: f64) -> (f32, f32) {
    let ca = if a.is_finite() && a > 0.0 { a } else { 0.0 };
    let cb = if b.is_finite() && b > 0.0 { b } else { 0.0 };
    let sum = ca + cb;
    if !sum.is_finite() || sum <= 1e-12 {
        return (1.0, 0.0);
    }
    let na = (ca / sum).clamp(0.0, 1.0);
    let nb = (cb / sum).clamp(0.0, 1.0);
    if na >= nb {
        let big = na.clamp(0.5, 1.0) as f32;
        let small = 1.0_f32 - big;
        (big, if small == 0.0 { 0.0 } else { small })
    } else {
        let big = nb.clamp(0.5, 1.0) as f32;
        let small = 1.0_f32 - big;
        (if small == 0.0 { 0.0 } else { small }, big)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSample2D {
    pub clip_index: usize,
    pub position: Vec2,
    pub speed: f32,
}

impl BlendSample2D {
    #[must_use]
    pub fn new(clip_index: usize, position: Vec2) -> Self {
        Self::with_speed(clip_index, position, 1.0)
    }

    #[must_use]
    pub fn with_speed(clip_index: usize, position: Vec2, speed: f32) -> Self {
        Self {
            clip_index,
            position: Vec2::new(sanitize_coord(position.x), sanitize_coord(position.y)),
            speed: sanitize_speed(speed),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendTree2D {
    samples: Vec<BlendSample2D>,
}

impl BlendTree2D {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_samples(samples: Vec<BlendSample2D>) -> Self {
        let mut tree = Self {
            samples: samples
                .into_iter()
                .map(|s| BlendSample2D::with_speed(s.clip_index, s.position, s.speed))
                .collect(),
        };
        tree.sort_deterministic();
        tree
    }

    pub fn add_sample(&mut self, clip_index: usize, position: Vec2) -> &mut Self {
        self.add_sample_with_speed(clip_index, position, 1.0)
    }

    pub fn add_sample_with_speed(
        &mut self,
        clip_index: usize,
        position: Vec2,
        speed: f32,
    ) -> &mut Self {
        self.samples
            .push(BlendSample2D::with_speed(clip_index, position, speed));
        self.sort_deterministic();
        self
    }

    #[must_use]
    pub fn samples(&self) -> &[BlendSample2D] {
        &self.samples
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    fn sort_deterministic(&mut self) {
        self.samples.sort_by(|a, b| {
            a.position
                .x
                .total_cmp(&b.position.x)
                .then_with(|| a.position.y.total_cmp(&b.position.y))
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
    }

    pub fn evaluate_weights_into(
        &self,
        param: Vec2,
        raw_weights_scratch: &mut Vec<f64>,
        out: &mut Vec<BlendSampleWeight>,
    ) {
        out.clear();
        let Some(first) = self.samples.first() else {
            return;
        };
        if self.samples.len() == 1 {
            out.push(BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            });
            return;
        }

        let mut min_x = first.position.x;
        let mut max_x = first.position.x;
        let mut min_y = first.position.y;
        let mut max_y = first.position.y;
        for sample in &self.samples[1..] {
            min_x = min_x.min(sample.position.x);
            max_x = max_x.max(sample.position.x);
            min_y = min_y.min(sample.position.y);
            max_y = max_y.max(sample.position.y);
        }

        let px = f64::from(sanitize_query_axis(param.x, min_x, max_x));
        let py = f64::from(sanitize_query_axis(param.y, min_y, max_y));

        let mut exact_count = 0_usize;
        for sample in &self.samples {
            let dx = px - f64::from(sample.position.x);
            let dy = py - f64::from(sample.position.y);
            if dx * dx + dy * dy <= 1e-12 {
                exact_count += 1;
            }
        }
        if exact_count > 0 {
            let inv = (1.0_f64 / exact_count as f64) as f32;
            for sample in &self.samples {
                let dx = px - f64::from(sample.position.x);
                let dy = py - f64::from(sample.position.y);
                if dx * dx + dy * dy <= 1e-12 {
                    out.push(BlendSampleWeight {
                        clip_index: sample.clip_index,
                        weight: inv,
                        speed: sample.speed,
                    });
                }
            }
            normalize_weight_entries_in_place(out);
            return;
        }

        raw_weights_scratch.clear();
        let mut weight_sum = 0.0_f64;

        for (i, si) in self.samples.iter().enumerate() {
            let pix = f64::from(si.position.x);
            let piy = f64::from(si.position.y);
            let vpx = px - pix;
            let vpy = py - piy;

            let mut influence = 1.0_f64;
            for (j, sj) in self.samples.iter().enumerate() {
                if i == j {
                    continue;
                }
                let vx = f64::from(sj.position.x) - pix;
                let vy = f64::from(sj.position.y) - piy;
                let len_sq = vx * vx + vy * vy;
                if !len_sq.is_finite() || len_sq <= 1e-12 {
                    continue;
                }
                let proj = (vpx * vx + vpy * vy) / len_sq;
                let band = (1.0 - proj).clamp(0.0, 1.0);
                if band < influence {
                    influence = band;
                }
                if influence <= 0.0 {
                    break;
                }
            }

            let clean_influence = if influence.is_finite() && influence > 0.0 {
                influence
            } else {
                0.0
            };
            raw_weights_scratch.push(clean_influence);
            weight_sum += clean_influence;
        }

        if !weight_sum.is_finite() || weight_sum <= 1e-12 {
            let mut best_dist_sq = f64::INFINITY;
            for sample in &self.samples {
                let dx = px - f64::from(sample.position.x);
                let dy = py - f64::from(sample.position.y);
                let d2 = dx * dx + dy * dy;
                if d2 < best_dist_sq {
                    best_dist_sq = d2;
                }
            }
            let eps = best_dist_sq.abs() * 1e-9 + 1e-12;
            for sample in &self.samples {
                let dx = px - f64::from(sample.position.x);
                let dy = py - f64::from(sample.position.y);
                if (dx * dx + dy * dy - best_dist_sq).abs() <= eps {
                    out.push(BlendSampleWeight {
                        clip_index: sample.clip_index,
                        weight: 1.0,
                        speed: sample.speed,
                    });
                }
            }
            normalize_weight_entries_in_place(out);
            return;
        }

        for (sample, &raw_w) in self.samples.iter().zip(raw_weights_scratch.iter()) {
            let norm = (raw_w / weight_sum) as f32;
            if norm.is_finite() && norm > 1e-6 {
                out.push(BlendSampleWeight {
                    clip_index: sample.clip_index,
                    weight: norm,
                    speed: sample.speed,
                });
            }
        }
        normalize_weight_entries_in_place(out);
    }

    #[must_use]
    pub fn evaluate_weights(&self, param: Vec2) -> Vec<BlendSampleWeight> {
        let mut raw_weights_scratch = Vec::with_capacity(self.samples.len());
        let mut out = Vec::with_capacity(self.samples.len());
        self.evaluate_weights_into(param, &mut raw_weights_scratch, &mut out);
        out
    }

    #[must_use]
    pub fn evaluate_local_poses(
        &self,
        param: Vec2,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
    ) -> Vec<JointTransform> {
        let weights = self.evaluate_weights(param);
        blend_clips_weighted(&weights, time, looping, skeleton, clips)
    }

    #[must_use]
    pub fn evaluate_with_player(
        &self,
        param: Vec2,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
    ) -> Vec<JointTransform> {
        self.evaluate_local_poses(param, time, looping, skeleton, player.clips())
    }

    #[expect(clippy::too_many_arguments)]
    pub fn evaluate_into_pose(
        &self,
        param: Vec2,
        time: f32,
        looping: bool,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
        pose: &mut SkeletonPose,
        root_world: Mat4,
    ) -> Result<(), AnimationError> {
        let local = self.evaluate_with_player(param, time, looping, skeleton, player);
        pose.commit_fixed_local_poses(skeleton, &local)?;
        pose.evaluate(skeleton, root_world);
        Ok(())
    }
}

pub fn blend_clips_weighted_into(
    weights: &[BlendSampleWeight],
    time: f32,
    looping: bool,
    skeleton: &Skeleton,
    clips: &[AnimationClip],
    slot_scratch: &mut Vec<JointTransform>,
    out: &mut Vec<JointTransform>,
) {
    out.clear();
    if weights.is_empty() {
        for joint in skeleton.joints() {
            out.push(joint.default_local);
        }
        return;
    }

    let clean_time = if time.is_finite() { time.max(0.0) } else { 0.0 };
    let mut active_count = 0usize;
    let mut total_weight = 0.0_f64;

    for entry in weights {
        let w = if entry.weight.is_finite() {
            entry.weight.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if w <= 1e-6 || clips.get(entry.clip_index).is_none() {
            continue;
        }
        total_weight += f64::from(w);
        active_count += 1;
    }

    if active_count == 0 || !total_weight.is_finite() || total_weight <= 1e-12 {
        for joint in skeleton.joints() {
            out.push(joint.default_local);
        }
        return;
    }

    let joint_count = skeleton.joint_count();
    slot_scratch.resize(joint_count, JointTransform::IDENTITY);
    out.resize(
        joint_count,
        JointTransform {
            translation: Vec3::ZERO,
            rotation: Quat::IDENTITY,
            scale: Vec3::ZERO,
        },
    );

    let mut running_w = 0.0_f32;
    for entry in weights {
        let w = if entry.weight.is_finite() {
            entry.weight.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if w <= 1e-6 {
            continue;
        }
        let Some(clip) = clips.get(entry.clip_index) else {
            continue;
        };
        let scaled_time = clean_time * sanitize_speed(entry.speed).abs();
        clip.sample_into(skeleton, scaled_time, looping, slot_scratch);

        let norm_w = (f64::from(w) / total_weight).clamp(0.0, 1.0) as f32;
        let first_slot = running_w <= 1e-6;
        let factor = if first_slot {
            running_w = norm_w;
            0.0
        } else {
            running_w += norm_w;
            (norm_w / running_w).clamp(0.0, 1.0)
        };

        for (dst, &raw_trs) in out.iter_mut().zip(slot_scratch.iter()) {
            let trs = raw_trs.sanitized();
            dst.translation += trs.translation * norm_w;
            dst.scale += trs.scale * norm_w;
            if first_slot {
                dst.rotation = trs.rotation;
            } else {
                dst.rotation = slerp_shortest_arc(dst.rotation, trs.rotation, factor);
            }
        }
    }

    for dst in out.iter_mut() {
        *dst = JointTransform::from_trs(
            dst.translation,
            normalize_quat_safe(dst.rotation),
            dst.scale,
        );
    }
}

#[must_use]
pub fn blend_clips_weighted(
    weights: &[BlendSampleWeight],
    time: f32,
    looping: bool,
    skeleton: &Skeleton,
    clips: &[AnimationClip],
) -> Vec<JointTransform> {
    let mut slot_scratch = Vec::new();
    let mut out = Vec::new();
    blend_clips_weighted_into(
        weights,
        time,
        looping,
        skeleton,
        clips,
        &mut slot_scratch,
        &mut out,
    );
    out
}

#[inline]
fn sanitize_coord(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_query_axis(value: f32, min_v: f32, max_v: f32) -> f32 {
    if value.is_nan() {
        0.0
    } else if value == f32::INFINITY {
        max_v
    } else if value == f32::NEG_INFINITY {
        min_v
    } else if value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_speed(speed: f32) -> f32 {
    if !speed.is_finite() {
        1.0
    } else if speed == 0.0 {
        0.0
    } else {
        speed
    }
}

fn equal_weights_at_threshold_into(
    samples: &[BlendSample1D],
    threshold: f32,
    out: &mut Vec<BlendSampleWeight>,
) {
    out.clear();
    for s in samples {
        if (s.threshold - threshold).abs() <= 1e-6 {
            out.push(BlendSampleWeight {
                clip_index: s.clip_index,
                weight: 1.0,
                speed: s.speed,
            });
        }
    }
    normalize_weight_entries_in_place(out);
}

fn normalize_weight_entries_in_place(entries: &mut Vec<BlendSampleWeight>) {
    entries.retain(|e| e.weight.is_finite() && e.weight > 1e-6);
    if entries.is_empty() {
        return;
    }

    let sum: f64 = entries.iter().map(|e| f64::from(e.weight)).sum();
    if !sum.is_finite() || sum <= 1e-12 {
        let uniform = (1.0_f64 / entries.len() as f64) as f32;
        for e in entries.iter_mut() {
            e.weight = uniform;
        }
        return;
    }

    let mut running = 0.0_f64;
    let last_idx = entries.len() - 1;
    for (idx, entry) in entries.iter_mut().enumerate() {
        if idx == last_idx {
            let remainder = (1.0 - running).clamp(0.0, 1.0);
            entry.weight = remainder as f32;
        } else {
            let norm = (f64::from(entry.weight) / sum).clamp(0.0, 1.0);
            let w_f32 = norm as f32;
            entry.weight = w_f32;
            running += f64::from(w_f32);
        }
    }

    for entry in entries.iter_mut() {
        if entry.weight == 0.0 {
            entry.weight = 0.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use glam::Vec2;

    use super::{BlendSample1D, BlendSampleWeight, BlendSpace1D, BlendTree1D, BlendTree2D};

    #[test]
    fn blend_tree_1d_guards_empty_single_oob_and_nan() {
        let empty = BlendTree1D::new();
        assert!(empty.evaluate_weights(0.5).is_empty());
        assert!(empty.evaluate_weights(f32::NAN).is_empty());

        let mut single = BlendTree1D::new();
        single.add_sample(3, 1.0);
        let w = single.evaluate_weights(f32::NAN);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].clip_index, 3);
        assert!((w[0].weight - 1.0).abs() < 1e-6);

        let mut tree = BlendTree1D::new();
        tree.add_sample(2, 1.0)
            .add_sample(0, 0.0)
            .add_sample(1, 0.5);
        assert_eq!(tree.samples()[0].clip_index, 0);
        assert_eq!(tree.samples()[1].clip_index, 1);
        assert_eq!(tree.samples()[2].clip_index, 2);

        let mid = tree.evaluate_weights(0.25);
        assert_eq!(mid.len(), 2);
        assert_eq!(mid[0].clip_index, 0);
        assert_eq!(mid[1].clip_index, 1);
        assert!((mid[0].weight - 0.5).abs() < 1e-5);
        assert!((mid[1].weight - 0.5).abs() < 1e-5);

        let neg_inf = tree.evaluate_weights(f32::NEG_INFINITY);
        assert_eq!(neg_inf.len(), 1);
        assert_eq!(neg_inf[0].clip_index, 0);
        assert!((neg_inf[0].weight - 1.0).abs() < 1e-6);

        let pos_inf = tree.evaluate_weights(f32::INFINITY);
        assert_eq!(pos_inf.len(), 1);
        assert_eq!(pos_inf[0].clip_index, 2);
        assert!((pos_inf[0].weight - 1.0).abs() < 1e-6);
    }

    #[test]
    fn blend_tree_2d_guards_and_conserves_weight() {
        let empty = BlendTree2D::new();
        assert!(
            empty
                .evaluate_weights(Vec2::new(f32::NAN, f32::INFINITY))
                .is_empty()
        );

        let mut tree = BlendTree2D::new();
        tree.add_sample(0, Vec2::new(0.0, 0.0))
            .add_sample(1, Vec2::new(0.0, 1.0))
            .add_sample(2, Vec2::new(1.0, 0.0))
            .add_sample(3, Vec2::new(0.0, -1.0))
            .add_sample(4, Vec2::new(-1.0, 0.0));

        let queries = [
            Vec2::new(0.0, 0.0),
            Vec2::new(0.5, 0.5),
            Vec2::new(-0.3, 0.7),
            Vec2::new(100.0, -50.0),
            Vec2::new(f32::NAN, 0.2),
            Vec2::new(f32::INFINITY, f32::NEG_INFINITY),
        ];

        for q in queries {
            let weights = tree.evaluate_weights(q);
            assert!(!weights.is_empty());
            let sum: f32 = weights.iter().map(|w| w.weight).sum();
            assert!((sum - 1.0).abs() < 1e-5, "sum={sum} for query {q:?}");
            for w in &weights {
                assert!(w.weight.is_finite() && w.weight >= 0.0 && w.weight <= 1.0);
            }
        }
    }

    #[test]
    fn blend_space_1d_sorts_dedups_clamps_and_sums_exact_one() {
        let space = BlendSpace1D::from_samples(vec![
            BlendSample1D::new(3, 2.0),
            BlendSample1D::new(2, 1.0),
            BlendSample1D::new(1, 1.0),
            BlendSample1D::new(0, 0.0),
            BlendSample1D::new(9, f32::NAN),
        ]);
        assert_eq!(space.len(), 3);
        assert_eq!(space.samples()[0].clip_index, 0);
        assert_eq!(space.samples()[1].clip_index, 1);
        assert_eq!(space.samples()[2].clip_index, 3);

        for &p in &[
            f32::NEG_INFINITY,
            -10.0,
            0.0,
            0.13,
            0.333_333_34,
            0.5,
            1.27,
            2.0,
            99.0,
            f32::INFINITY,
            f32::NAN,
        ] {
            let weights = space.evaluate_weights(p);
            assert!(!weights.is_empty());
            let sum: f32 = weights.iter().map(|w| w.weight).sum();
            assert_eq!(sum, 1.0_f32, "exact unit sum failed for param={p}");
        }

        let cleaned = BlendSpace1D::sanitize_and_normalize_weights(&[
            BlendSampleWeight {
                clip_index: 0,
                weight: f32::NAN,
                speed: f32::INFINITY,
            },
            BlendSampleWeight {
                clip_index: 1,
                weight: 2.0,
                speed: 1.0,
            },
            BlendSampleWeight {
                clip_index: 2,
                weight: f32::INFINITY,
                speed: 1.0,
            },
            BlendSampleWeight {
                clip_index: 3,
                weight: 6.0,
                speed: 1.5,
            },
        ]);
        assert_eq!(cleaned.len(), 2);
        assert_eq!(cleaned[0].clip_index, 1);
        assert_eq!(cleaned[1].clip_index, 3);
        let sum: f32 = cleaned.iter().map(|w| w.weight).sum();
        assert_eq!(sum, 1.0_f32);
    }
}
