//! 确定性 1D / 2D 混合树（`BlendTree1D` / `BlendTree2D`）：基于有序采样点计算归一化混合权重，
//! 提供空树/单点/重合点/越界/`NaN`/`±Inf` 零 panic 守卫，并可与 `AnimationPlayer` 协同输出确定性姿态。

use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::clip::AnimationClip;
use crate::error::AnimationError;
use crate::mixer::AnimationPlayer;
use crate::pose::SkeletonPose;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

/// 混合树求值输出的单个剪辑归一化权重条目。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSampleWeight {
    /// 目标剪辑在 `AnimationPlayer::clips` 中的索引。
    pub clip_index: usize,
    /// 归一化混合权重，保证有限且位于 `[0.0, 1.0]`。
    pub weight: f32,
    /// 采样点配置的播放倍速（保证有限）。
    pub speed: f32,
}

/// 1D 混合树中的单个有序采样点。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSample1D {
    /// 目标剪辑在 `AnimationPlayer::clips` 中的索引。
    pub clip_index: usize,
    /// 1D 参数阈值（非有限值与 `-0.0` 统一规范化为 `+0.0`）。
    pub threshold: f32,
    /// 播放倍速（非有限值回退为 `1.0`）。
    pub speed: f32,
}

impl BlendSample1D {
    /// 构造默认倍速（`1.0`）的 1D 采样点。
    #[must_use]
    pub fn new(clip_index: usize, threshold: f32) -> Self {
        Self::with_speed(clip_index, threshold, 1.0)
    }

    /// 构造带自定义播放倍速的 1D 采样点。
    #[must_use]
    pub fn with_speed(clip_index: usize, threshold: f32, speed: f32) -> Self {
        Self {
            clip_index,
            threshold: sanitize_coord(threshold),
            speed: sanitize_speed(speed),
        }
    }
}

/// 确定性 1D 线性混合树：按 `(threshold, clip_index)` 升序维护采样点并计算归一化权重。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendTree1D {
    /// 始终按 `(threshold, clip_index)` 升序排列的采样点列表。
    samples: Vec<BlendSample1D>,
}

impl BlendTree1D {
    /// 创建空的 1D 混合树。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    /// 从采样点列表构造 1D 混合树，自动清洗坐标并执行确定性升序排序。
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

    /// 添加默认倍速（`1.0`）的 1D 采样点并维持有序不变量。
    pub fn add_sample(&mut self, clip_index: usize, threshold: f32) -> &mut Self {
        self.add_sample_with_speed(clip_index, threshold, 1.0)
    }

    /// 添加指定倍速的 1D 采样点并维持有序不变量。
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

    /// 返回当前有序采样点切片。
    #[must_use]
    pub fn samples(&self) -> &[BlendSample1D] {
        &self.samples
    }

    /// 返回混合树是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// 返回采样点数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// 按确定性全序 `(threshold, clip_index)` 排序采样点。
    fn sort_deterministic(&mut self) {
        self.samples.sort_by(|a, b| {
            a.threshold
                .total_cmp(&b.threshold)
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
    }

    /// 根据输入参数 `param` 计算归一化混合权重。
    ///
    /// - 空树返回空列表；
    /// - 单点直接返回权重 `1.0`；
    /// - `NaN` 清洗为 `0.0`，`-Inf`/`+Inf` 与越界值钳制至首尾采样点；
    /// - 所有非空树的输出权重均有限、非负且总和守恒为 `1.0`。
    #[must_use]
    pub fn evaluate_weights(&self, param: f32) -> Vec<BlendSampleWeight> {
        let Some(first) = self.samples.first() else {
            return Vec::new();
        };
        if self.samples.len() == 1 {
            return vec![BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            }];
        }

        let Some(last) = self.samples.last() else {
            return Vec::new();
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
            return equal_weights_at_threshold(&self.samples, first.threshold);
        }
        if clean_param >= last.threshold {
            return equal_weights_at_threshold(&self.samples, last.threshold);
        }

        // 查找包围 clean_param 的相邻区间 [left, right]。
        let mut right_idx = self.samples.len() - 1;
        for (idx, sample) in self.samples.iter().enumerate() {
            if sample.threshold >= clean_param {
                right_idx = idx;
                break;
            }
        }

        let right = self.samples[right_idx];
        if (right.threshold - clean_param).abs() <= 1e-6 {
            return equal_weights_at_threshold(&self.samples, right.threshold);
        }

        let left_idx = right_idx.saturating_sub(1);
        let left = self.samples[left_idx];
        let span = f64::from(right.threshold) - f64::from(left.threshold);
        if !span.is_finite() || span <= 1e-12 {
            return equal_weights_at_threshold(&self.samples, left.threshold);
        }

        let t = ((f64::from(clean_param) - f64::from(left.threshold)) / span).clamp(0.0, 1.0);
        let w_right = t as f32;
        let w_left = (1.0 - t) as f32;
        normalize_weight_entries(vec![
            BlendSampleWeight {
                clip_index: left.clip_index,
                weight: w_left,
                speed: left.speed,
            },
            BlendSampleWeight {
                clip_index: right.clip_index,
                weight: w_right,
                speed: right.speed,
            },
        ])
    }

    /// 结合剪辑切片直接求值确定性局部骨骼姿态。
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

    /// 与既有 `AnimationPlayer` 剪辑库协同求值确定性局部姿态。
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

    /// 求值 1D 混合树并提交写入 `SkeletonPose`（同步刷新世界与蒙皮矩阵）。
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

/// 确定性 1D 混合空间（`BlendSpace1D`）：
///
/// 相比 `BlendTree1D`，`BlendSpace1D` 在维护采样点时严格执行：
/// - 按 `(threshold, clip_index)` 全序确定性排序；
/// - 相同阈值（容差 `<= 1e-6`）自动去重（保留确定性排序后的首个采样点，与插入顺序无关）；
/// - 查询参数支持越界钳制与 `NaN`/`±Inf` 零 panic 清洗；
/// - 输出严格归一化且总和精确为 `1.0_f32` 的确定性混合权重表。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendSpace1D {
    /// 严格递增且无重复阈值的有序采样点列表。
    samples: Vec<BlendSample1D>,
}

impl BlendSpace1D {
    /// 创建空的 1D 混合空间。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    /// 从采样点列表构造 1D 混合空间，自动清洗非有限值并执行确定性排序与阈值去重。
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

    /// 添加默认倍速（`1.0`）的采样点，并维持严格有序与阈值去重不变量。
    pub fn add_sample(&mut self, clip_index: usize, threshold: f32) -> &mut Self {
        self.add_sample_with_speed(clip_index, threshold, 1.0)
    }

    /// 添加指定倍速的采样点，并维持严格有序与阈值去重不变量。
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

    /// 返回当前有序且去重后的采样点切片。
    #[must_use]
    pub fn samples(&self) -> &[BlendSample1D] {
        &self.samples
    }

    /// 返回混合空间是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// 返回去重后的采样点数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// 返回最小阈值（空空间返回 `None`）。
    #[must_use]
    pub fn min_threshold(&self) -> Option<f32> {
        self.samples.first().map(|s| s.threshold)
    }

    /// 返回最大阈值（空空间返回 `None`）。
    #[must_use]
    pub fn max_threshold(&self) -> Option<f32> {
        self.samples.last().map(|s| s.threshold)
    }

    /// 按 `(threshold, clip_index)` 升序排序并按阈值容差 `1e-6` 确定性去重。
    fn sort_and_dedup(&mut self) {
        self.samples.sort_by(|a, b| {
            a.threshold
                .total_cmp(&b.threshold)
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
        self.samples
            .dedup_by(|later, earlier| (later.threshold - earlier.threshold).abs() <= 1e-6);
    }

    /// 根据输入标量参数 `param` 计算归一化且总和精确为 `1.0_f32` 的确定性混合权重表。
    ///
    /// - 空空间返回空列表；
    /// - 单点直接返回权重 `1.0`；
    /// - `NaN` 清洗为 `0.0` 后钳制至 `[min_threshold, max_threshold]`；
    /// - `-Inf`/`+Inf` 与越界值确定性钳制至首尾采样点；
    /// - 非空空间输出的全部权重均有限、严格位于 `(0.0, 1.0]` 且总和精确等于 `1.0_f32`。
    #[must_use]
    pub fn evaluate_weights(&self, param: f32) -> Vec<BlendSampleWeight> {
        let Some(first) = self.samples.first() else {
            return Vec::new();
        };
        if self.samples.len() == 1 {
            return vec![BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            }];
        }

        let Some(last) = self.samples.last() else {
            return Vec::new();
        };

        let clamped = sanitize_query_axis(param, first.threshold, last.threshold)
            .clamp(first.threshold, last.threshold);

        if clamped <= first.threshold || (clamped - first.threshold).abs() <= 1e-6 {
            return vec![BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            }];
        }
        if clamped >= last.threshold || (last.threshold - clamped).abs() <= 1e-6 {
            return vec![BlendSampleWeight {
                clip_index: last.clip_index,
                weight: 1.0,
                speed: last.speed,
            }];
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
            return vec![BlendSampleWeight {
                clip_index: right.clip_index,
                weight: 1.0,
                speed: right.speed,
            }];
        }

        let left = self.samples[right_idx.saturating_sub(1)];
        if (clamped - left.threshold).abs() <= 1e-6 {
            return vec![BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            }];
        }

        let span = f64::from(right.threshold) - f64::from(left.threshold);
        if !span.is_finite() || span <= 1e-12 {
            return vec![BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            }];
        }

        let t = ((f64::from(clamped) - f64::from(left.threshold)) / span).clamp(0.0, 1.0);
        let (w_left, w_right) = exact_unit_pair(1.0 - t, t);

        if w_left <= 1e-6 {
            return vec![BlendSampleWeight {
                clip_index: right.clip_index,
                weight: 1.0,
                speed: right.speed,
            }];
        }
        if w_right <= 1e-6 {
            return vec![BlendSampleWeight {
                clip_index: left.clip_index,
                weight: 1.0,
                speed: left.speed,
            }];
        }

        vec![
            BlendSampleWeight {
                clip_index: left.clip_index,
                weight: w_left,
                speed: left.speed,
            },
            BlendSampleWeight {
                clip_index: right.clip_index,
                weight: w_right,
                speed: right.speed,
            },
        ]
    }

    /// 以有序 `BTreeMap<clip_index, weight>` 形式返回归一化混合权重表（总和精确为 `1.0_f32`）。
    #[must_use]
    pub fn evaluate_weight_map(&self, param: f32) -> BTreeMap<usize, f32> {
        let mut map = BTreeMap::new();
        for entry in self.evaluate_weights(param) {
            *map.entry(entry.clip_index).or_insert(0.0) += entry.weight;
        }
        map
    }

    /// 对外部传入的任意混合权重列表执行非有限/负值零 panic 清洗、按 `clip_index` 确定性归并，
    /// 并归一化至总和精确为 `1.0_f32`（全无效时返回空表）。
    #[must_use]
    pub fn sanitize_and_normalize_weights(entries: &[BlendSampleWeight]) -> Vec<BlendSampleWeight> {
        let mut merged: BTreeMap<usize, (f64, f32)> = BTreeMap::new();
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
            merged
                .entry(entry.clip_index)
                .and_modify(|(w_acc, _)| *w_acc += clean_w)
                .or_insert((clean_w, clean_speed));
        }

        if merged.is_empty() {
            return Vec::new();
        }

        let total: f64 = merged.values().map(|(w, _)| *w).sum();
        if !total.is_finite() || total <= 1e-12 {
            return Vec::new();
        }

        let items: Vec<(usize, f64, f32)> = merged
            .into_iter()
            .map(|(clip_index, (w, speed))| (clip_index, (w / total).clamp(0.0, 1.0), speed))
            .collect();

        if items.len() == 1 {
            let (clip_index, _, speed) = items[0];
            return vec![BlendSampleWeight {
                clip_index,
                weight: 1.0,
                speed,
            }];
        }

        if items.len() == 2 {
            let (w0, w1) = exact_unit_pair(items[0].1, items[1].1);
            let mut out = Vec::with_capacity(2);
            if w0 > 0.0 {
                out.push(BlendSampleWeight {
                    clip_index: items[0].0,
                    weight: w0,
                    speed: items[0].2,
                });
            }
            if w1 > 0.0 {
                out.push(BlendSampleWeight {
                    clip_index: items[1].0,
                    weight: w1,
                    speed: items[1].2,
                });
            }
            if out.len() == 1 {
                out[0].weight = 1.0;
            }
            return out;
        }

        // 多条目归一化：先按左到右 f32 累加前缀项，再由末项精确吸收残差，
        // 保证 `out.iter().map(|w| w.weight).sum::<f32>() == 1.0_f32` 逐比特成立。
        let mut out = Vec::with_capacity(items.len());
        let last_idx = items.len() - 1;
        let mut prefix_sum = 0.0_f32;

        for (idx, (clip_index, norm_w, speed)) in items.into_iter().enumerate() {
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
        out
    }

    /// 结合剪辑切片直接求值确定性局部骨骼姿态。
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

    /// 与既有 `AnimationPlayer` 剪辑库协同求值确定性局部姿态。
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

    /// 求值 1D 混合空间并提交写入 `SkeletonPose`（同步刷新世界与蒙皮矩阵）。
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

    /// 计算当前 1D 混合空间配置的确定性 `BLAKE3` 哈希。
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

/// 将一对非负权重 `(a, b)` 归约为满足 `w_a + w_b == 1.0_f32`（Sterbenz 引理保证零舍入误差）的 `f32` 对。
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

/// 2D 混合树中的单个有序采样点。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlendSample2D {
    /// 目标剪辑在 `AnimationPlayer::clips` 中的索引。
    pub clip_index: usize,
    /// 2D 参数坐标（非有限分量与 `-0.0` 统一规范化为 `+0.0`）。
    pub position: Vec2,
    /// 播放倍速（非有限值回退为 `1.0`）。
    pub speed: f32,
}

impl BlendSample2D {
    /// 构造默认倍速（`1.0`）的 2D 采样点。
    #[must_use]
    pub fn new(clip_index: usize, position: Vec2) -> Self {
        Self::with_speed(clip_index, position, 1.0)
    }

    /// 构造带自定义播放倍速的 2D 采样点。
    #[must_use]
    pub fn with_speed(clip_index: usize, position: Vec2, speed: f32) -> Self {
        Self {
            clip_index,
            position: Vec2::new(sanitize_coord(position.x), sanitize_coord(position.y)),
            speed: sanitize_speed(speed),
        }
    }
}

/// 确定性 2D 自由笛卡尔梯度带混合树（Freeform Cartesian Gradient Band）。
///
/// 内部使用 `f64` 执行投影与权重归一化，保证在任意有限、越界、共线、重合点与 `NaN`/`±Inf`
/// 输入下零 panic、零溢出且输出权重总和严格守恒为 `1.0`。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlendTree2D {
    /// 始终按 `(position.x, position.y, clip_index)` 升序排列的采样点列表。
    samples: Vec<BlendSample2D>,
}

impl BlendTree2D {
    /// 创建空的 2D 混合树。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    /// 从采样点列表构造 2D 混合树，自动清洗坐标并执行确定性升序排序。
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

    /// 添加默认倍速（`1.0`）的 2D 采样点并维持有序不变量。
    pub fn add_sample(&mut self, clip_index: usize, position: Vec2) -> &mut Self {
        self.add_sample_with_speed(clip_index, position, 1.0)
    }

    /// 添加指定倍速的 2D 采样点并维持有序不变量。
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

    /// 返回当前有序采样点切片。
    #[must_use]
    pub fn samples(&self) -> &[BlendSample2D] {
        &self.samples
    }

    /// 返回混合树是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// 返回采样点数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// 按确定性全序 `(position.x, position.y, clip_index)` 排序采样点。
    fn sort_deterministic(&mut self) {
        self.samples.sort_by(|a, b| {
            a.position
                .x
                .total_cmp(&b.position.x)
                .then_with(|| a.position.y.total_cmp(&b.position.y))
                .then_with(|| a.clip_index.cmp(&b.clip_index))
        });
    }

    /// 根据 2D 查询参数 `param` 计算归一化混合权重。
    ///
    /// 采用 Freeform Cartesian 梯度带插值算法：
    /// 对每个采样点 `i`，计算 `h_i = min_{j != i} clamp(1 - dot(p - p_i, p_j - p_i) / |p_j - p_i|^2, 0, 1)`，
    /// 随后将正权重归一化使其总和守恒为 `1.0`。
    #[must_use]
    pub fn evaluate_weights(&self, param: Vec2) -> Vec<BlendSampleWeight> {
        let Some(first) = self.samples.first() else {
            return Vec::new();
        };
        if self.samples.len() == 1 {
            return vec![BlendSampleWeight {
                clip_index: first.clip_index,
                weight: 1.0,
                speed: first.speed,
            }];
        }

        // 计算采样点包围盒，用于将 ±Inf 确定性钳制至边界，NaN 清洗为 0.0。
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

        // 命中精确采样点（含重合点）时直接均分命中点权重，避免浮点噪声渗入远端样本。
        let mut exact_hits = Vec::new();
        for (idx, sample) in self.samples.iter().enumerate() {
            let dx = px - f64::from(sample.position.x);
            let dy = py - f64::from(sample.position.y);
            if dx * dx + dy * dy <= 1e-12 {
                exact_hits.push(idx);
            }
        }
        if !exact_hits.is_empty() {
            let inv = (1.0_f64 / exact_hits.len() as f64) as f32;
            let entries = exact_hits
                .into_iter()
                .map(|idx| {
                    let s = self.samples[idx];
                    BlendSampleWeight {
                        clip_index: s.clip_index,
                        weight: inv,
                        speed: s.speed,
                    }
                })
                .collect();
            return normalize_weight_entries(entries);
        }

        let mut raw_weights: Vec<f64> = Vec::with_capacity(self.samples.len());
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
                    // 重合采样点跳过互抑，使重合点获得相同影响度并均分权重。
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
            raw_weights.push(clean_influence);
            weight_sum += clean_influence;
        }

        if !weight_sum.is_finite() || weight_sum <= 1e-12 {
            // 极端退化兜底：回退到距离最近的采样点集合并均分权重。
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
            let entries: Vec<BlendSampleWeight> = self
                .samples
                .iter()
                .filter(|sample| {
                    let dx = px - f64::from(sample.position.x);
                    let dy = py - f64::from(sample.position.y);
                    (dx * dx + dy * dy - best_dist_sq).abs() <= eps
                })
                .map(|s| BlendSampleWeight {
                    clip_index: s.clip_index,
                    weight: 1.0,
                    speed: s.speed,
                })
                .collect();
            return normalize_weight_entries(entries);
        }

        let mut entries = Vec::with_capacity(self.samples.len());
        for (sample, &raw_w) in self.samples.iter().zip(raw_weights.iter()) {
            let norm = (raw_w / weight_sum) as f32;
            if norm.is_finite() && norm > 1e-6 {
                entries.push(BlendSampleWeight {
                    clip_index: sample.clip_index,
                    weight: norm,
                    speed: sample.speed,
                });
            }
        }
        normalize_weight_entries(entries)
    }

    /// 结合剪辑切片直接求值确定性局部骨骼姿态。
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

    /// 与既有 `AnimationPlayer` 剪辑库协同求值确定性局部姿态。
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

    /// 求值 2D 混合树并提交写入 `SkeletonPose`（同步刷新世界与蒙皮矩阵）。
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

/// 根据一组归一化权重条目采样并确定性混合多个动画剪辑的局部骨骼姿态。
///
/// 权重为空或全部剪辑索引越界时安全回退为骨骼默认局部姿态（零 panic），
/// 旋转采用最短弧球面插值并保证输出四元数严格归一化。
#[must_use]
pub fn blend_clips_weighted(
    weights: &[BlendSampleWeight],
    time: f32,
    looping: bool,
    skeleton: &Skeleton,
    clips: &[AnimationClip],
) -> Vec<JointTransform> {
    if weights.is_empty() {
        return skeleton.default_local_poses();
    }

    let clean_time = if time.is_finite() { time.max(0.0) } else { 0.0 };
    let mut active: Vec<(f32, Vec<JointTransform>)> = Vec::with_capacity(weights.len());
    let mut total_weight = 0.0_f64;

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
        let sampled = clip.sample(skeleton, scaled_time, looping);
        total_weight += f64::from(w);
        active.push((w, sampled));
    }

    if active.is_empty() || !total_weight.is_finite() || total_weight <= 1e-12 {
        return skeleton.default_local_poses();
    }

    let joint_count = skeleton.joint_count();
    let mut blended = Vec::with_capacity(joint_count);

    for joint_idx in 0..joint_count {
        let mut acc_t = Vec3::ZERO;
        let mut acc_s = Vec3::ZERO;
        let mut acc_r = Quat::IDENTITY;
        let mut running_w = 0.0_f32;

        for (slot_w, pose) in &active {
            let norm_w = (f64::from(*slot_w) / total_weight).clamp(0.0, 1.0) as f32;
            let trs = pose
                .get(joint_idx)
                .copied()
                .unwrap_or(JointTransform::IDENTITY)
                .sanitized();
            acc_t += trs.translation * norm_w;
            acc_s += trs.scale * norm_w;

            if running_w <= 1e-6 {
                acc_r = trs.rotation;
                running_w = norm_w;
            } else {
                running_w += norm_w;
                let factor = (norm_w / running_w).clamp(0.0, 1.0);
                acc_r = slerp_shortest_arc(acc_r, trs.rotation, factor);
            }
        }

        blended.push(JointTransform::from_trs(
            acc_t,
            normalize_quat_safe(acc_r),
            acc_s,
        ));
    }

    blended
}

/// 清洗采样点坐标：非有限值与 `-0.0` 统一映射为 `+0.0`。
#[inline]
fn sanitize_coord(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

/// 清洗单轴查询坐标：`NaN` 映射为 `0.0`，`+Inf`/`-Inf` 分别钳制到 `[min_v, max_v]`。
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

/// 清洗播放倍速：非有限值回退为 `1.0`，`-0.0` 归约为 `+0.0`。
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

/// 将 1D 混合树中落在同一阈值（误差 `<= 1e-6`）的采样点确定性均分权重。
fn equal_weights_at_threshold(samples: &[BlendSample1D], threshold: f32) -> Vec<BlendSampleWeight> {
    let entries: Vec<BlendSampleWeight> = samples
        .iter()
        .filter(|s| (s.threshold - threshold).abs() <= 1e-6)
        .map(|s| BlendSampleWeight {
            clip_index: s.clip_index,
            weight: 1.0,
            speed: s.speed,
        })
        .collect();
    normalize_weight_entries(entries)
}

/// 将权重条目过滤零值后归一化，使最终权重总和严格守恒为 `1.0`。
fn normalize_weight_entries(mut entries: Vec<BlendSampleWeight>) -> Vec<BlendSampleWeight> {
    entries.retain(|e| e.weight.is_finite() && e.weight > 1e-6);
    if entries.is_empty() {
        return entries;
    }

    let sum: f64 = entries.iter().map(|e| f64::from(e.weight)).sum();
    if !sum.is_finite() || sum <= 1e-12 {
        let uniform = (1.0_f64 / entries.len() as f64) as f32;
        for e in &mut entries {
            e.weight = uniform;
        }
        return entries;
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

    // 防止舍入后出现负零。
    for entry in &mut entries {
        if entry.weight == 0.0 {
            entry.weight = 0.0;
        }
    }

    entries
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
        // 阈值 0.0 (clip 0, 9) 去重保留 clip 0；阈值 1.0 (clip 1, 2) 去重保留 clip 1。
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
