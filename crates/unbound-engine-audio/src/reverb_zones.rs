//! 确定性空间混响区域混合器（Reverb Zone Mixer）。
//!
//! 严格遵循确定性红线：
//! - 全量使用 `BTreeMap` 保证乱序注册与遍历哈希一致（严禁 `HashMap`/`HashSet`）；
//! - 零墙钟时间（严禁 `Instant::now`/`SystemTime`），平滑过渡严格由调用方传入的确定性 `dt_secs` 驱动；
//! - 支持轴对齐盒（AABB）与球形混响区域，对非有限坐标、倒置边界与负半径零 panic 清洗；
//! - 完整实现 `unbound_engine_core::PieParticipant` 与 `BLAKE3` 状态哈希，保证 PIE 正常与 panic 回滚零残留。

use std::cmp::Ordering;
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec3};

use crate::reverb::ReverbPresetParams;

/// 混响区域混合器默认平滑时间常数（秒）。
pub const DEFAULT_REVERB_ZONE_SMOOTHING_SECS: f32 = 0.25;

/// 混响区域混合器允许的最大平滑时间常数（秒）。
pub const MAX_REVERB_ZONE_SMOOTHING_SECS: f32 = 10.0;

/// 混响区域空间边界几何体。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReverbZoneBounds {
    /// 轴对齐盒形混响区域：盒内权重为 `1.0`，盒外 `fade_distance` 内按 smoothstep 平滑衰减至 `0.0`。
    Aabb {
        /// 盒体最小世界坐标（若存在倒置分量，清洗时自动按分量交换归正）。
        min: Vec3,
        /// 盒体最大世界坐标。
        max: Vec3,
        /// 盒外淡入淡出半径/距离（米，`>= 0.0`）。
        fade_distance: f32,
    },
    /// 球形混响区域：内半径内权重为 `1.0`，内外半径之间按 smoothstep 平滑衰减至 `0.0`。
    Sphere {
        /// 球心世界坐标。
        center: Vec3,
        /// 满权重内半径（米，`>= 0.0`）。
        inner_radius: f32,
        /// 有效影响外半径（米，`>= inner_radius`）。
        outer_radius: f32,
    },
}

impl ReverbZoneBounds {
    /// 构造轴对齐盒（AABB）混响区域边界。
    #[must_use]
    pub const fn aabb(min: Vec3, max: Vec3, fade_distance: f32) -> Self {
        Self::Aabb {
            min,
            max,
            fade_distance,
        }
    }

    /// 构造球形混响区域边界。
    #[must_use]
    pub const fn sphere(center: Vec3, inner_radius: f32, outer_radius: f32) -> Self {
        Self::Sphere {
            center,
            inner_radius,
            outer_radius,
        }
    }

    /// 检查边界参数是否包含非有限值、倒置边界或负半径。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        match *self {
            Self::Aabb {
                min,
                max,
                fade_distance,
            } => {
                !min.is_finite()
                    || !max.is_finite()
                    || !fade_distance.is_finite()
                    || min.x > max.x
                    || min.y > max.y
                    || min.z > max.z
                    || fade_distance < 0.0
            }
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                !center.is_finite()
                    || !inner_radius.is_finite()
                    || !outer_radius.is_finite()
                    || inner_radius < 0.0
                    || outer_radius <= 0.0
                    || inner_radius > outer_radius
            }
        }
    }

    /// 清洗边界几何体：
    /// - 对倒置 AABB 按分量取 `min`/`max` 归正，负 `fade_distance` 钳制至 `0.0`；
    /// - 对球形负半径钳制至 `0.0`，倒置内/外半径自动交换归正；
    /// - 仅当核心坐标或半径为非有限值（`NaN`/`±Inf`）无法恢复时返回 `None`。
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        match self {
            Self::Aabb {
                min,
                max,
                fade_distance,
            } => {
                if !min.is_finite() || !max.is_finite() {
                    return None;
                }
                let clean_min = min.min(max);
                let clean_max = min.max(max);
                let clean_fade = if fade_distance.is_finite() {
                    fade_distance.max(0.0)
                } else {
                    0.0
                };
                Some(Self::Aabb {
                    min: clean_min,
                    max: clean_max,
                    fade_distance: clean_fade,
                })
            }
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                if !center.is_finite() {
                    return None;
                }
                let r_a = if inner_radius.is_finite() {
                    inner_radius.max(0.0)
                } else {
                    0.0
                };
                let r_b = if outer_radius.is_finite() {
                    outer_radius.max(0.0)
                } else {
                    return None;
                };
                let clean_inner = r_a.min(r_b);
                let clean_outer = r_a.max(r_b);
                Some(Self::Sphere {
                    center,
                    inner_radius: clean_inner,
                    outer_radius: clean_outer,
                })
            }
        }
    }

    /// 计算世界坐标在该混响区域边界内的平滑混合权重（`0.0..=1.0`，零 panic）。
    #[must_use]
    pub fn evaluate_weight(&self, position: Vec3) -> f32 {
        if !position.is_finite() {
            return 0.0;
        }
        let Some(clean) = self.sanitized() else {
            return 0.0;
        };

        match clean {
            Self::Aabb {
                min,
                max,
                fade_distance,
            } => {
                let dx = axis_distance_to_interval(position.x, min.x, max.x);
                let dy = axis_distance_to_interval(position.y, min.y, max.y);
                let dz = axis_distance_to_interval(position.z, min.z, max.z);
                let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                if !dist.is_finite() {
                    return 0.0;
                }
                if dist <= 0.0 {
                    return 1.0;
                }
                let fade = f64::from(fade_distance);
                if fade <= 1e-6 || dist >= fade {
                    return 0.0;
                }
                let t = (dist / fade).clamp(0.0, 1.0);
                (1.0 - smoothstep_f64(t)).clamp(0.0, 1.0) as f32
            }
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                if outer_radius <= 0.0 {
                    return 0.0;
                }
                let dx = f64::from(position.x) - f64::from(center.x);
                let dy = f64::from(position.y) - f64::from(center.y);
                let dz = f64::from(position.z) - f64::from(center.z);
                let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                if !dist.is_finite() {
                    return 0.0;
                }
                let inner = f64::from(inner_radius);
                let outer = f64::from(outer_radius);
                if dist <= inner {
                    return 1.0;
                }
                if dist >= outer {
                    return 0.0;
                }
                let span = outer - inner;
                if span <= 1e-6 {
                    return 0.0;
                }
                let t = ((dist - inner) / span).clamp(0.0, 1.0);
                (1.0 - smoothstep_f64(t)).clamp(0.0, 1.0) as f32
            }
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Aabb {
                min,
                max,
                fade_distance,
            } => {
                hasher.write_u32(1);
                hasher.write_vec3(min);
                hasher.write_vec3(max);
                hasher.write_f32(fade_distance);
            }
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                hasher.write_u32(2);
                hasher.write_vec3(center);
                hasher.write_f32(inner_radius);
                hasher.write_f32(outer_radius);
            }
        }
    }
}

/// 混响区域混合器中的单个空间混响区域条目。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZoneEntry {
    /// 区域唯一确定性标识（同优先级时按较小 `zone_id` 确定性平票仲裁）。
    pub zone_id: u64,
    /// 区域优先级（数值越大优先级越高）。
    pub priority: i32,
    /// 空间边界几何体（AABB 或 Sphere）。
    pub bounds: ReverbZoneBounds,
    /// 目标混响声学参数包。
    pub preset: ReverbPresetParams,
    /// 是否启用该区域。
    pub enabled: bool,
}

impl ReverbZoneEntry {
    /// 构造默认启用的空间混响区域条目。
    #[must_use]
    pub const fn new(
        zone_id: u64,
        priority: i32,
        bounds: ReverbZoneBounds,
        preset: ReverbPresetParams,
    ) -> Self {
        Self {
            zone_id,
            priority,
            bounds,
            preset,
            enabled: true,
        }
    }

    /// 设置区域启用开关。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 清洗区域边界与声学参数；边界核心坐标或外半径非有限时返回 `None`。
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        let clean_bounds = self.bounds.sanitized()?;
        Some(Self {
            zone_id: self.zone_id,
            priority: self.priority,
            bounds: clean_bounds,
            preset: self.preset.sanitized(),
            enabled: self.enabled,
        })
    }

    /// 计算听众坐标在该区域中的权重（未启用或输入非法时返回 `0.0`）。
    #[must_use]
    pub fn evaluate_weight(&self, listener_position: Vec3) -> f32 {
        if !self.enabled {
            return 0.0;
        }
        self.bounds.evaluate_weight(listener_position)
    }
}

/// 单帧混响区域混合与平滑输出样本。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZoneMixSample {
    /// 混合/平滑后的湿声比（`0.0..=1.0`）。
    pub wet_mix: f32,
    /// 混合/平滑后的混响衰减时间 RT60（秒，`0.05..=20.0`）。
    pub decay_secs: f32,
    /// 完整混合/平滑后的声学参数包。
    pub params: ReverbPresetParams,
    /// 主导贡献混响区标识（无活跃区域时为 `None`）。
    pub dominant_zone_id: Option<u64>,
    /// 当前位置权重 `> 0` 的活跃区域数量。
    pub active_zone_count: usize,
    /// 活跃区域合计占据的总混合权重（`0.0..=1.0`）。
    pub total_weight: f32,
    /// 本次评估是否触发了非有限输入清洗或回退。
    pub sanitized_input: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct ReverbZoneMixerPieSnapshot {
    zones: BTreeMap<u64, ReverbZoneEntry>,
    fallback: ReverbPresetParams,
    current: ReverbPresetParams,
    target: ReverbPresetParams,
    dominant_zone_id: Option<u64>,
    active_zone_count: usize,
    total_weight: f32,
    smoothing_time_secs: f32,
}

/// 确定性空间混响区域混合器（支持 AABB/球形多区重叠混合、时间平滑、`PieParticipant` 快照回滚与 `BLAKE3` 状态哈希）。
#[derive(Debug, Clone, PartialEq)]
pub struct ReverbZoneMixer {
    zones: BTreeMap<u64, ReverbZoneEntry>,
    fallback: ReverbPresetParams,
    current: ReverbPresetParams,
    target: ReverbPresetParams,
    dominant_zone_id: Option<u64>,
    active_zone_count: usize,
    total_weight: f32,
    smoothing_time_secs: f32,
    pie_snapshot: Option<ReverbZoneMixerPieSnapshot>,
}

impl Default for ReverbZoneMixer {
    fn default() -> Self {
        Self::new(
            ReverbPresetParams::dry(),
            DEFAULT_REVERB_ZONE_SMOOTHING_SECS,
        )
    }
}

impl ReverbZoneMixer {
    /// 以回退干声预设与平滑时间常数创建混响区域混合器。
    #[must_use]
    pub fn new(fallback: ReverbPresetParams, smoothing_time_secs: f32) -> Self {
        let clean_fallback = fallback.sanitized();
        let clean_tau = sanitize_smoothing_secs(smoothing_time_secs);
        Self {
            zones: BTreeMap::new(),
            fallback: clean_fallback,
            current: clean_fallback,
            target: clean_fallback,
            dominant_zone_id: None,
            active_zone_count: 0,
            total_weight: 0.0,
            smoothing_time_secs: clean_tau,
            pie_snapshot: None,
        }
    }

    /// 注册或覆盖一个空间混响区域（自动清洗倒置边界与负半径；核心坐标/外半径非有限时拒绝并返回 `false`）。
    pub fn upsert_zone(&mut self, entry: ReverbZoneEntry) -> bool {
        let Some(clean) = entry.sanitized() else {
            return false;
        };
        self.zones.insert(clean.zone_id, clean);
        true
    }

    /// 移除指定 `zone_id` 的混响区域。
    pub fn remove_zone(&mut self, zone_id: u64) -> bool {
        self.zones.remove(&zone_id).is_some()
    }

    /// 查询已注册混响区域。
    #[must_use]
    pub fn zone(&self, zone_id: u64) -> Option<&ReverbZoneEntry> {
        self.zones.get(&zone_id)
    }

    /// 返回已注册混响区域数量。
    #[must_use]
    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    /// 清空全部已注册混响区域。
    pub fn clear_zones(&mut self) {
        self.zones.clear();
    }

    /// 返回默认回退声学参数。
    #[must_use]
    pub const fn fallback(&self) -> ReverbPresetParams {
        self.fallback
    }

    /// 更新默认回退声学参数（自动清洗）。
    pub fn set_fallback(&mut self, fallback: ReverbPresetParams) {
        self.fallback = fallback.sanitized();
    }

    /// 返回当前平滑后的声学参数。
    #[must_use]
    pub const fn current(&self) -> ReverbPresetParams {
        self.current
    }

    /// 返回当前目标声学参数。
    #[must_use]
    pub const fn target(&self) -> ReverbPresetParams {
        self.target
    }

    /// 返回当前主导混响区域标识。
    #[must_use]
    pub const fn dominant_zone_id(&self) -> Option<u64> {
        self.dominant_zone_id
    }

    /// 返回平滑时间常数（秒）。
    #[must_use]
    pub const fn smoothing_time_secs(&self) -> f32 {
        self.smoothing_time_secs
    }

    /// 更新平滑时间常数（自动钳制至 `0.0..=10.0`，忽略非有限值）。
    pub fn set_smoothing_time_secs(&mut self, secs: f32) {
        if secs.is_finite() {
            self.smoothing_time_secs = secs.clamp(0.0, MAX_REVERB_ZONE_SMOOTHING_SECS);
        }
    }

    /// 仅重置瞬态运行时平滑状态至回退预设（保留已注册区域表）。
    pub fn reset_runtime(&mut self) {
        self.current = self.fallback;
        self.target = self.fallback;
        self.dominant_zone_id = None;
        self.active_zone_count = 0;
        self.total_weight = 0.0;
    }

    /// 检查当前瞬态运行时状态是否已归零至回退预设。
    #[must_use]
    pub fn is_runtime_clean(&self) -> bool {
        self.dominant_zone_id.is_none()
            && self.active_zone_count == 0
            && self.total_weight == 0.0
            && self.current == self.fallback
            && self.target == self.fallback
    }

    /// 无副作用评估听众在 `listener_position` 处的瞬时多区重叠目标混响参数。
    ///
    /// 多区域重叠规则：
    /// - 全部权重 `> 0` 的启用区域按 `(priority DESC, zone_id ASC)` 确定性排序；
    /// - 高优先级层优先消耗混合预算；当高优先级区处于淡出边缘（权重 `< 1.0`）时，余量按序流向低优先级层与回退干声；
    /// - 同优先级多区重叠时按各自权重归一化加权混合，结果与注册顺序完全无关。
    #[must_use]
    pub fn evaluate_at(&self, listener_position: Vec3) -> ReverbZoneMixSample {
        let clean_fallback = self.fallback.sanitized();
        if !listener_position.is_finite() {
            return ReverbZoneMixSample {
                wet_mix: clean_fallback.wet_mix,
                decay_secs: clean_fallback.decay_secs,
                params: clean_fallback,
                dominant_zone_id: None,
                active_zone_count: 0,
                total_weight: 0.0,
                sanitized_input: true,
            };
        }

        let mut contributors: Vec<(i32, u64, f32, ReverbPresetParams)> = Vec::new();
        for zone in self.zones.values() {
            let weight = zone.evaluate_weight(listener_position);
            if weight.is_finite() && weight > 0.0 {
                contributors.push((zone.priority, zone.zone_id, weight, zone.preset.sanitized()));
            }
        }

        if contributors.is_empty() {
            return ReverbZoneMixSample {
                wet_mix: clean_fallback.wet_mix,
                decay_secs: clean_fallback.decay_secs,
                params: clean_fallback,
                dominant_zone_id: None,
                active_zone_count: 0,
                total_weight: 0.0,
                sanitized_input: false,
            };
        }

        contributors.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut remaining_budget = 1.0_f64;
        let mut wet_mix = 0.0_f64;
        let mut decay_secs = 0.0_f64;
        let mut damping = 0.0_f64;
        let mut pre_delay_ms = 0.0_f64;
        let mut early_reflections_gain = 0.0_f64;
        let mut room_size = 0.0_f64;
        let mut dominant: Option<(f64, i32, u64)> = None;

        let mut idx = 0;
        while idx < contributors.len() && remaining_budget > 1e-6 {
            let tier_priority = contributors[idx].0;
            let mut tier_end = idx + 1;
            while tier_end < contributors.len() && contributors[tier_end].0 == tier_priority {
                tier_end += 1;
            }

            let tier_slice = &contributors[idx..tier_end];
            let tier_weight_sum: f64 = tier_slice.iter().map(|entry| f64::from(entry.2)).sum();
            if tier_weight_sum > 1e-9 {
                let tier_coverage = tier_weight_sum.min(1.0);
                let tier_share = remaining_budget * tier_coverage;
                remaining_budget = (remaining_budget - tier_share).max(0.0);

                for &(priority, zone_id, raw_weight, preset) in tier_slice {
                    let effective = tier_share * (f64::from(raw_weight) / tier_weight_sum);
                    wet_mix += f64::from(preset.wet_mix) * effective;
                    decay_secs += f64::from(preset.decay_secs) * effective;
                    damping += f64::from(preset.damping) * effective;
                    pre_delay_ms += f64::from(preset.pre_delay_ms) * effective;
                    early_reflections_gain += f64::from(preset.early_reflections_gain) * effective;
                    room_size += f64::from(preset.room_size) * effective;

                    let replace_dominant = match dominant {
                        None => true,
                        Some((best_w, best_p, best_id)) => match effective.total_cmp(&best_w) {
                            Ordering::Greater => true,
                            Ordering::Less => false,
                            Ordering::Equal => {
                                priority > best_p || (priority == best_p && zone_id < best_id)
                            }
                        },
                    };
                    if replace_dominant {
                        dominant = Some((effective, priority, zone_id));
                    }
                }
            }

            idx = tier_end;
        }

        let total_weight = (1.0 - remaining_budget).clamp(0.0, 1.0) as f32;
        if remaining_budget > 0.0 {
            wet_mix += f64::from(clean_fallback.wet_mix) * remaining_budget;
            decay_secs += f64::from(clean_fallback.decay_secs) * remaining_budget;
            damping += f64::from(clean_fallback.damping) * remaining_budget;
            pre_delay_ms += f64::from(clean_fallback.pre_delay_ms) * remaining_budget;
            early_reflections_gain +=
                f64::from(clean_fallback.early_reflections_gain) * remaining_budget;
            room_size += f64::from(clean_fallback.room_size) * remaining_budget;
        }

        let params = ReverbPresetParams {
            wet_mix: wet_mix as f32,
            decay_secs: decay_secs as f32,
            damping: damping as f32,
            pre_delay_ms: pre_delay_ms as f32,
            early_reflections_gain: early_reflections_gain as f32,
            room_size: room_size as f32,
        }
        .sanitized();

        ReverbZoneMixSample {
            wet_mix: params.wet_mix,
            decay_secs: params.decay_secs,
            params,
            dominant_zone_id: dominant.map(|(_, _, id)| id),
            active_zone_count: contributors.len(),
            total_weight,
            sanitized_input: false,
        }
    }

    /// 评估听众位置并按确定性时间步 `dt_secs` 平滑推进混合器状态。
    pub fn step(&mut self, listener_position: Vec3, dt_secs: f32) -> ReverbZoneMixSample {
        let evaluated = self.evaluate_at(listener_position);
        let dt_bad = !dt_secs.is_finite() || dt_secs < 0.0;

        self.target = evaluated.params;
        self.dominant_zone_id = evaluated.dominant_zone_id;
        self.active_zone_count = evaluated.active_zone_count;
        self.total_weight = evaluated.total_weight;

        if !dt_bad && dt_secs > 0.0 {
            if self.smoothing_time_secs <= 1e-6 {
                self.current = self.target;
            } else {
                let alpha = (1.0 - (-dt_secs / self.smoothing_time_secs).exp()).clamp(0.0, 1.0);
                self.current = self.current.lerp(self.target, alpha);
            }
        }

        ReverbZoneMixSample {
            wet_mix: self.current.wet_mix,
            decay_secs: self.current.decay_secs,
            params: self.current,
            dominant_zone_id: self.dominant_zone_id,
            active_zone_count: self.active_zone_count,
            total_weight: self.total_weight,
            sanitized_input: evaluated.sanitized_input || dt_bad,
        }
    }

    /// 计算混合器全部确定性状态的 32 字节 `BLAKE3` 哈希。
    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.zones.len() as u64);
        for (&zone_id, zone) in &self.zones {
            hasher.write_u64(zone_id);
            hasher.write_i32(zone.priority);
            hasher.write_bool(zone.enabled);
            zone.bounds.write_to_hasher(&mut hasher);
            write_preset_to_hasher(&mut hasher, zone.preset);
        }
        write_preset_to_hasher(&mut hasher, self.fallback);
        write_preset_to_hasher(&mut hasher, self.current);
        write_preset_to_hasher(&mut hasher, self.target);
        match self.dominant_zone_id {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_u64(id);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.active_zone_count as u64);
        hasher.write_f32(self.total_weight);
        hasher.write_f32(self.smoothing_time_secs);
        hasher.finalize()
    }
}

impl PieParticipant for ReverbZoneMixer {
    fn participant_name(&self) -> &'static str {
        "audio_reverb_zones"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ReverbZoneMixerPieSnapshot {
            zones: self.zones.clone(),
            fallback: self.fallback,
            current: self.current,
            target: self.target,
            dominant_zone_id: self.dominant_zone_id,
            active_zone_count: self.active_zone_count,
            total_weight: self.total_weight,
            smoothing_time_secs: self.smoothing_time_secs,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.zones = saved.zones;
            self.fallback = saved.fallback;
            self.current = saved.current;
            self.target = saved.target;
            self.dominant_zone_id = saved.dominant_zone_id;
            self.active_zone_count = saved.active_zone_count;
            self.total_weight = saved.total_weight;
            self.smoothing_time_secs = saved.smoothing_time_secs;
        } else {
            self.reset_runtime();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_hash_blake3()
    }
}

fn axis_distance_to_interval(value: f32, min_val: f32, max_val: f32) -> f64 {
    let v = f64::from(value);
    let lo = f64::from(min_val);
    let hi = f64::from(max_val);
    if v < lo {
        lo - v
    } else if v > hi {
        v - hi
    } else {
        0.0
    }
}

fn smoothstep_f64(t: f64) -> f64 {
    let x = t.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn sanitize_smoothing_secs(secs: f32) -> f32 {
    if secs.is_finite() {
        secs.clamp(0.0, MAX_REVERB_ZONE_SMOOTHING_SECS)
    } else {
        DEFAULT_REVERB_ZONE_SMOOTHING_SECS
    }
}

fn write_preset_to_hasher(hasher: &mut Blake3Hasher, preset: ReverbPresetParams) {
    hasher.write_f32(preset.wet_mix);
    hasher.write_f32(preset.decay_secs);
    hasher.write_f32(preset.damping);
    hasher.write_f32(preset.pre_delay_ms);
    hasher.write_f32(preset.early_reflections_gain);
    hasher.write_f32(preset.room_size);
}
