//! 空间混响区（Reverb Zone）优先级混合与平滑过渡、多障碍物遮挡/阻挡（Occlusion/Obstruction）聚合与时间平滑滤波器。
//!
//! 全模块保持 100% 纯 CPU 无头确定性：零 `HashMap`/`HashSet`、零墙钟时间、零玩法耦合，统一使用 `glam 0.33`（经 `unbound_engine_core::Vec3`）。

use std::cmp::Ordering;

use unbound_engine_core::Vec3;

/// 默认混响区过渡平滑时间常数（秒）。
pub const DEFAULT_REVERB_SMOOTHING_SECS: f32 = 0.25;

/// 默认遮挡上升（进入墙后）平滑时间常数（秒）。
pub const DEFAULT_OCCLUSION_ATTACK_SECS: f32 = 0.06;

/// 默认遮挡下降（回到视线内）平滑时间常数（秒）。
pub const DEFAULT_OCCLUSION_RELEASE_SECS: f32 = 0.10;

/// 纯 CPU 空间混响声学参数包（零底层音频硬件类型泄漏）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbPresetParams {
    /// 混响湿声混合比（`0.0..=1.0`，`0.0` 表示完全干声）。
    pub wet_mix: f32,
    /// 混响衰减时间 RT60（秒，`0.05..=20.0`）。
    pub decay_secs: f32,
    /// 高频阻尼系数（`0.0..=1.0`）。
    pub damping: f32,
    /// 预延迟时长（毫秒，`0.0..=250.0`）。
    pub pre_delay_ms: f32,
    /// 早期反射增益（`0.0..=1.0`）。
    pub early_reflections_gain: f32,
    /// 归一化房间尺度（`0.0..=1.0`）。
    pub room_size: f32,
}

impl Default for ReverbPresetParams {
    fn default() -> Self {
        Self::dry()
    }
}

impl ReverbPresetParams {
    /// 户外/干声基准预设（零混响湿声）。
    #[must_use]
    pub const fn dry() -> Self {
        Self {
            wet_mix: 0.0,
            decay_secs: 0.25,
            damping: 0.5,
            pre_delay_ms: 0.0,
            early_reflections_gain: 0.0,
            room_size: 0.1,
        }
    }

    /// 小型室内声学预设。
    #[must_use]
    pub const fn small_room() -> Self {
        Self {
            wet_mix: 0.28,
            decay_secs: 0.65,
            damping: 0.6,
            pre_delay_ms: 8.0,
            early_reflections_gain: 0.45,
            room_size: 0.35,
        }
    }

    /// 中大型厅堂声学预设。
    #[must_use]
    pub const fn hall() -> Self {
        Self {
            wet_mix: 0.52,
            decay_secs: 2.2,
            damping: 0.42,
            pre_delay_ms: 24.0,
            early_reflections_gain: 0.55,
            room_size: 0.72,
        }
    }

    /// 大型空旷洞窟声学预设。
    #[must_use]
    pub const fn cavern() -> Self {
        Self {
            wet_mix: 0.78,
            decay_secs: 4.8,
            damping: 0.25,
            pre_delay_ms: 48.0,
            early_reflections_gain: 0.65,
            room_size: 0.95,
        }
    }

    /// 检查是否存在非有限值或越界参数。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.wet_mix.is_finite()
            || !(0.0..=1.0).contains(&self.wet_mix)
            || !self.decay_secs.is_finite()
            || !(0.05..=20.0).contains(&self.decay_secs)
            || !self.damping.is_finite()
            || !(0.0..=1.0).contains(&self.damping)
            || !self.pre_delay_ms.is_finite()
            || !(0.0..=250.0).contains(&self.pre_delay_ms)
            || !self.early_reflections_gain.is_finite()
            || !(0.0..=1.0).contains(&self.early_reflections_gain)
            || !self.room_size.is_finite()
            || !(0.0..=1.0).contains(&self.room_size)
    }

    /// 返回清洗并钳制至合法有限范围的声学参数。
    #[must_use]
    pub fn sanitized(self) -> Self {
        let fallback = Self::dry();
        Self {
            wet_mix: sanitize_range(self.wet_mix, 0.0, 1.0, fallback.wet_mix),
            decay_secs: sanitize_range(self.decay_secs, 0.05, 20.0, fallback.decay_secs),
            damping: sanitize_range(self.damping, 0.0, 1.0, fallback.damping),
            pre_delay_ms: sanitize_range(self.pre_delay_ms, 0.0, 250.0, fallback.pre_delay_ms),
            early_reflections_gain: sanitize_range(
                self.early_reflections_gain,
                0.0,
                1.0,
                fallback.early_reflections_gain,
            ),
            room_size: sanitize_range(self.room_size, 0.0, 1.0, fallback.room_size),
        }
    }

    /// 在两组混响参数间按 `t`（自动钳制至 `[0.0, 1.0]`）执行确定性线性插值。
    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        let a = self.sanitized();
        let b = other.sanitized();
        let alpha = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            wet_mix: a.wet_mix + (b.wet_mix - a.wet_mix) * alpha,
            decay_secs: a.decay_secs + (b.decay_secs - a.decay_secs) * alpha,
            damping: a.damping + (b.damping - a.damping) * alpha,
            pre_delay_ms: a.pre_delay_ms + (b.pre_delay_ms - a.pre_delay_ms) * alpha,
            early_reflections_gain: a.early_reflections_gain
                + (b.early_reflections_gain - a.early_reflections_gain) * alpha,
            room_size: a.room_size + (b.room_size - a.room_size) * alpha,
        }
        .sanitized()
    }
}

/// 空间混响区的几何体形态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReverbZoneShape {
    /// 球形混响区：内球面内权重为 `1.0`，内外球之间按 smoothstep 平滑衰减至 `0.0`。
    Sphere {
        /// 球心世界坐标。
        center: Vec3,
        /// 满权重内半径（米，`0.0 <= inner_radius <= outer_radius`）。
        inner_radius: f32,
        /// 有效影响外半径（米，`outer_radius > 0.0`）。
        outer_radius: f32,
    },
    /// 轴对齐盒形混响区：盒体内权重为 `1.0`，盒外 `fade_distance` 内按 smoothstep 平滑衰减至 `0.0`。
    Box {
        /// 盒体中心世界坐标。
        center: Vec3,
        /// 盒体半尺寸（米，各轴 `>= 0.0`）。
        half_extents: Vec3,
        /// 盒体外部平滑过渡距离（米，`>= 0.0`）。
        fade_distance: f32,
    },
}

impl ReverbZoneShape {
    /// 检查几何体参数是否存在非有限值或非法负尺度。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        match *self {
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
            Self::Box {
                center,
                half_extents,
                fade_distance,
            } => {
                !center.is_finite()
                    || !half_extents.is_finite()
                    || !fade_distance.is_finite()
                    || half_extents.x < 0.0
                    || half_extents.y < 0.0
                    || half_extents.z < 0.0
                    || fade_distance < 0.0
            }
        }
    }

    /// 评估指定世界坐标在该混响区内的平滑混合权重（`0.0..=1.0`）；坐标或几何体非有限时返回 `None`。
    #[must_use]
    pub fn evaluate_weight(&self, position: Vec3) -> Option<f32> {
        if !position.is_finite() {
            return None;
        }
        match *self {
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                if !center.is_finite() || !outer_radius.is_finite() || outer_radius <= 0.0 {
                    return None;
                }
                let inner = if inner_radius.is_finite() {
                    inner_radius.clamp(0.0, outer_radius)
                } else {
                    0.0
                };
                let dist = position.distance(center);
                if !dist.is_finite() {
                    return None;
                }
                if dist <= inner {
                    return Some(1.0);
                }
                if dist >= outer_radius {
                    return Some(0.0);
                }
                let span = outer_radius - inner;
                if span <= 1e-6 {
                    return Some(0.0);
                }
                let t = ((dist - inner) / span).clamp(0.0, 1.0);
                Some((1.0 - smoothstep(t)).clamp(0.0, 1.0))
            }
            Self::Box {
                center,
                half_extents,
                fade_distance,
            } => {
                if !center.is_finite()
                    || !half_extents.is_finite()
                    || !fade_distance.is_finite()
                    || half_extents.x < 0.0
                    || half_extents.y < 0.0
                    || half_extents.z < 0.0
                    || fade_distance < 0.0
                {
                    return None;
                }
                let delta = (position - center).abs() - half_extents;
                let outside = delta.max(Vec3::ZERO);
                let dist = outside.length();
                if !dist.is_finite() {
                    return None;
                }
                if dist <= 0.0 {
                    return Some(1.0);
                }
                if fade_distance <= 1e-6 || dist >= fade_distance {
                    return Some(0.0);
                }
                let t = (dist / fade_distance).clamp(0.0, 1.0);
                Some((1.0 - smoothstep(t)).clamp(0.0, 1.0))
            }
        }
    }
}

/// 单个空间混响区定义。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZone {
    /// 混响区唯一确定性标识（同优先级时按较小 `zone_id` 确定性平票仲裁）。
    pub zone_id: u64,
    /// 优先级（数值越大优先级越高）。
    pub priority: i32,
    /// 空间影响几何体。
    pub shape: ReverbZoneShape,
    /// 该区域目标混响声学参数。
    pub params: ReverbPresetParams,
    /// 是否启用该混响区。
    pub enabled: bool,
}

impl ReverbZone {
    /// 构造默认启用的空间混响区。
    #[must_use]
    pub const fn new(
        zone_id: u64,
        priority: i32,
        shape: ReverbZoneShape,
        params: ReverbPresetParams,
    ) -> Self {
        Self {
            zone_id,
            priority,
            shape,
            params,
            enabled: true,
        }
    }

    /// 检查混响区几何体或声学参数是否包含非有限/越界值。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.shape.has_malformed_params() || self.params.has_malformed_params()
    }

    /// 计算听众坐标在该混响区中的权重（未启用或参数非法时返回 `0.0`）。
    #[must_use]
    pub fn evaluate_weight(&self, listener_position: Vec3) -> f32 {
        if !self.enabled {
            return 0.0;
        }
        self.shape.evaluate_weight(listener_position).unwrap_or(0.0)
    }
}

/// 多混响区优先级混合评估结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbBlendResult {
    /// 混合并清洗后的目标混响参数。
    pub params: ReverbPresetParams,
    /// 贡献权重最大的主导混响区标识（完全处于区域外时为 `None`）。
    pub dominant_zone_id: Option<u64>,
    /// 本次评估中权重 `> 0` 的活跃混响区数量。
    pub active_zone_count: usize,
    /// 混响区合计占据的混合总权重（`0.0..=1.0`，余量 `1.0 - total_weight` 归属干声/回退环境）。
    pub total_weight: f32,
}

/// 按优先级分层对多重叠混响区执行确定性混合：
/// - 高优先级层优先消耗混合预算；当高优先级区位于边缘（权重 `< 1.0`）时，剩余预算平滑过渡至低优先级区或回退环境；
/// - 同优先级多区重叠时按各自权重归一化混合，结果与输入迭代顺序无关；
/// - 任何非有限听众坐标安全回退至 `fallback`。
#[must_use]
pub fn evaluate_reverb_zones<'a>(
    zones: impl IntoIterator<Item = &'a ReverbZone>,
    listener_position: Vec3,
    fallback: ReverbPresetParams,
) -> ReverbBlendResult {
    let clean_fallback = fallback.sanitized();
    if !listener_position.is_finite() {
        return ReverbBlendResult {
            params: clean_fallback,
            dominant_zone_id: None,
            active_zone_count: 0,
            total_weight: 0.0,
        };
    }

    // 收集所有权重 > 0 的有效混响区并按 (priority DESC, zone_id ASC) 确定性排序。
    let mut contributors: Vec<(i32, u64, f32, ReverbPresetParams)> = Vec::new();
    for zone in zones {
        let weight = zone.evaluate_weight(listener_position);
        if weight.is_finite() && weight > 0.0 {
            contributors.push((zone.priority, zone.zone_id, weight, zone.params.sanitized()));
        }
    }

    if contributors.is_empty() {
        return ReverbBlendResult {
            params: clean_fallback,
            dominant_zone_id: None,
            active_zone_count: 0,
            total_weight: 0.0,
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

            for &(priority, zone_id, raw_weight, params) in tier_slice {
                let effective = tier_share * (f64::from(raw_weight) / tier_weight_sum);
                wet_mix += f64::from(params.wet_mix) * effective;
                decay_secs += f64::from(params.decay_secs) * effective;
                damping += f64::from(params.damping) * effective;
                pre_delay_ms += f64::from(params.pre_delay_ms) * effective;
                early_reflections_gain += f64::from(params.early_reflections_gain) * effective;
                room_size += f64::from(params.room_size) * effective;

                let replace_dominant = match dominant {
                    None => true,
                    Some((best_w, best_p, best_id)) => {
                        match effective.total_cmp(&best_w) {
                            Ordering::Greater => true,
                            Ordering::Less => false,
                            Ordering::Equal => {
                                priority > best_p || (priority == best_p && zone_id < best_id)
                            }
                        }
                    }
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
        early_reflections_gain += f64::from(clean_fallback.early_reflections_gain) * remaining_budget;
        room_size += f64::from(clean_fallback.room_size) * remaining_budget;
    }

    let blended = ReverbPresetParams {
        wet_mix: wet_mix as f32,
        decay_secs: decay_secs as f32,
        damping: damping as f32,
        pre_delay_ms: pre_delay_ms as f32,
        early_reflections_gain: early_reflections_gain as f32,
        room_size: room_size as f32,
    }
    .sanitized();

    ReverbBlendResult {
        params: blended,
        dominant_zone_id: dominant.map(|(_, _, id)| id),
        active_zone_count: contributors.len(),
        total_weight,
    }
}

/// 混响区时间平滑过渡器（一阶确定性指数滤波，消除边界穿梭突跳）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZoneSmoother {
    current: ReverbPresetParams,
    target: ReverbPresetParams,
    dominant_zone_id: Option<u64>,
    smoothing_time_secs: f32,
}

impl Default for ReverbZoneSmoother {
    fn default() -> Self {
        Self::new(ReverbPresetParams::dry(), DEFAULT_REVERB_SMOOTHING_SECS)
    }
}

impl ReverbZoneSmoother {
    /// 以初始混响参数与平滑时间常数构造过渡器。
    #[must_use]
    pub fn new(initial: ReverbPresetParams, smoothing_time_secs: f32) -> Self {
        let clean = initial.sanitized();
        let tau = if smoothing_time_secs.is_finite() {
            smoothing_time_secs.clamp(0.0, 10.0)
        } else {
            DEFAULT_REVERB_SMOOTHING_SECS
        };
        Self {
            current: clean,
            target: clean,
            dominant_zone_id: None,
            smoothing_time_secs: tau,
        }
    }

    /// 返回当前已平滑的混响参数。
    #[must_use]
    pub const fn current(&self) -> ReverbPresetParams {
        self.current
    }

    /// 返回当前目标混响参数。
    #[must_use]
    pub const fn target(&self) -> ReverbPresetParams {
        self.target
    }

    /// 返回当前主导混响区标识。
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
            self.smoothing_time_secs = secs.clamp(0.0, 10.0);
        }
    }

    /// 按确定性时间步 `dt_secs` 向目标混响状态平滑推进。
    pub fn step(&mut self, target: ReverbBlendResult, dt_secs: f32) -> ReverbPresetParams {
        let clean_target = target.params.sanitized();
        self.target = clean_target;
        self.dominant_zone_id = target.dominant_zone_id;

        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return self.current;
        }
        if self.smoothing_time_secs <= 1e-6 {
            self.current = clean_target;
            return self.current;
        }
        let alpha = (1.0 - (-dt_secs / self.smoothing_time_secs).exp()).clamp(0.0, 1.0);
        self.current = self.current.lerp(clean_target, alpha);
        self.current
    }

    /// 立即重置当前与目标混响参数（供 `stop_all()` 或 PIE 快照还原使用）。
    pub fn reset(&mut self, params: ReverbPresetParams, dominant_zone_id: Option<u64>) {
        let clean = params.sanitized();
        self.current = clean;
        self.target = clean;
        self.dominant_zone_id = dominant_zone_id;
    }
}

/// 单个障碍物对声源到听众路径的遮挡（Occlusion）与阻挡（Obstruction）采样。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioObstacleSample {
    /// 遮挡系数（`0.0..=1.0`，同时衰减直达声与混响发送路径，如隔墙/关闭门扇）。
    pub occlusion: f32,
    /// 阻挡系数（`0.0..=1.0`，仅衰减直达声，保留绕射混响路径，如立柱/低矮掩体）。
    pub obstruction: f32,
    /// 障碍物厚度/密度缩放系数（`0.0..=2.0`，默认 `1.0`）。
    pub thickness_factor: f32,
}

impl Default for AudioObstacleSample {
    fn default() -> Self {
        Self::new(0.0, 0.0)
    }
}

impl AudioObstacleSample {
    /// 构造障碍物采样（默认厚度系数 `1.0`）。
    #[must_use]
    pub const fn new(occlusion: f32, obstruction: f32) -> Self {
        Self {
            occlusion,
            obstruction,
            thickness_factor: 1.0,
        }
    }

    /// 构造纯遮挡障碍物采样。
    #[must_use]
    pub const fn occlusion_only(occlusion: f32) -> Self {
        Self::new(occlusion, 0.0)
    }

    /// 构造纯阻挡障碍物采样。
    #[must_use]
    pub const fn obstruction_only(obstruction: f32) -> Self {
        Self::new(0.0, obstruction)
    }

    /// 设置厚度/密度缩放系数。
    #[must_use]
    pub const fn with_thickness(mut self, thickness_factor: f32) -> Self {
        self.thickness_factor = thickness_factor;
        self
    }

    /// 检查障碍物采样是否包含非有限值或越界值。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.occlusion.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion)
            || !self.obstruction.is_finite()
            || !(0.0..=1.0).contains(&self.obstruction)
            || !self.thickness_factor.is_finite()
            || !(0.0..=2.0).contains(&self.thickness_factor)
    }

    /// 返回清洗至合法有限范围的障碍物采样。
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            occlusion: sanitize_unit(self.occlusion, 0.0),
            obstruction: sanitize_unit(self.obstruction, 0.0),
            thickness_factor: sanitize_range(self.thickness_factor, 0.0, 2.0, 1.0),
        }
    }
}

/// 多障碍物声学透射聚合结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MultiObstacleEvaluation {
    /// 聚合后的总遮挡系数（`0.0..=1.0`，作用于直达声与混响发送）。
    pub occlusion: f32,
    /// 聚合后的纯阻挡分量（`0.0..=1.0`，仅作用于直达声）。
    pub obstruction: f32,
    /// 聚合后的直达声总衰减系数（`0.0..=1.0`，综合遮挡与阻挡）。
    pub direct_attenuation_factor: f32,
    /// 混响发送保留倍率（`0.0..=1.0`，等于 `1.0 - occlusion`）。
    pub reverb_send_scale: f32,
    /// 参与聚合的障碍物数量。
    pub obstacle_count: usize,
}

/// 基于物理透射率乘积模型确定性聚合多个障碍物的遮挡与阻挡效应（零 NaN/±Inf，单调递增有界于 `[0.0, 1.0]`）。
#[must_use]
pub fn aggregate_obstacles(obstacles: &[AudioObstacleSample]) -> MultiObstacleEvaluation {
    if obstacles.is_empty() {
        return MultiObstacleEvaluation {
            occlusion: 0.0,
            obstruction: 0.0,
            direct_attenuation_factor: 0.0,
            reverb_send_scale: 1.0,
            obstacle_count: 0,
        };
    }

    let mut reverb_transmittance = 1.0_f64;
    let mut obstruction_transmittance = 1.0_f64;

    for sample in obstacles {
        let clean = sample.sanitized();
        let eff_occ = f64::from((clean.occlusion * clean.thickness_factor).clamp(0.0, 1.0));
        let eff_obs = f64::from((clean.obstruction * clean.thickness_factor).clamp(0.0, 1.0));
        reverb_transmittance *= 1.0 - eff_occ;
        obstruction_transmittance *= 1.0 - eff_obs;
    }

    let direct_transmittance = (reverb_transmittance * obstruction_transmittance).clamp(0.0, 1.0);
    let occlusion = (1.0 - reverb_transmittance).clamp(0.0, 1.0) as f32;
    let obstruction = (1.0 - obstruction_transmittance).clamp(0.0, 1.0) as f32;
    let direct_attenuation_factor = (1.0 - direct_transmittance).clamp(0.0, 1.0) as f32;
    let reverb_send_scale = reverb_transmittance.clamp(0.0, 1.0) as f32;

    MultiObstacleEvaluation {
        occlusion,
        obstruction,
        direct_attenuation_factor,
        reverb_send_scale,
        obstacle_count: obstacles.len(),
    }
}

/// 遮挡/阻挡时间平滑滤波器（独立起音/释音时间常数，抑制障碍物边缘抖动引起的拉链噪声）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionSmoother {
    current_occlusion: f32,
    current_obstruction: f32,
    target_occlusion: f32,
    target_obstruction: f32,
    attack_time_secs: f32,
    release_time_secs: f32,
}

impl Default for OcclusionSmoother {
    fn default() -> Self {
        Self::new(
            0.0,
            0.0,
            DEFAULT_OCCLUSION_ATTACK_SECS,
            DEFAULT_OCCLUSION_RELEASE_SECS,
        )
    }
}

impl OcclusionSmoother {
    /// 以初始遮挡/阻挡值与起音/释音时间常数构造平滑滤波器。
    #[must_use]
    pub fn new(
        initial_occlusion: f32,
        initial_obstruction: f32,
        attack_time_secs: f32,
        release_time_secs: f32,
    ) -> Self {
        let occ = sanitize_unit(initial_occlusion, 0.0);
        let obs = sanitize_unit(initial_obstruction, 0.0);
        let attack = if attack_time_secs.is_finite() {
            attack_time_secs.clamp(0.0, 5.0)
        } else {
            DEFAULT_OCCLUSION_ATTACK_SECS
        };
        let release = if release_time_secs.is_finite() {
            release_time_secs.clamp(0.0, 5.0)
        } else {
            DEFAULT_OCCLUSION_RELEASE_SECS
        };
        Self {
            current_occlusion: occ,
            current_obstruction: obs,
            target_occlusion: occ,
            target_obstruction: obs,
            attack_time_secs: attack,
            release_time_secs: release,
        }
    }

    /// 返回当前平滑后的遮挡系数（`0.0..=1.0`）。
    #[must_use]
    pub const fn current_occlusion(&self) -> f32 {
        self.current_occlusion
    }

    /// 返回当前平滑后的阻挡系数（`0.0..=1.0`）。
    #[must_use]
    pub const fn current_obstruction(&self) -> f32 {
        self.current_obstruction
    }

    /// 返回当前目标遮挡系数。
    #[must_use]
    pub const fn target_occlusion(&self) -> f32 {
        self.target_occlusion
    }

    /// 返回当前目标阻挡系数。
    #[must_use]
    pub const fn target_obstruction(&self) -> f32 {
        self.target_obstruction
    }

    /// 返回综合直达声衰减系数（`1.0 - (1.0 - occlusion) * (1.0 - obstruction)`）。
    #[must_use]
    pub fn combined_direct_factor(&self) -> f32 {
        let direct_trans = (1.0 - self.current_occlusion) * (1.0 - self.current_obstruction);
        (1.0 - direct_trans).clamp(0.0, 1.0)
    }

    /// 返回当前混响发送保留倍率（`1.0 - current_occlusion`）。
    #[must_use]
    pub fn reverb_send_scale(&self) -> f32 {
        (1.0 - self.current_occlusion).clamp(0.0, 1.0)
    }

    /// 设置目标遮挡与阻挡系数（自动过滤 NaN/±Inf 并钳制至 `[0.0, 1.0]`）。
    pub fn set_targets(&mut self, occlusion: f32, obstruction: f32) {
        self.target_occlusion = sanitize_unit(occlusion, 0.0);
        self.target_obstruction = sanitize_unit(obstruction, 0.0);
    }

    /// 立即对齐当前与目标遮挡/阻挡值（无平滑延迟）。
    pub fn snap(&mut self, occlusion: f32, obstruction: f32) {
        let occ = sanitize_unit(occlusion, 0.0);
        let obs = sanitize_unit(obstruction, 0.0);
        self.current_occlusion = occ;
        self.current_obstruction = obs;
        self.target_occlusion = occ;
        self.target_obstruction = obs;
    }

    /// 按确定性时间步 `dt_secs` 推进遮挡与阻挡平滑滤波，返回更新后的 `(occlusion, obstruction)`。
    pub fn step(&mut self, dt_secs: f32) -> (f32, f32) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return (self.current_occlusion, self.current_obstruction);
        }
        self.current_occlusion = smooth_scalar(
            self.current_occlusion,
            self.target_occlusion,
            dt_secs,
            self.attack_time_secs,
            self.release_time_secs,
        );
        self.current_obstruction = smooth_scalar(
            self.current_obstruction,
            self.target_obstruction,
            dt_secs,
            self.attack_time_secs,
            self.release_time_secs,
        );
        (self.current_occlusion, self.current_obstruction)
    }
}

fn smoothstep(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn sanitize_unit(value: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(0.0, 1.0)
    } else if value == f32::INFINITY {
        1.0
    } else if value == f32::NEG_INFINITY {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

fn sanitize_range(value: f32, min_val: f32, max_val: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(min_val, max_val)
    } else if value == f32::INFINITY {
        max_val
    } else if value == f32::NEG_INFINITY {
        min_val
    } else {
        value.clamp(min_val, max_val)
    }
}

fn smooth_scalar(current: f32, target: f32, dt_secs: f32, attack_secs: f32, release_secs: f32) -> f32 {
    let tau = if target >= current {
        attack_secs
    } else {
        release_secs
    };
    if tau <= 1e-6 {
        return target.clamp(0.0, 1.0);
    }
    let alpha = (1.0 - (-dt_secs / tau).exp()).clamp(0.0, 1.0);
    let next = current + (target - current) * alpha;
    if next.is_finite() {
        next.clamp(0.0, 1.0)
    } else {
        target.clamp(0.0, 1.0)
    }
}
