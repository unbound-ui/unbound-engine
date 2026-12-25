//! 确定性声学遮挡射线与低通滤波器求解器（Acoustic Occlusion Ray & LPF Solver）。
//!
//! 严格遵循确定性红线：
//! - 100% 纯 CPU 无头确定性几何求交（`f64` 射线-AABB/球体求交，零 `HashMap`/`HashSet`、零墙钟时间）；
//! - 区分穿透命中与切边/擦边边界（grazing hit），避免边界抖动引发突变；
//! - 支持起音/释音独立平滑时间常数推进与全路径 `NaN`/`±Inf`/倒置边界/负半径零 panic 清洗；
//! - 完整实现 `unbound_engine_core::PieParticipant` 与 `BLAKE3` 状态哈希，保证 PIE 退出零残留。

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec3};

use crate::command::{
    DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ,
    MIN_LPF_CUTOFF_HZ,
};

/// 遮挡求解器默认起音（进入遮挡）平滑时间常数（秒）。
pub const DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS: f32 = 0.06;

/// 遮挡求解器默认释音（离开遮挡）平滑时间常数（秒）。
pub const DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS: f32 = 0.10;

/// 满遮挡时默认保留的最小透射增益（`0.0..=1.0`）。
pub const DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN: f32 = 0.12;

/// 切边/擦边命中时默认的遮挡权重缩放系数（`0.0..=1.0`）。
pub const DEFAULT_GRAZING_OCCLUSION_SCALE: f32 = 0.25;

/// 默认几何切边判定容差（米）。
pub const DEFAULT_OCCLUSION_EDGE_EPSILON: f32 = 1e-5;

/// 声学遮挡障碍物几何体形态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OcclusionObstacleShape {
    /// 轴对齐盒（AABB）障碍物（如墙体、门扇、掩体）。
    Aabb {
        /// 盒体最小世界坐标（倒置分量将在清洗时自动归正）。
        min: Vec3,
        /// 盒体最大世界坐标。
        max: Vec3,
    },
    /// 球形障碍物（如巨石、球状结构）。
    Sphere {
        /// 球心世界坐标。
        center: Vec3,
        /// 球体半径（米，`>= 0.0`）。
        radius: f32,
    },
}

impl OcclusionObstacleShape {
    /// 检查障碍物几何体是否存在非有限坐标、倒置边界或负半径。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        match *self {
            Self::Aabb { min, max } => {
                !min.is_finite()
                    || !max.is_finite()
                    || min.x > max.x
                    || min.y > max.y
                    || min.z > max.z
            }
            Self::Sphere { center, radius } => {
                !center.is_finite() || !radius.is_finite() || radius < 0.0
            }
        }
    }

    /// 清洗障碍物几何体：倒置 AABB 自动按分量归正，负半径钳制为 `0.0`；核心坐标或半径非有限时返回 `None`。
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        match self {
            Self::Aabb { min, max } => {
                if !min.is_finite() || !max.is_finite() {
                    return None;
                }
                Some(Self::Aabb {
                    min: min.min(max),
                    max: min.max(max),
                })
            }
            Self::Sphere { center, radius } => {
                if !center.is_finite() || !radius.is_finite() {
                    return None;
                }
                Some(Self::Sphere {
                    center,
                    radius: radius.max(0.0),
                })
            }
        }
    }
}

/// 单个有序声学障碍物定义。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionObstacle {
    /// 障碍物确定性标识。
    pub obstacle_id: u64,
    /// 障碍物空间几何体。
    pub shape: OcclusionObstacleShape,
    /// 单次穿透基准遮挡系数（`0.0..=1.0`）。
    pub occlusion_factor: f32,
    /// 材质/厚度衰减倍率（`0.0..=2.0`，默认 `1.0`）。
    pub thickness_scale: f32,
    /// 是否参与遮挡求交。
    pub enabled: bool,
}

impl OcclusionObstacle {
    /// 构造默认启用的 AABB 障碍物。
    #[must_use]
    pub const fn aabb(obstacle_id: u64, min: Vec3, max: Vec3, occlusion_factor: f32) -> Self {
        Self {
            obstacle_id,
            shape: OcclusionObstacleShape::Aabb { min, max },
            occlusion_factor,
            thickness_scale: 1.0,
            enabled: true,
        }
    }

    /// 构造默认启用的球形障碍物。
    #[must_use]
    pub const fn sphere(
        obstacle_id: u64,
        center: Vec3,
        radius: f32,
        occlusion_factor: f32,
    ) -> Self {
        Self {
            obstacle_id,
            shape: OcclusionObstacleShape::Sphere { center, radius },
            occlusion_factor,
            thickness_scale: 1.0,
            enabled: true,
        }
    }

    /// 设置厚度/密度缩放系数。
    #[must_use]
    pub const fn with_thickness_scale(mut self, thickness_scale: f32) -> Self {
        self.thickness_scale = thickness_scale;
        self
    }

    /// 设置障碍物启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 检查障碍物参数是否存在非有限值或越界值。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.shape.has_malformed_params()
            || !self.occlusion_factor.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion_factor)
            || !self.thickness_scale.is_finite()
            || !(0.0..=2.0).contains(&self.thickness_scale)
    }

    /// 清洗障碍物几何体与材质系数；几何体不可恢复时返回 `None`。
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        let clean_shape = self.shape.sanitized()?;
        Some(Self {
            obstacle_id: self.obstacle_id,
            shape: clean_shape,
            occlusion_factor: sanitize_unit(self.occlusion_factor, 0.0),
            thickness_scale: sanitize_range(self.thickness_scale, 0.0, 2.0, 1.0),
            enabled: self.enabled,
        })
    }
}

/// 声学遮挡与低通滤波器求解器配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionSolverConfig {
    /// 无遮挡时的低通截止频率目标值（Hz）。
    pub unoccluded_lpf_cutoff_hz: f32,
    /// 完全遮挡时的低通截止频率目标值（Hz）。
    pub occluded_lpf_cutoff_hz: f32,
    /// 完全遮挡时保留的最小透射增益（`0.0..=1.0`）。
    pub min_transmission_gain: f32,
    /// 遮挡上升（起音）平滑时间常数（秒，`0.0..=5.0`）。
    pub attack_time_secs: f32,
    /// 遮挡下降（释音）平滑时间常数（秒，`0.0..=5.0`）。
    pub release_time_secs: f32,
    /// 射线仅切边/擦边命中时的遮挡权重缩放系数（`0.0..=1.0`）。
    pub grazing_occlusion_scale: f32,
    /// 切边/擦边几何判定容差（米，`0.0..=0.01`）。
    pub edge_epsilon: f32,
}

impl Default for OcclusionSolverConfig {
    fn default() -> Self {
        Self {
            unoccluded_lpf_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            occluded_lpf_cutoff_hz: DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
            min_transmission_gain: DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN,
            attack_time_secs: DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
            release_time_secs: DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS,
            grazing_occlusion_scale: DEFAULT_GRAZING_OCCLUSION_SCALE,
            edge_epsilon: DEFAULT_OCCLUSION_EDGE_EPSILON,
        }
    }
}

impl OcclusionSolverConfig {
    /// 清洗并钳制配置参数，保证截止频率区间有序（`occluded <= unoccluded`）且所有字段有限。
    #[must_use]
    pub fn sanitized(self) -> Self {
        let raw_unocc = sanitize_range(
            self.unoccluded_lpf_cutoff_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        );
        let raw_occ = sanitize_range(
            self.occluded_lpf_cutoff_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
        );
        let occluded_lpf_cutoff_hz = raw_occ.min(raw_unocc);
        let unoccluded_lpf_cutoff_hz = raw_occ.max(raw_unocc);
        Self {
            unoccluded_lpf_cutoff_hz,
            occluded_lpf_cutoff_hz,
            min_transmission_gain: sanitize_unit(
                self.min_transmission_gain,
                DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN,
            ),
            attack_time_secs: sanitize_range(
                self.attack_time_secs,
                0.0,
                5.0,
                DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
            ),
            release_time_secs: sanitize_range(
                self.release_time_secs,
                0.0,
                5.0,
                DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS,
            ),
            grazing_occlusion_scale: sanitize_unit(
                self.grazing_occlusion_scale,
                DEFAULT_GRAZING_OCCLUSION_SCALE,
            ),
            edge_epsilon: sanitize_range(
                self.edge_epsilon,
                0.0,
                1e-2,
                DEFAULT_OCCLUSION_EDGE_EPSILON,
            ),
        }
    }

    /// 根据清洗后的遮挡系数计算确定性透射增益（`min_transmission_gain..=1.0`）。
    #[must_use]
    pub fn transmission_gain_for(self, occlusion: f32) -> f32 {
        let clean = self.sanitized();
        let occ = sanitize_unit(occlusion, 0.0);
        let gain = 1.0 - occ * (1.0 - clean.min_transmission_gain);
        gain.clamp(clean.min_transmission_gain, 1.0)
    }

    /// 根据清洗后的遮挡系数按对数感知曲线计算确定性低通截止频率（Hz）。
    #[must_use]
    pub fn lpf_cutoff_hz_for(self, occlusion: f32) -> f32 {
        let clean = self.sanitized();
        let occ = sanitize_unit(occlusion, 0.0);
        if occ <= 0.0 {
            return clean.unoccluded_lpf_cutoff_hz;
        }
        if occ >= 1.0 {
            return clean.occluded_lpf_cutoff_hz;
        }
        let hi = f64::from(clean.unoccluded_lpf_cutoff_hz);
        let lo = f64::from(clean.occluded_lpf_cutoff_hz);
        let ratio = (lo / hi).clamp(1e-6, 1.0);
        let cutoff = hi * ratio.powf(f64::from(occ));
        if cutoff.is_finite() {
            (cutoff as f32).clamp(clean.occluded_lpf_cutoff_hz, clean.unoccluded_lpf_cutoff_hz)
        } else {
            clean.occluded_lpf_cutoff_hz
        }
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.unoccluded_lpf_cutoff_hz);
        hasher.write_f32(self.occluded_lpf_cutoff_hz);
        hasher.write_f32(self.min_transmission_gain);
        hasher.write_f32(self.attack_time_secs);
        hasher.write_f32(self.release_time_secs);
        hasher.write_f32(self.grazing_occlusion_scale);
        hasher.write_f32(self.edge_epsilon);
    }
}

/// 单条声学遮挡射线与障碍物的命中明细。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionRayHit {
    /// 命中的障碍物确定性标识。
    pub obstacle_id: u64,
    /// 线段进入障碍物的归一化参数（`0.0..=1.0`）。
    pub entry_t: f32,
    /// 线段离开障碍物的归一化参数（`0.0..=1.0`）。
    pub exit_t: f32,
    /// 线段在障碍物内部的穿透弦长（米，`>= 0.0`）。
    pub penetration_meters: f32,
    /// 是否为切边/擦边边界命中（穿透长度 `<= edge_epsilon`）。
    pub grazing: bool,
    /// 本次命中贡献的有效遮挡系数（`0.0..=1.0`）。
    pub effective_occlusion: f32,
}

/// 声学遮挡求解输出。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionEvaluation {
    /// 确定性总遮挡系数（`0.0..=1.0`）。
    pub occlusion: f32,
    /// 透射线性增益（`min_transmission_gain..=1.0`）。
    pub transmission_gain: f32,
    /// 低通滤波器截止频率目标值（Hz）。
    pub lpf_cutoff_hz: f32,
    /// 命中的有效障碍物总数（含切边命中）。
    pub hit_count: usize,
    /// 其中切边/擦边命中的数量。
    pub grazing_hit_count: usize,
    /// 全部命中障碍物的累计穿透长度（米）。
    pub total_penetration_meters: f32,
    /// 本次计算是否触发了非有限/畸形输入清洗。
    pub sanitized_input: bool,
}

/// 基于给定有序障碍物列表与收发端位置执行确定性声学遮挡射线求交，返回聚合评估与逐障碍物命中明细。
#[must_use]
pub fn trace_occlusion_ray(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
) -> (OcclusionEvaluation, Vec<OcclusionRayHit>) {
    let clean_cfg = config.sanitized();
    if !source.is_finite() || !listener.is_finite() {
        return (
            OcclusionEvaluation {
                occlusion: 0.0,
                transmission_gain: 1.0,
                lpf_cutoff_hz: clean_cfg.unoccluded_lpf_cutoff_hz,
                hit_count: 0,
                grazing_hit_count: 0,
                total_penetration_meters: 0.0,
                sanitized_input: true,
            },
            Vec::new(),
        );
    }

    let dx = f64::from(listener.x) - f64::from(source.x);
    let dy = f64::from(listener.y) - f64::from(source.y);
    let dz = f64::from(listener.z) - f64::from(source.z);
    let segment_len = (dx * dx + dy * dy + dz * dz).sqrt();
    if !segment_len.is_finite() || segment_len <= 1e-6 {
        return (
            OcclusionEvaluation {
                occlusion: 0.0,
                transmission_gain: 1.0,
                lpf_cutoff_hz: clean_cfg.unoccluded_lpf_cutoff_hz,
                hit_count: 0,
                grazing_hit_count: 0,
                total_penetration_meters: 0.0,
                sanitized_input: !segment_len.is_finite(),
            },
            Vec::new(),
        );
    }

    let origin = [
        f64::from(source.x),
        f64::from(source.y),
        f64::from(source.z),
    ];
    let dir = [dx, dy, dz];
    let eps = f64::from(clean_cfg.edge_epsilon);

    let mut hits = Vec::new();
    let mut transmittance = 1.0_f64;
    let mut grazing_hit_count = 0_usize;
    let mut total_penetration = 0.0_f64;
    let mut sanitized_input = false;

    for obstacle in obstacles {
        if !obstacle.enabled {
            continue;
        }
        if obstacle.has_malformed_params() {
            sanitized_input = true;
        }
        let Some(clean_obs) = obstacle.sanitized() else {
            sanitized_input = true;
            continue;
        };

        let intersection = match clean_obs.shape {
            OcclusionObstacleShape::Aabb { min, max } => {
                intersect_segment_aabb(origin, dir, min, max, eps)
            }
            OcclusionObstacleShape::Sphere { center, radius } => {
                intersect_segment_sphere(origin, dir, center, radius, eps)
            }
        };

        let Some((entry_t, exit_t)) = intersection else {
            continue;
        };

        let penetration = ((exit_t - entry_t).max(0.0)) * segment_len;
        let grazing = penetration <= eps;
        let raw_occ = (clean_obs.occlusion_factor * clean_obs.thickness_scale).clamp(0.0, 1.0);
        let eff_occ = if grazing {
            grazing_hit_count += 1;
            (raw_occ * clean_cfg.grazing_occlusion_scale).clamp(0.0, 1.0)
        } else {
            raw_occ
        };

        transmittance *= 1.0 - f64::from(eff_occ);
        total_penetration += penetration;

        hits.push(OcclusionRayHit {
            obstacle_id: clean_obs.obstacle_id,
            entry_t: entry_t as f32,
            exit_t: exit_t as f32,
            penetration_meters: penetration as f32,
            grazing,
            effective_occlusion: eff_occ,
        });
    }

    let occlusion = (1.0 - transmittance).clamp(0.0, 1.0) as f32;
    let transmission_gain = clean_cfg.transmission_gain_for(occlusion);
    let lpf_cutoff_hz = clean_cfg.lpf_cutoff_hz_for(occlusion);

    let eval = OcclusionEvaluation {
        occlusion,
        transmission_gain,
        lpf_cutoff_hz,
        hit_count: hits.len(),
        grazing_hit_count,
        total_penetration_meters: total_penetration as f32,
        sanitized_input,
    };

    (eval, hits)
}

/// 基于给定有序障碍物列表与收发端位置计算确定性遮挡系数、透射增益与低通截止频率目标值。
#[must_use]
pub fn evaluate_occlusion_ray(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
) -> OcclusionEvaluation {
    trace_occlusion_ray(source, listener, obstacles, config).0
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct OcclusionSolverPieSnapshot {
    config: OcclusionSolverConfig,
    current_occlusion: f32,
    target_occlusion: f32,
    current_transmission_gain: f32,
    current_lpf_cutoff_hz: f32,
    last_hit_count: usize,
    last_grazing_hit_count: usize,
    last_total_penetration_meters: f32,
}

/// 带时间常数平滑的确定性声学遮挡与低通滤波器求解器（完整实现 `PieParticipant` 与 `BLAKE3` 哈希）。
#[derive(Debug, Clone, PartialEq)]
pub struct OcclusionRaySolver {
    config: OcclusionSolverConfig,
    current_occlusion: f32,
    target_occlusion: f32,
    current_transmission_gain: f32,
    current_lpf_cutoff_hz: f32,
    last_hit_count: usize,
    last_grazing_hit_count: usize,
    last_total_penetration_meters: f32,
    pie_snapshot: Option<OcclusionSolverPieSnapshot>,
}

impl Default for OcclusionRaySolver {
    fn default() -> Self {
        Self::new(OcclusionSolverConfig::default())
    }
}

impl OcclusionRaySolver {
    /// 以指定配置构造初始无遮挡状态的求解器。
    #[must_use]
    pub fn new(config: OcclusionSolverConfig) -> Self {
        let clean = config.sanitized();
        Self {
            config: clean,
            current_occlusion: 0.0,
            target_occlusion: 0.0,
            current_transmission_gain: clean.transmission_gain_for(0.0),
            current_lpf_cutoff_hz: clean.lpf_cutoff_hz_for(0.0),
            last_hit_count: 0,
            last_grazing_hit_count: 0,
            last_total_penetration_meters: 0.0,
            pie_snapshot: None,
        }
    }

    /// 返回当前清洗后的求解器配置。
    #[must_use]
    pub const fn config(&self) -> OcclusionSolverConfig {
        self.config
    }

    /// 更新求解器配置并同步刷新当前透射增益与低通截止频率。
    pub fn set_config(&mut self, config: OcclusionSolverConfig) {
        self.config = config.sanitized();
        self.current_transmission_gain = self.config.transmission_gain_for(self.current_occlusion);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(self.current_occlusion);
    }

    /// 返回当前平滑后的遮挡系数（`0.0..=1.0`）。
    #[must_use]
    pub const fn current_occlusion(&self) -> f32 {
        self.current_occlusion
    }

    /// 返回当前目标遮挡系数（`0.0..=1.0`）。
    #[must_use]
    pub const fn target_occlusion(&self) -> f32 {
        self.target_occlusion
    }

    /// 返回当前平滑后的透射线性增益。
    #[must_use]
    pub const fn current_transmission_gain(&self) -> f32 {
        self.current_transmission_gain
    }

    /// 返回当前平滑后的低通截止频率（Hz）。
    #[must_use]
    pub const fn current_lpf_cutoff_hz(&self) -> f32 {
        self.current_lpf_cutoff_hz
    }

    /// 返回最近一次射线求解命中的障碍物数量。
    #[must_use]
    pub const fn last_hit_count(&self) -> usize {
        self.last_hit_count
    }

    /// 返回最近一次射线求解切边命中的数量。
    #[must_use]
    pub const fn last_grazing_hit_count(&self) -> usize {
        self.last_grazing_hit_count
    }

    /// 立即对齐当前与目标遮挡系数（无平滑延迟）。
    pub fn snap(&mut self, occlusion: f32) {
        let occ = sanitize_unit(occlusion, 0.0);
        self.current_occlusion = occ;
        self.target_occlusion = occ;
        self.current_transmission_gain = self.config.transmission_gain_for(occ);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(occ);
    }

    /// 重置运行时平滑状态至完全无遮挡。
    pub fn reset_runtime(&mut self) {
        self.current_occlusion = 0.0;
        self.target_occlusion = 0.0;
        self.current_transmission_gain = self.config.transmission_gain_for(0.0);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(0.0);
        self.last_hit_count = 0;
        self.last_grazing_hit_count = 0;
        self.last_total_penetration_meters = 0.0;
    }

    /// 检查求解器是否处于完全无遮挡的洁净运行时状态。
    #[must_use]
    pub fn is_runtime_clean(&self) -> bool {
        self.current_occlusion == 0.0
            && self.target_occlusion == 0.0
            && self.last_hit_count == 0
            && self.last_grazing_hit_count == 0
            && self.last_total_penetration_meters == 0.0
    }

    /// 基于给定有序障碍物列表与收发端位置求解目标遮挡并按确定性 `dt_secs` 平滑推进。
    pub fn step_ray(
        &mut self,
        source: Vec3,
        listener: Vec3,
        obstacles: &[OcclusionObstacle],
        dt_secs: f32,
    ) -> OcclusionEvaluation {
        let raw_eval = evaluate_occlusion_ray(source, listener, obstacles, self.config);
        self.last_hit_count = raw_eval.hit_count;
        self.last_grazing_hit_count = raw_eval.grazing_hit_count;
        self.last_total_penetration_meters = raw_eval.total_penetration_meters;

        let mut smoothed = self.step_target(raw_eval.occlusion, dt_secs);
        smoothed.hit_count = raw_eval.hit_count;
        smoothed.grazing_hit_count = raw_eval.grazing_hit_count;
        smoothed.total_penetration_meters = raw_eval.total_penetration_meters;
        smoothed.sanitized_input = smoothed.sanitized_input || raw_eval.sanitized_input;
        smoothed
    }

    /// 向给定目标遮挡系数按起音/释音时间常数平滑推进一个确定性步长 `dt_secs`。
    pub fn step_target(&mut self, target_occlusion: f32, dt_secs: f32) -> OcclusionEvaluation {
        let target_bad = !target_occlusion.is_finite() || !(0.0..=1.0).contains(&target_occlusion);
        let dt_bad = !dt_secs.is_finite() || dt_secs < 0.0;

        let clean_target = sanitize_unit(target_occlusion, 0.0);
        self.target_occlusion = clean_target;

        if !dt_bad && dt_secs > 0.0 {
            let tau = if clean_target >= self.current_occlusion {
                self.config.attack_time_secs
            } else {
                self.config.release_time_secs
            };
            if tau <= 1e-6 {
                self.current_occlusion = clean_target;
            } else {
                let alpha = (1.0 - (-dt_secs / tau).exp()).clamp(0.0, 1.0);
                let next = self.current_occlusion + (clean_target - self.current_occlusion) * alpha;
                self.current_occlusion = if next.is_finite() {
                    next.clamp(0.0, 1.0)
                } else {
                    clean_target
                };
            }
        }

        self.current_transmission_gain = self.config.transmission_gain_for(self.current_occlusion);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(self.current_occlusion);

        OcclusionEvaluation {
            occlusion: self.current_occlusion,
            transmission_gain: self.current_transmission_gain,
            lpf_cutoff_hz: self.current_lpf_cutoff_hz,
            hit_count: self.last_hit_count,
            grazing_hit_count: self.last_grazing_hit_count,
            total_penetration_meters: self.last_total_penetration_meters,
            sanitized_input: target_bad || dt_bad,
        }
    }

    /// 计算求解器全部确定性状态的 32 字节 `BLAKE3` 哈希。
    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.config.write_to_hasher(&mut hasher);
        hasher.write_f32(self.current_occlusion);
        hasher.write_f32(self.target_occlusion);
        hasher.write_f32(self.current_transmission_gain);
        hasher.write_f32(self.current_lpf_cutoff_hz);
        hasher.write_u64(self.last_hit_count as u64);
        hasher.write_u64(self.last_grazing_hit_count as u64);
        hasher.write_f32(self.last_total_penetration_meters);
        hasher.finalize()
    }
}

impl PieParticipant for OcclusionRaySolver {
    fn participant_name(&self) -> &'static str {
        "audio_occlusion_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(OcclusionSolverPieSnapshot {
            config: self.config,
            current_occlusion: self.current_occlusion,
            target_occlusion: self.target_occlusion,
            current_transmission_gain: self.current_transmission_gain,
            current_lpf_cutoff_hz: self.current_lpf_cutoff_hz,
            last_hit_count: self.last_hit_count,
            last_grazing_hit_count: self.last_grazing_hit_count,
            last_total_penetration_meters: self.last_total_penetration_meters,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.current_occlusion = saved.current_occlusion;
            self.target_occlusion = saved.target_occlusion;
            self.current_transmission_gain = saved.current_transmission_gain;
            self.current_lpf_cutoff_hz = saved.current_lpf_cutoff_hz;
            self.last_hit_count = saved.last_hit_count;
            self.last_grazing_hit_count = saved.last_grazing_hit_count;
            self.last_total_penetration_meters = saved.last_total_penetration_meters;
        } else {
            self.reset_runtime();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_hash_blake3()
    }
}

/// 线段 `origin + t * dir`（`t in [0, 1]`）与清洗后 AABB 的确定性 `f64` 求交。
fn intersect_segment_aabb(
    origin: [f64; 3],
    dir: [f64; 3],
    min: Vec3,
    max: Vec3,
    eps: f64,
) -> Option<(f64, f64)> {
    let bmin = [f64::from(min.x), f64::from(min.y), f64::from(min.z)];
    let bmax = [f64::from(max.x), f64::from(max.y), f64::from(max.z)];

    let mut t_min = 0.0_f64;
    let mut t_max = 1.0_f64;

    for axis in 0..3 {
        let d = dir[axis];
        if d.abs() <= 1e-12 {
            if origin[axis] < bmin[axis] - eps || origin[axis] > bmax[axis] + eps {
                return None;
            }
        } else {
            let inv_d = 1.0 / d;
            let mut t0 = (bmin[axis] - origin[axis]) * inv_d;
            let mut t1 = (bmax[axis] - origin[axis]) * inv_d;
            if t0 > t1 {
                std::mem::swap(&mut t0, &mut t1);
            }
            t_min = t_min.max(t0);
            t_max = t_max.min(t1);
            if t_max < t_min - eps {
                return None;
            }
        }
    }

    if t_max < 0.0 || t_min > 1.0 {
        return None;
    }

    let entry = t_min.clamp(0.0, 1.0);
    let exit = t_max.clamp(0.0, 1.0).max(entry);
    Some((entry, exit))
}

/// 线段 `origin + t * dir`（`t in [0, 1]`）与清洗后球体的确定性 `f64` 求交。
fn intersect_segment_sphere(
    origin: [f64; 3],
    dir: [f64; 3],
    center: Vec3,
    radius: f32,
    eps: f64,
) -> Option<(f64, f64)> {
    let r = f64::from(radius);
    if r <= 0.0 {
        return None;
    }

    let oc = [
        origin[0] - f64::from(center.x),
        origin[1] - f64::from(center.y),
        origin[2] - f64::from(center.z),
    ];
    let a = dir[0] * dir[0] + dir[1] * dir[1] + dir[2] * dir[2];
    if a <= 1e-18 {
        return None;
    }
    let b = 2.0 * (oc[0] * dir[0] + oc[1] * dir[1] + oc[2] * dir[2]);
    let c = oc[0] * oc[0] + oc[1] * oc[1] + oc[2] * oc[2] - r * r;
    let disc = b * b - 4.0 * a * c;

    if disc < 0.0 {
        // 判定射线是否在线段范围内擦过球面容差带。
        let t_closest = (-b / (2.0 * a)).clamp(0.0, 1.0);
        let px = oc[0] + t_closest * dir[0];
        let py = oc[1] + t_closest * dir[1];
        let pz = oc[2] + t_closest * dir[2];
        let dist = (px * px + py * py + pz * pz).sqrt();
        if dist <= r + eps {
            return Some((t_closest, t_closest));
        }
        return None;
    }

    let sqrt_d = disc.sqrt();
    let t0 = (-b - sqrt_d) / (2.0 * a);
    let t1 = (-b + sqrt_d) / (2.0 * a);

    if t1 < 0.0 || t0 > 1.0 {
        return None;
    }

    let entry = t0.clamp(0.0, 1.0);
    let exit = t1.clamp(0.0, 1.0).max(entry);
    Some((entry, exit))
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
