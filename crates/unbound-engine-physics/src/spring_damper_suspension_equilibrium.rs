//! 确定性纯整数悬架弹簧阻尼平衡求解器。
//!
//! 本模块采用纯整数毫米位移、毫牛力与饱和算术，面向载具与机械腿多通道悬架，
//! 在固定步长下求解各通道压缩量、弹簧力、压缩/回弹阻尼力、触底/离地标志与总承重汇总。
//! 严禁浮点运算、非确定性哈希集合与系统时钟依赖，全部状态支持域隔离 BLAKE3 摘要与完整 PIE 快照回滚。

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 悬架弹簧阻尼平衡求解器的 BLAKE3 状态摘要域隔离前缀。
pub const SPRING_DAMPER_SUSPENSION_EQUILIBRIUM_HASH_DOMAIN: &[u8] =
    b"unbound.physics.spring_damper_suspension_equilibrium.v1";

/// 毫秒与毫米固定点缩放刻度（`1_000` ms = 1 s，`1_000` mm = 1 m）。
pub const SUSPENSION_MILLI_SCALE: u32 = 1_000;

/// 万分比固定点缩放刻度（`10_000` 表示 100.00%）。
pub const SUSPENSION_BPS_SCALE: u32 = 10_000;

/// 默认允许注册的最大悬架通道数量。
pub const DEFAULT_MAX_SUSPENSION_CHANNELS: usize = 64;

/// 默认固定仿真步长（毫秒）。
pub const DEFAULT_SUSPENSION_DT_MS: u32 = 16;

/// 默认目标簧上总重量（毫牛，16_000_000 mN = 16_000 N）。
pub const DEFAULT_TARGET_SPRUNG_WEIGHT_MN: u64 = 16_000_000;

/// 默认平衡态判定的净承重误差容忍度（毫牛）。
pub const DEFAULT_EQUILIBRIUM_LOAD_TOLERANCE_MN: u64 = 50_000;

/// 默认平衡态判定的通道压缩速度容忍度（毫米/秒）。
pub const DEFAULT_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S: u32 = 10;

/// 承重比输出上限（万分比，10 倍目标簧上重量）。
const MAX_LOAD_RATIO_BPS: u128 = 100_000;

/// 悬架通道唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct SuspensionChannelId(pub u64);

/// 单个悬架通道的纯整数规格参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionChannelSpec {
    /// 悬架通道唯一标识符。
    pub id: SuspensionChannelId,
    /// 悬架自然自由长度（毫米，必须大于 0）。
    pub rest_length_mm: u32,
    /// 最大允许压缩行程 / 触底行程（毫米，必须大于 0 且不超过 `rest_length_mm`）。
    pub max_compression_mm: u32,
    /// 线性弹簧刚度（毫牛/毫米，必须大于 0）。
    pub spring_stiffness_mn_per_mm: u64,
    /// 压缩阶段阻尼系数（毫牛 / (毫米/秒)）。
    pub compression_damping_mn_per_mm_s: u64,
    /// 回弹阶段阻尼系数（毫牛 / (毫米/秒)）。
    pub rebound_damping_mn_per_mm_s: u64,
    /// 接地时生效的弹簧预紧力（毫牛）。
    pub preload_force_mn: u64,
    /// 触底限位块附加刚度（毫牛/毫米），在超出 `max_compression_mm` 时提供触底缓冲力。
    pub bump_stop_stiffness_mn_per_mm: u64,
    /// 单通道净支撑力上限限幅（毫牛，必须大于 0）。
    pub max_force_mn: u64,
}

/// 悬架平衡求解器全局配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionEquilibriumConfig {
    /// 目标簧上总重量（毫牛，必须大于 0）。
    pub target_sprung_weight_mn: u64,
    /// 默认固定步长（毫秒，必须大于 0）。
    pub default_dt_ms: u32,
    /// 平衡态判定允许的总承重误差上限（毫牛）。
    pub equilibrium_load_tolerance_mn: u64,
    /// 平衡态判定允许的单通道最大绝对压缩速度（毫米/秒）。
    pub equilibrium_velocity_tolerance_mm_s: u32,
    /// 允许注册的最大悬架通道数（必须大于 0）。
    pub max_channels: usize,
}

impl Default for SuspensionEquilibriumConfig {
    fn default() -> Self {
        Self {
            target_sprung_weight_mn: DEFAULT_TARGET_SPRUNG_WEIGHT_MN,
            default_dt_ms: DEFAULT_SUSPENSION_DT_MS,
            equilibrium_load_tolerance_mn: DEFAULT_EQUILIBRIUM_LOAD_TOLERANCE_MN,
            equilibrium_velocity_tolerance_mm_s: DEFAULT_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S,
            max_channels: DEFAULT_MAX_SUSPENSION_CHANNELS,
        }
    }
}

/// 悬架通道接地状态。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuspensionContactState {
    /// 悬架完全伸展且未接触地面（离地）。
    #[default]
    Airborne,
    /// 悬架正常接地并处于有效压缩行程内。
    Grounded,
    /// 悬架达到或超过最大压缩行程（触底限幅）。
    BottomedOut,
}

impl SuspensionContactState {
    #[must_use]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Airborne => 0,
            Self::Grounded => 1,
            Self::BottomedOut => 2,
        }
    }
}

/// 单 tick 悬架平衡求解输入（全整数有序结构）。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionStepInput {
    /// 本 tick 可选自定义固定步长（毫秒）；为 `None` 时采用配置中的 `default_dt_ms`。
    pub dt_ms: Option<u32>,
    /// 各通道当前挂点到地面的探测距离（毫米）；`None` 表示未命中地面（离地）。
    pub ground_distances_mm: BTreeMap<SuspensionChannelId, Option<i64>>,
}

impl SuspensionStepInput {
    /// 创建空的单 tick 输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置自定义步长（毫秒）。
    #[must_use]
    pub fn with_dt_ms(mut self, dt_ms: u32) -> Self {
        self.dt_ms = Some(dt_ms);
        self
    }

    /// 链式写入指定通道的地面探测距离（毫米）。
    #[must_use]
    pub fn with_channel_ground_distance(
        mut self,
        id: SuspensionChannelId,
        ground_distance_mm: Option<i64>,
    ) -> Self {
        self.ground_distances_mm.insert(id, ground_distance_mm);
        self
    }
}

/// 单个悬架通道在当前 tick 的求解输出明细。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionChannelOutput {
    /// 悬架通道唯一标识符。
    pub id: SuspensionChannelId,
    /// 当前接地/触底/离地状态。
    pub contact_state: SuspensionContactState,
    /// 离地标志。
    pub is_airborne: bool,
    /// 触底标志。
    pub is_bottomed_out: bool,
    /// 当前有效压缩量（毫米，`0..=max_compression_mm`）。
    pub compression_mm: u32,
    /// 超出最大压缩行程的触底穿透量（毫米）。
    pub bump_penetration_mm: u32,
    /// 当前压缩速度（毫米/秒；正为压缩，负为回弹）。
    pub compression_velocity_mm_s: i64,
    /// 弹簧力（含预紧力，毫牛）。
    pub spring_force_mn: u64,
    /// 触底限位块附加力（毫牛）。
    pub bump_stop_force_mn: u64,
    /// 阻尼力（毫牛；压缩阻力为正，回弹阻力为负）。
    pub damping_force_mn: i64,
    /// 限幅后的通道最终净支撑力（毫牛，`0..=max_force_mn`）。
    pub net_support_force_mn: u64,
}

/// 单 tick 悬架弹簧阻尼平衡求解汇总报告。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionEquilibriumStepReport {
    /// 当前求解 tick 序号（从 1 开始递增）。
    pub tick: u64,
    /// 本 tick 实际采用的固定步长（毫秒）。
    pub dt_ms: u32,
    /// 所有通道净支撑力总和 / 总承重汇总（毫牛）。
    pub total_support_force_mn: u64,
    /// 所有通道弹簧力总和（毫牛）。
    pub total_spring_force_mn: u64,
    /// 所有通道阻尼力代数和（毫牛）。
    pub total_damping_force_mn: i64,
    /// 总承重相对目标簧上重量的净误差（毫牛，`total_support_force_mn - target_sprung_weight_mn`）。
    pub net_load_error_mn: i64,
    /// 总承重占目标簧上重量的万分比（上限 `100_000`）。
    pub load_ratio_bps: u32,
    /// 当前接地通道数量（包含触底通道）。
    pub grounded_channels: usize,
    /// 当前离地通道数量。
    pub airborne_channels: usize,
    /// 当前触底通道数量。
    pub bottomed_out_channels: usize,
    /// 本 tick 是否处于准静态承重平衡状态。
    pub is_equilibrium: bool,
    /// 按 `SuspensionChannelId` 升序排列的各通道求解输出明细。
    pub channel_outputs: Vec<SuspensionChannelOutput>,
}

/// 悬架弹簧阻尼平衡求解器错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspensionEquilibriumError {
    /// 全局配置参数非法。
    InvalidConfig(&'static str),
    /// 悬架通道规格参数非法。
    InvalidSpec(&'static str),
    /// 单 tick 输入参数非法。
    InvalidStepInput(&'static str),
    /// 引用了尚未注册的悬架通道 ID。
    UnknownChannel(SuspensionChannelId),
    /// 注册通道数量超出配置上限。
    CapacityExceeded {
        /// 允许注册的最大悬架通道数。
        max_channels: usize,
    },
}

impl fmt::Display for SuspensionEquilibriumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "非法的悬架平衡求解器配置: {reason}"),
            Self::InvalidSpec(reason) => write!(f, "非法的悬架通道规格: {reason}"),
            Self::InvalidStepInput(reason) => write!(f, "非法的悬架步进输入: {reason}"),
            Self::UnknownChannel(id) => write!(f, "未找到悬架通道 {}", id.0),
            Self::CapacityExceeded { max_channels } => {
                write!(f, "悬架通道数量超出上限 {max_channels}")
            }
        }
    }
}

impl std::error::Error for SuspensionEquilibriumError {}

/// 单个悬架通道的内部持久状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChannelRuntimeState {
    spec: SuspensionChannelSpec,
    prev_compression_mm: u32,
    prev_bump_penetration_mm: u32,
}

/// PIE 运行前捕获的完整求解器快照。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SuspensionPieSnapshot {
    config: SuspensionEquilibriumConfig,
    channels: BTreeMap<SuspensionChannelId, ChannelRuntimeState>,
    tick: u64,
    last_report: Option<SuspensionEquilibriumStepReport>,
}

/// 确定性纯整数悬架弹簧阻尼平衡求解器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpringDamperSuspensionEquilibrium {
    config: SuspensionEquilibriumConfig,
    channels: BTreeMap<SuspensionChannelId, ChannelRuntimeState>,
    tick: u64,
    last_report: Option<SuspensionEquilibriumStepReport>,
    pie_snapshot: Option<SuspensionPieSnapshot>,
}

impl Default for SpringDamperSuspensionEquilibrium {
    fn default() -> Self {
        Self::new()
    }
}

impl SpringDamperSuspensionEquilibrium {
    /// 使用默认配置创建一个空的悬架弹簧阻尼平衡求解器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: SuspensionEquilibriumConfig::default(),
            channels: BTreeMap::new(),
            tick: 0,
            last_report: None,
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建一个空的悬架弹簧阻尼平衡求解器。
    pub fn with_config(
        config: SuspensionEquilibriumConfig,
    ) -> Result<Self, SuspensionEquilibriumError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            channels: BTreeMap::new(),
            tick: 0,
            last_report: None,
            pie_snapshot: None,
        })
    }

    /// 获取当前求解器配置。
    #[must_use]
    pub fn config(&self) -> &SuspensionEquilibriumConfig {
        &self.config
    }

    /// 注册新悬架通道或更新已有悬架通道规格（更新时保留并限幅其上一帧压缩量）。
    pub fn register_channel(
        &mut self,
        spec: SuspensionChannelSpec,
    ) -> Result<(), SuspensionEquilibriumError> {
        validate_spec(&spec)?;
        if let Some(existing) = self.channels.get_mut(&spec.id) {
            existing.spec = spec;
            existing.prev_compression_mm =
                existing.prev_compression_mm.min(spec.max_compression_mm);
            return Ok(());
        }
        if self.channels.len() >= self.config.max_channels {
            return Err(SuspensionEquilibriumError::CapacityExceeded {
                max_channels: self.config.max_channels,
            });
        }
        self.channels.insert(
            spec.id,
            ChannelRuntimeState {
                spec,
                prev_compression_mm: 0,
                prev_bump_penetration_mm: 0,
            },
        );
        Ok(())
    }

    /// 更新已注册通道的规格参数（若通道不存在返回 [`SuspensionEquilibriumError::UnknownChannel`]）。
    pub fn update_channel_spec(
        &mut self,
        spec: SuspensionChannelSpec,
    ) -> Result<(), SuspensionEquilibriumError> {
        validate_spec(&spec)?;
        let Some(existing) = self.channels.get_mut(&spec.id) else {
            return Err(SuspensionEquilibriumError::UnknownChannel(spec.id));
        };
        existing.spec = spec;
        existing.prev_compression_mm = existing.prev_compression_mm.min(spec.max_compression_mm);
        Ok(())
    }

    /// 预置指定通道的历史压缩量（毫米），用于静态起平衡或加载存档状态。
    pub fn set_channel_compression(
        &mut self,
        id: SuspensionChannelId,
        compression_mm: u32,
    ) -> Result<u32, SuspensionEquilibriumError> {
        let Some(existing) = self.channels.get_mut(&id) else {
            return Err(SuspensionEquilibriumError::UnknownChannel(id));
        };
        let clamped = compression_mm.min(existing.spec.max_compression_mm);
        existing.prev_compression_mm = clamped;
        existing.prev_bump_penetration_mm = 0;
        Ok(clamped)
    }

    /// 移除指定悬架通道并返回其规格（若存在）。
    pub fn remove_channel(&mut self, id: SuspensionChannelId) -> Option<SuspensionChannelSpec> {
        self.channels.remove(&id).map(|entry| entry.spec)
    }

    /// 查询指定通道的规格参数。
    #[must_use]
    pub fn channel_spec(&self, id: SuspensionChannelId) -> Option<&SuspensionChannelSpec> {
        self.channels.get(&id).map(|entry| &entry.spec)
    }

    /// 查询指定通道当前缓存的上一 tick 有效压缩量（毫米）。
    #[must_use]
    pub fn channel_compression_mm(&self, id: SuspensionChannelId) -> Option<u32> {
        self.channels
            .get(&id)
            .map(|entry| entry.prev_compression_mm)
    }

    /// 返回当前已注册的悬架通道数量。
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// 返回当前已推进的固定步长 tick 计数。
    #[must_use]
    pub fn tick(&self) -> u64 {
        self.tick
    }

    /// 返回最近一次 tick 的求解汇总报告。
    #[must_use]
    pub fn last_report(&self) -> Option<&SuspensionEquilibriumStepReport> {
        self.last_report.as_ref()
    }

    /// 纯整数计算单个通道承担指定目标静载荷（毫牛）所需的静态平衡压缩量（毫米）。
    pub fn solve_static_equilibrium_compression_mm(
        &self,
        id: SuspensionChannelId,
        target_load_mn: u64,
    ) -> Result<u32, SuspensionEquilibriumError> {
        let Some(entry) = self.channels.get(&id) else {
            return Err(SuspensionEquilibriumError::UnknownChannel(id));
        };
        let spec = entry.spec;
        let capped_load = target_load_mn.min(spec.max_force_mn);
        if capped_load <= spec.preload_force_mn {
            return Ok(0);
        }
        let delta_force = capped_load.saturating_sub(spec.preload_force_mn);
        let compression = delta_force / spec.spring_stiffness_mn_per_mm;
        Ok(compression.min(u64::from(spec.max_compression_mm)) as u32)
    }

    /// 推进单 tick 纯整数悬架弹簧阻尼平衡求解。
    pub fn step(
        &mut self,
        input: &SuspensionStepInput,
    ) -> Result<SuspensionEquilibriumStepReport, SuspensionEquilibriumError> {
        let dt_ms = input.dt_ms.unwrap_or(self.config.default_dt_ms);
        if dt_ms == 0 {
            return Err(SuspensionEquilibriumError::InvalidStepInput(
                "dt_ms 必须大于 0",
            ));
        }

        self.tick = self.tick.saturating_add(1);

        let mut total_support_u128: u128 = 0;
        let mut total_spring_u128: u128 = 0;
        let mut total_damping_i128: i128 = 0;
        let mut grounded_channels: usize = 0;
        let mut airborne_channels: usize = 0;
        let mut bottomed_out_channels: usize = 0;
        let mut max_abs_velocity_mm_s: u64 = 0;
        let mut channel_outputs = Vec::with_capacity(self.channels.len());

        let milli_scale_i128 = i128::from(SUSPENSION_MILLI_SCALE);
        let dt_ms_i128 = i128::from(dt_ms);

        for (&id, entry) in &mut self.channels {
            let spec = entry.spec;
            let ground_distance_mm = input.ground_distances_mm.get(&id).copied().flatten();
            let rest_i128 = i128::from(spec.rest_length_mm);
            let max_comp_i128 = i128::from(spec.max_compression_mm);

            let (contact_state, is_airborne, is_bottomed_out, compression_mm, bump_penetration_mm) =
                match ground_distance_mm {
                    None => (SuspensionContactState::Airborne, true, false, 0, 0),
                    Some(dist_mm) => {
                        let raw_compression = rest_i128.saturating_sub(i128::from(dist_mm));
                        if raw_compression <= 0 {
                            (SuspensionContactState::Airborne, true, false, 0, 0)
                        } else if raw_compression >= max_comp_i128 {
                            let penetration = raw_compression
                                .saturating_sub(max_comp_i128)
                                .min(i128::from(u32::MAX))
                                as u32;
                            (
                                SuspensionContactState::BottomedOut,
                                false,
                                true,
                                spec.max_compression_mm,
                                penetration,
                            )
                        } else {
                            (
                                SuspensionContactState::Grounded,
                                false,
                                false,
                                raw_compression.min(i128::from(u32::MAX)) as u32,
                                0,
                            )
                        }
                    }
                };

            let prev_total_i128 = i128::from(entry.prev_compression_mm)
                .saturating_add(i128::from(entry.prev_bump_penetration_mm));
            let curr_total_i128 =
                i128::from(compression_mm).saturating_add(i128::from(bump_penetration_mm));
            let delta_mm_i128 = curr_total_i128.saturating_sub(prev_total_i128);
            let velocity_i128 = delta_mm_i128.saturating_mul(milli_scale_i128) / dt_ms_i128;
            let compression_velocity_mm_s = clamp_i128_to_i64(velocity_i128);

            let (spring_force_mn, bump_stop_force_mn, damping_force_mn, net_support_force_mn) =
                if is_airborne {
                    airborne_channels = airborne_channels.saturating_add(1);
                    (0, 0, 0, 0)
                } else {
                    grounded_channels = grounded_channels.saturating_add(1);
                    if is_bottomed_out {
                        bottomed_out_channels = bottomed_out_channels.saturating_add(1);
                    }

                    let spring_u128 = u128::from(spec.preload_force_mn).saturating_add(
                        u128::from(spec.spring_stiffness_mn_per_mm)
                            .saturating_mul(u128::from(compression_mm)),
                    );
                    let spring_force_mn = spring_u128.min(u128::from(u64::MAX)) as u64;

                    let bump_u128 = u128::from(spec.bump_stop_stiffness_mn_per_mm)
                        .saturating_mul(u128::from(bump_penetration_mm));
                    let bump_stop_force_mn = bump_u128.min(u128::from(u64::MAX)) as u64;

                    let damping_coeff = if compression_velocity_mm_s >= 0 {
                        spec.compression_damping_mn_per_mm_s
                    } else {
                        spec.rebound_damping_mn_per_mm_s
                    };
                    let damping_i128 = i128::from(compression_velocity_mm_s)
                        .saturating_mul(i128::from(damping_coeff));
                    let damping_force_mn = clamp_i128_to_i64(damping_i128);

                    let raw_net_i128 = i128::from(spring_force_mn)
                        .saturating_add(i128::from(bump_stop_force_mn))
                        .saturating_add(i128::from(damping_force_mn));
                    let net_support_force_mn =
                        raw_net_i128.clamp(0, i128::from(spec.max_force_mn)) as u64;

                    (
                        spring_force_mn,
                        bump_stop_force_mn,
                        damping_force_mn,
                        net_support_force_mn,
                    )
                };

            entry.prev_compression_mm = compression_mm;
            entry.prev_bump_penetration_mm = bump_penetration_mm;

            max_abs_velocity_mm_s =
                max_abs_velocity_mm_s.max(compression_velocity_mm_s.unsigned_abs());
            total_support_u128 =
                total_support_u128.saturating_add(u128::from(net_support_force_mn));
            total_spring_u128 = total_spring_u128.saturating_add(u128::from(spring_force_mn));
            total_damping_i128 = total_damping_i128.saturating_add(i128::from(damping_force_mn));

            channel_outputs.push(SuspensionChannelOutput {
                id,
                contact_state,
                is_airborne,
                is_bottomed_out,
                compression_mm,
                bump_penetration_mm,
                compression_velocity_mm_s,
                spring_force_mn,
                bump_stop_force_mn,
                damping_force_mn,
                net_support_force_mn,
            });
        }

        let total_support_force_mn = total_support_u128.min(u128::from(u64::MAX)) as u64;
        let total_spring_force_mn = total_spring_u128.min(u128::from(u64::MAX)) as u64;
        let total_damping_force_mn = clamp_i128_to_i64(total_damping_i128);
        let net_load_error_mn = clamp_i128_to_i64(
            i128::from(total_support_force_mn)
                .saturating_sub(i128::from(self.config.target_sprung_weight_mn)),
        );
        let load_ratio_bps = ((u128::from(total_support_force_mn)
            .saturating_mul(u128::from(SUSPENSION_BPS_SCALE)))
            / u128::from(self.config.target_sprung_weight_mn))
        .min(MAX_LOAD_RATIO_BPS) as u32;

        let is_equilibrium = !self.channels.is_empty()
            && grounded_channels > 0
            && net_load_error_mn.unsigned_abs() <= self.config.equilibrium_load_tolerance_mn
            && max_abs_velocity_mm_s <= u64::from(self.config.equilibrium_velocity_tolerance_mm_s);

        let report = SuspensionEquilibriumStepReport {
            tick: self.tick,
            dt_ms,
            total_support_force_mn,
            total_spring_force_mn,
            total_damping_force_mn,
            net_load_error_mn,
            load_ratio_bps,
            grounded_channels,
            airborne_channels,
            bottomed_out_channels,
            is_equilibrium,
            channel_outputs,
        };
        self.last_report = Some(report.clone());
        Ok(report)
    }

    /// 计算与通道注册顺序无关的域隔离 BLAKE3 完整状态摘要。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SPRING_DAMPER_SUSPENSION_EQUILIBRIUM_HASH_DOMAIN);

        hasher.write_u64(self.config.target_sprung_weight_mn);
        hasher.write_u32(self.config.default_dt_ms);
        hasher.write_u64(self.config.equilibrium_load_tolerance_mn);
        hasher.write_u32(self.config.equilibrium_velocity_tolerance_mm_s);
        hasher.write_u64(self.config.max_channels as u64);

        hasher.write_u64(self.tick);

        hasher.write_u64(self.channels.len() as u64);
        for (&id, entry) in &self.channels {
            hasher.write_u64(id.0);
            hasher.write_u32(entry.spec.rest_length_mm);
            hasher.write_u32(entry.spec.max_compression_mm);
            hasher.write_u64(entry.spec.spring_stiffness_mn_per_mm);
            hasher.write_u64(entry.spec.compression_damping_mn_per_mm_s);
            hasher.write_u64(entry.spec.rebound_damping_mn_per_mm_s);
            hasher.write_u64(entry.spec.preload_force_mn);
            hasher.write_u64(entry.spec.bump_stop_stiffness_mn_per_mm);
            hasher.write_u64(entry.spec.max_force_mn);
            hasher.write_u32(entry.prev_compression_mm);
            hasher.write_u32(entry.prev_bump_penetration_mm);
        }

        match &self.last_report {
            None => hasher.write_u32(0),
            Some(report) => {
                hasher.write_u32(1);
                hasher.write_u64(report.tick);
                hasher.write_u32(report.dt_ms);
                hasher.write_u64(report.total_support_force_mn);
                hasher.write_u64(report.total_spring_force_mn);
                hasher.write_i64(report.total_damping_force_mn);
                hasher.write_i64(report.net_load_error_mn);
                hasher.write_u32(report.load_ratio_bps);
                hasher.write_u64(report.grounded_channels as u64);
                hasher.write_u64(report.airborne_channels as u64);
                hasher.write_u64(report.bottomed_out_channels as u64);
                hasher.write_u32(u32::from(report.is_equilibrium));
                hasher.write_u64(report.channel_outputs.len() as u64);
                for out in &report.channel_outputs {
                    hasher.write_u64(out.id.0);
                    hasher.write_u32(out.contact_state.as_u32());
                    hasher.write_u32(u32::from(out.is_airborne));
                    hasher.write_u32(u32::from(out.is_bottomed_out));
                    hasher.write_u32(out.compression_mm);
                    hasher.write_u32(out.bump_penetration_mm);
                    hasher.write_i64(out.compression_velocity_mm_s);
                    hasher.write_u64(out.spring_force_mn);
                    hasher.write_u64(out.bump_stop_force_mn);
                    hasher.write_i64(out.damping_force_mn);
                    hasher.write_u64(out.net_support_force_mn);
                }
            }
        }

        hasher.finalize()
    }

    /// 计算域隔离 BLAKE3 完整状态哈希（与 [`Self::state_digest`] 等价）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    /// 返回十六进制编码的 BLAKE3 状态摘要。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    /// 清空全部通道与运行时求解状态，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.channels.clear();
        self.tick = 0;
        self.last_report = None;
    }
}

impl PieParticipant for SpringDamperSuspensionEquilibrium {
    fn participant_name(&self) -> &'static str {
        "physics.spring_damper_suspension_equilibrium"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SuspensionPieSnapshot {
            config: self.config,
            channels: self.channels.clone(),
            tick: self.tick,
            last_report: self.last_report.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.channels = snapshot.channels;
            self.tick = snapshot.tick;
            self.last_report = snapshot.last_report;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn validate_config(config: &SuspensionEquilibriumConfig) -> Result<(), SuspensionEquilibriumError> {
    if config.target_sprung_weight_mn == 0 {
        return Err(SuspensionEquilibriumError::InvalidConfig(
            "target_sprung_weight_mn 必须大于 0",
        ));
    }
    if config.default_dt_ms == 0 {
        return Err(SuspensionEquilibriumError::InvalidConfig(
            "default_dt_ms 必须大于 0",
        ));
    }
    if config.max_channels == 0 {
        return Err(SuspensionEquilibriumError::InvalidConfig(
            "max_channels 必须大于 0",
        ));
    }
    Ok(())
}

fn validate_spec(spec: &SuspensionChannelSpec) -> Result<(), SuspensionEquilibriumError> {
    if spec.rest_length_mm == 0 {
        return Err(SuspensionEquilibriumError::InvalidSpec(
            "rest_length_mm 必须大于 0",
        ));
    }
    if spec.max_compression_mm == 0 {
        return Err(SuspensionEquilibriumError::InvalidSpec(
            "max_compression_mm 必须大于 0",
        ));
    }
    if spec.max_compression_mm > spec.rest_length_mm {
        return Err(SuspensionEquilibriumError::InvalidSpec(
            "max_compression_mm 不得大于 rest_length_mm",
        ));
    }
    if spec.spring_stiffness_mn_per_mm == 0 {
        return Err(SuspensionEquilibriumError::InvalidSpec(
            "spring_stiffness_mn_per_mm 必须大于 0",
        ));
    }
    if spec.max_force_mn == 0 {
        return Err(SuspensionEquilibriumError::InvalidSpec(
            "max_force_mn 必须大于 0",
        ));
    }
    Ok(())
}

#[must_use]
fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_wheel_spec(id: u64) -> SuspensionChannelSpec {
        SuspensionChannelSpec {
            id: SuspensionChannelId(id),
            rest_length_mm: 500,
            max_compression_mm: 250,
            spring_stiffness_mn_per_mm: 40_000,
            compression_damping_mn_per_mm_s: 2_500,
            rebound_damping_mn_per_mm_s: 3_500,
            preload_force_mn: 0,
            bump_stop_stiffness_mn_per_mm: 120_000,
            max_force_mn: 15_000_000,
        }
    }

    fn make_four_wheel_solver() -> SpringDamperSuspensionEquilibrium {
        let mut solver = SpringDamperSuspensionEquilibrium::new();
        for id in 1..=4 {
            solver
                .register_channel(standard_wheel_spec(id))
                .expect("注册四轮悬架");
        }
        solver
    }

    #[test]
    fn static_equilibrium_matches_target_sprung_weight() {
        let mut solver = make_four_wheel_solver();
        for id in 1..=4 {
            let eq_comp = solver
                .solve_static_equilibrium_compression_mm(SuspensionChannelId(id), 4_000_000)
                .expect("计算静态平衡压缩量");
            assert_eq!(eq_comp, 100);
            solver
                .set_channel_compression(SuspensionChannelId(id), eq_comp)
                .expect("预置静态压缩量");
        }

        let input = SuspensionStepInput::new()
            .with_channel_ground_distance(SuspensionChannelId(1), Some(400))
            .with_channel_ground_distance(SuspensionChannelId(2), Some(400))
            .with_channel_ground_distance(SuspensionChannelId(3), Some(400))
            .with_channel_ground_distance(SuspensionChannelId(4), Some(400));

        let report = solver.step(&input).expect("静平衡步进");
        assert_eq!(report.tick, 1);
        assert_eq!(report.total_support_force_mn, 16_000_000);
        assert_eq!(report.total_spring_force_mn, 16_000_000);
        assert_eq!(report.total_damping_force_mn, 0);
        assert_eq!(report.net_load_error_mn, 0);
        assert_eq!(report.load_ratio_bps, SUSPENSION_BPS_SCALE);
        assert_eq!(report.grounded_channels, 4);
        assert_eq!(report.airborne_channels, 0);
        assert_eq!(report.bottomed_out_channels, 0);
        assert!(report.is_equilibrium);
    }

    #[test]
    fn compression_rebound_bottom_out_and_airborne_flags_work_as_expected() {
        let mut solver = make_four_wheel_solver();
        let input = SuspensionStepInput::new()
            .with_dt_ms(20)
            // 通道 1：正常压缩 100mm -> v = 5000 mm/s
            .with_channel_ground_distance(SuspensionChannelId(1), Some(400))
            // 通道 2：触底穿透 30mm (rest=500, dist=220 => raw=280, max=250, pen=30)
            .with_channel_ground_distance(SuspensionChannelId(2), Some(220))
            // 通道 3：地面距离等于自然长度 => 离地
            .with_channel_ground_distance(SuspensionChannelId(3), Some(500))
            // 通道 4：未命中地面 => 离地
            .with_channel_ground_distance(SuspensionChannelId(4), None);

        let report = solver.step(&input).expect("混合工况步进");
        assert_eq!(report.grounded_channels, 2);
        assert_eq!(report.airborne_channels, 2);
        assert_eq!(report.bottomed_out_channels, 1);
        assert!(!report.is_equilibrium);

        let c1 = report.channel_outputs[0];
        assert_eq!(c1.contact_state, SuspensionContactState::Grounded);
        assert!(!c1.is_airborne && !c1.is_bottomed_out);
        assert_eq!(c1.compression_mm, 100);
        assert_eq!(c1.compression_velocity_mm_s, 5_000);
        assert_eq!(c1.spring_force_mn, 4_000_000);
        assert_eq!(c1.damping_force_mn, 12_500_000);
        // 4_000_000 + 12_500_000 = 16_500_000 限幅至 max_force_mn = 15_000_000
        assert_eq!(c1.net_support_force_mn, 15_000_000);

        let c2 = report.channel_outputs[1];
        assert_eq!(c2.contact_state, SuspensionContactState::BottomedOut);
        assert!(!c2.is_airborne && c2.is_bottomed_out);
        assert_eq!(c2.compression_mm, 250);
        assert_eq!(c2.bump_penetration_mm, 30);
        assert_eq!(c2.bump_stop_force_mn, 3_600_000);

        let c3 = report.channel_outputs[2];
        assert_eq!(c3.contact_state, SuspensionContactState::Airborne);
        assert!(c3.is_airborne && !c3.is_bottomed_out);
        assert_eq!(c3.net_support_force_mn, 0);

        let c4 = report.channel_outputs[3];
        assert_eq!(c4.contact_state, SuspensionContactState::Airborne);
        assert!(c4.is_airborne && !c4.is_bottomed_out);
        assert_eq!(c4.net_support_force_mn, 0);

        // 下一帧通道 1 回弹 20mm（100 -> 80），验证回弹阻尼为负
        let rebound_input = SuspensionStepInput::new()
            .with_dt_ms(20)
            .with_channel_ground_distance(SuspensionChannelId(1), Some(420));
        let rebound = solver.step(&rebound_input).expect("回弹步进");
        let r1 = rebound.channel_outputs[0];
        assert_eq!(r1.compression_mm, 80);
        assert_eq!(r1.compression_velocity_mm_s, -1_000);
        assert_eq!(r1.damping_force_mn, -3_500_000);
        // spring(3_200_000) + damping(-3_500_000) < 0 => 限幅为 0，绝不产生向下拉力
        assert_eq!(r1.net_support_force_mn, 0);
    }

    #[test]
    fn rejects_invalid_config_specs_step_input_and_capacity() {
        let bad_cfg = SuspensionEquilibriumConfig {
            target_sprung_weight_mn: 0,
            ..SuspensionEquilibriumConfig::default()
        };
        assert!(matches!(
            SpringDamperSuspensionEquilibrium::with_config(bad_cfg),
            Err(SuspensionEquilibriumError::InvalidConfig(_))
        ));

        let tiny_cfg = SuspensionEquilibriumConfig {
            max_channels: 1,
            ..SuspensionEquilibriumConfig::default()
        };
        let mut solver =
            SpringDamperSuspensionEquilibrium::with_config(tiny_cfg).expect("合法最小容量配置");

        let bad_spec = SuspensionChannelSpec {
            max_compression_mm: 600,
            ..standard_wheel_spec(1)
        };
        assert!(matches!(
            solver.register_channel(bad_spec),
            Err(SuspensionEquilibriumError::InvalidSpec(_))
        ));

        solver
            .register_channel(standard_wheel_spec(1))
            .expect("注册通道 1");
        assert_eq!(
            solver.register_channel(standard_wheel_spec(2)),
            Err(SuspensionEquilibriumError::CapacityExceeded { max_channels: 1 })
        );
        assert_eq!(
            solver.step(&SuspensionStepInput::new().with_dt_ms(0)),
            Err(SuspensionEquilibriumError::InvalidStepInput(
                "dt_ms 必须大于 0"
            ))
        );
        assert_eq!(
            solver.set_channel_compression(SuspensionChannelId(99), 10),
            Err(SuspensionEquilibriumError::UnknownChannel(
                SuspensionChannelId(99)
            ))
        );
    }

    #[test]
    fn pie_snapshot_restore_and_reset_leave_zero_residue() {
        let mut solver = make_four_wheel_solver();
        let baseline = solver.state_digest();
        assert_eq!(
            solver.participant_name(),
            "physics.spring_damper_suspension_equilibrium"
        );

        solver.capture_pie_snapshot();
        let _ = solver
            .step(
                &SuspensionStepInput::new()
                    .with_channel_ground_distance(SuspensionChannelId(1), Some(300)),
            )
            .expect("PIE 中步进");
        assert_ne!(solver.state_digest(), baseline);
        assert_eq!(solver.tick(), 1);

        solver.restore_pie_snapshot();
        assert_eq!(solver.state_digest(), baseline);
        assert_eq!(solver.tick(), 0);
        assert!(solver.last_report().is_none());

        solver.reset_pie_state();
        assert_eq!(solver.channel_count(), 0);
        assert_eq!(
            solver.state_digest(),
            SpringDamperSuspensionEquilibrium::new().state_digest()
        );
    }
}
