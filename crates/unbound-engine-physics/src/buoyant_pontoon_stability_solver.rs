//! 确定性浮桥/浮体多点浮筒稳定性与倾覆力矩求解器。
//!
//! 本模块采用纯整数与万分比定点数运算，基于多点浮筒局部吃水、破损进水系数与
//! 波浪坡度求解各浮筒净浮力、横摇/纵摇恢复力矩、倾覆预警及稳定状态机。
//! 严禁浮点运算与非确定性哈希集合，所有状态均可通过域隔离 BLAKE3 哈希校验。

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 确定性浮筒稳定性求解器的 BLAKE3 状态哈希域隔离前缀。
pub const BUOYANT_PONTOON_STABILITY_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.buoyant_pontoon_stability_solver.v1";

/// 万分比定点数基准刻度（`10_000` 表示 100.00% 或 1.0 坡度）。
pub const PONTOON_BPS_SCALE: u32 = 10_000;

/// 默认浮体/浮桥总重力（毫牛，40_000 mN = 40 N）。
pub const DEFAULT_HULL_WEIGHT_MN: u64 = 40_000;

/// 默认进入倾斜预警状态的净力矩阈值（毫牛·毫米）。
pub const DEFAULT_LISTING_TORQUE_THRESHOLD_MN_MM: u64 = 15_000_000;

/// 默认进入倾覆状态的净力矩阈值（毫牛·毫米）。
pub const DEFAULT_CAPSIZING_TORQUE_THRESHOLD_MN_MM: u64 = 45_000_000;

/// 默认进入倾斜预警状态的综合倾角阈值（万分比斜率，1_500 = 15%）。
pub const DEFAULT_LISTING_TILT_THRESHOLD_BPS: u32 = 1_500;

/// 默认进入倾覆状态的综合倾角阈值（万分比斜率，4_500 = 45%）。
pub const DEFAULT_CAPSIZING_TILT_THRESHOLD_BPS: u32 = 4_500;

/// 默认连续达到倾覆阈值触发 `Capsizing` 所需的 tick 数。
pub const DEFAULT_CAPSIZING_CONFIRM_TICKS: u32 = 3;

/// 默认触发沉没判定的最低浮重比阈值（万分比，3_500 = 35%）。
pub const DEFAULT_SUNK_BUOYANCY_RATIO_BPS: u32 = 3_500;

/// 默认连续浮力不足触发 `Sunk` 所需的 tick 数。
pub const DEFAULT_SUNK_CONFIRM_TICKS: u32 = 3;

/// 默认每 tick 倾角阻尼万分比（1_500 = 15% 衰减）。
pub const DEFAULT_TILT_DAMPING_BPS: u32 = 1_500;

/// 默认力矩转倾角增量的刚度除数（毫牛·毫米 / bps）。
pub const DEFAULT_TORQUE_TO_TILT_DIVISOR: u64 = 10_000;

/// 默认单个求解器允许注册的最大浮筒数量。
pub const DEFAULT_MAX_PONTOONS: usize = 64;

/// 倾角万分比饱和限幅（防止极端输入导致溢出）。
const MAX_ABS_TILT_BPS: i128 = 100_000;

/// 浮重比输出上限（万分比，10 倍重力）。
const MAX_BUOYANCY_RATIO_BPS: u128 = 100_000;

/// 浮筒节点唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct PontoonId(pub u64);

/// 浮筒相对浮体质心的三维偏移（毫米）。
///
/// - `x_mm`: 横向偏移（右舷为正，横摇力臂）
/// - `y_mm`: 垂向偏移（向上为正）
/// - `z_mm`: 纵向偏移（船首为正，纵摇力臂）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PontoonOffsetMm {
    /// 横向相对质心偏移（毫米）。
    pub x_mm: i32,
    /// 垂向相对质心偏移（毫米）。
    pub y_mm: i32,
    /// 纵向相对质心偏移（毫米）。
    pub z_mm: i32,
}

/// 浮筒节点的纯整数规格描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PontoonSpec {
    /// 浮筒唯一标识符。
    pub id: PontoonId,
    /// 相对浮体质心的偏移（毫米）。
    pub offset_mm: PontoonOffsetMm,
    /// 满浮力吃水深度阈值（毫米，必须大于 0）。
    pub draft_threshold_mm: u32,
    /// 完好满吃水时的最大浮力（毫牛，必须大于 0）。
    pub max_buoyancy_mn: u64,
    /// 破损进水系数（万分比，`0..=10_000`；`0` 为完好，`10_000` 为完全进水）。
    pub flooding_bps: u32,
}

/// 浮体稳定性状态机。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PontoonStabilityState {
    /// 姿态平稳，吃水与恢复力矩处于安全区间。
    #[default]
    Stable,
    /// 出现明显倾斜或力矩失衡，触发倾覆预警。
    Listing,
    /// 超过倾覆临界阈值，进入翻转倾覆状态。
    Capsizing,
    /// 净浮力持续严重不足，浮体沉没。
    Sunk,
}

impl PontoonStabilityState {
    #[must_use]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Stable => 0,
            Self::Listing => 1,
            Self::Capsizing => 2,
            Self::Sunk => 3,
        }
    }
}

/// 浮筒稳定性求解器配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PontoonStabilityConfig {
    /// 浮体总重力（毫牛，必须大于 0）。
    pub hull_weight_mn: u64,
    /// 触发 `Listing` 的净力矩阈值（毫牛·毫米）。
    pub listing_torque_threshold_mn_mm: u64,
    /// 触发 `Capsizing` 的净力矩阈值（毫牛·毫米，必须 >= `listing_torque_threshold_mn_mm`）。
    pub capsizing_torque_threshold_mn_mm: u64,
    /// 触发 `Listing` 的综合倾角阈值（万分比斜率）。
    pub listing_tilt_threshold_bps: u32,
    /// 触发 `Capsizing` 的综合倾角阈值（万分比斜率，必须 >= `listing_tilt_threshold_bps`）。
    pub capsizing_tilt_threshold_bps: u32,
    /// 连续达到倾覆阈值进入 `Capsizing` 所需的 tick 数（必须大于 0）。
    pub capsizing_confirm_ticks: u32,
    /// 触发沉没判定的浮重比下限（万分比，`0..=10_000`）。
    pub sunk_buoyancy_ratio_bps: u32,
    /// 连续浮力不足触发 `Sunk` 所需的 tick 数（必须大于 0）。
    pub sunk_confirm_ticks: u32,
    /// 每 tick 倾角阻尼系数（万分比，`0..=10_000`）。
    pub tilt_damping_bps: u32,
    /// 力矩换算为倾角增量的刚度除数（毫牛·毫米 / bps，必须大于 0）。
    pub torque_to_tilt_divisor: u64,
    /// 最大允许注册的浮筒数量（必须大于 0）。
    pub max_pontoons: usize,
}

impl Default for PontoonStabilityConfig {
    fn default() -> Self {
        Self {
            hull_weight_mn: DEFAULT_HULL_WEIGHT_MN,
            listing_torque_threshold_mn_mm: DEFAULT_LISTING_TORQUE_THRESHOLD_MN_MM,
            capsizing_torque_threshold_mn_mm: DEFAULT_CAPSIZING_TORQUE_THRESHOLD_MN_MM,
            listing_tilt_threshold_bps: DEFAULT_LISTING_TILT_THRESHOLD_BPS,
            capsizing_tilt_threshold_bps: DEFAULT_CAPSIZING_TILT_THRESHOLD_BPS,
            capsizing_confirm_ticks: DEFAULT_CAPSIZING_CONFIRM_TICKS,
            sunk_buoyancy_ratio_bps: DEFAULT_SUNK_BUOYANCY_RATIO_BPS,
            sunk_confirm_ticks: DEFAULT_SUNK_CONFIRM_TICKS,
            tilt_damping_bps: DEFAULT_TILT_DAMPING_BPS,
            torque_to_tilt_divisor: DEFAULT_TORQUE_TO_TILT_DIVISOR,
            max_pontoons: DEFAULT_MAX_PONTOONS,
        }
    }
}

/// 单 tick 水面高度、波浪坡度与浮体高度输入（全定点数/整数）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaterSurfaceInput {
    /// 浮体质心正下方的基准水面高度（毫米）。
    pub water_level_mm: i64,
    /// 横向（X 轴）波浪坡度（万分比定点数，每 10_000 mm 的水面高度变化）。
    pub wave_slope_x_bps: i32,
    /// 纵向（Z 轴）波浪坡度（万分比定点数，每 10_000 mm 的水面高度变化）。
    pub wave_slope_z_bps: i32,
    /// 当前浮体质心的垂向高度（毫米）。
    pub hull_elevation_mm: i64,
}

/// 单个浮筒在当前 tick 的净浮力与力矩解算明细。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PontoonTickForce {
    /// 浮筒唯一标识符。
    pub id: PontoonId,
    /// 该浮筒位置的局部水面高度（毫米）。
    pub local_water_level_mm: i64,
    /// 该浮筒当前浸没深度（毫米）。
    pub submergence_mm: u32,
    /// 扣除破损进水系数后的有效净浮力（毫牛）。
    pub effective_buoyancy_mn: u64,
    /// 该浮筒贡献的横摇力矩（毫牛·毫米）。
    pub roll_torque_mn_mm: i64,
    /// 该浮筒贡献的纵摇力矩（毫牛·毫米）。
    pub pitch_torque_mn_mm: i64,
}

/// 单 tick 浮体稳定性求解报告。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PontoonStabilityStepReport {
    /// 当前求解 tick 序号（从 1 开始递增）。
    pub tick: u64,
    /// 当前稳定状态机结果。
    pub state: PontoonStabilityState,
    /// 倾覆预警标志（非 `Stable` 状态时为 `true`）。
    pub capsize_warning: bool,
    /// 全部浮筒有效净浮力总和（毫牛）。
    pub total_buoyancy_mn: u64,
    /// 垂向净力 `total_buoyancy_mn - hull_weight_mn`（毫牛）。
    pub net_vertical_force_mn: i64,
    /// 横摇净恢复/倾覆力矩（毫牛·毫米）。
    pub roll_restoring_torque_mn_mm: i64,
    /// 纵摇净恢复/倾覆力矩（毫牛·毫米）。
    pub pitch_restoring_torque_mn_mm: i64,
    /// 更新后的横摇倾角（万分比斜率）。
    pub roll_tilt_bps: i32,
    /// 更新后的纵摇倾角（万分比斜率）。
    pub pitch_tilt_bps: i32,
    /// 更新后的综合倾角（万分比斜率，`isqrt(roll^2 + pitch^2)`）。
    pub combined_tilt_bps: u32,
    /// 当前总浮力占浮体重力的万分比（上限 `100_000`）。
    pub buoyancy_ratio_bps: u32,
    /// 按 `PontoonId` 升序排列的各浮筒受力与力矩明细。
    pub pontoon_forces: Vec<PontoonTickForce>,
}

/// 浮筒稳定性求解器错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PontoonSolverError {
    /// 求解器配置参数非法。
    InvalidConfig(&'static str),
    /// 浮筒规格参数非法。
    InvalidSpec(&'static str),
    /// 引用了尚未注册的浮筒 ID。
    UnknownPontoon(PontoonId),
    /// 注册浮筒数量超过配置上限。
    CapacityExceeded {
        /// 允许注册的最大浮筒数量。
        max_pontoons: usize,
    },
}

impl fmt::Display for PontoonSolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "非法的浮筒稳定性配置: {reason}"),
            Self::InvalidSpec(reason) => write!(f, "非法的浮筒节点规格: {reason}"),
            Self::UnknownPontoon(id) => write!(f, "未找到浮筒节点 {}", id.0),
            Self::CapacityExceeded { max_pontoons } => {
                write!(f, "浮筒节点数量超出上限 {max_pontoons}")
            }
        }
    }
}

impl std::error::Error for PontoonSolverError {}

/// PIE 运行前捕获的求解器快照。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PontoonSolverPieSnapshot {
    config: PontoonStabilityConfig,
    pontoons: BTreeMap<PontoonId, PontoonSpec>,
    tick: u64,
    state: PontoonStabilityState,
    roll_tilt_bps: i32,
    pitch_tilt_bps: i32,
    capsize_streak: u32,
    sunk_streak: u32,
    last_report: Option<PontoonStabilityStepReport>,
}

/// 确定性浮桥/浮体多点浮筒稳定性与倾覆力矩求解器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuoyantPontoonStabilitySolver {
    config: PontoonStabilityConfig,
    pontoons: BTreeMap<PontoonId, PontoonSpec>,
    tick: u64,
    state: PontoonStabilityState,
    roll_tilt_bps: i32,
    pitch_tilt_bps: i32,
    capsize_streak: u32,
    sunk_streak: u32,
    last_report: Option<PontoonStabilityStepReport>,
    pie_snapshot: Option<PontoonSolverPieSnapshot>,
}

impl Default for BuoyantPontoonStabilitySolver {
    fn default() -> Self {
        Self::new()
    }
}

impl BuoyantPontoonStabilitySolver {
    /// 使用默认配置创建一个空的浮筒稳定性求解器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: PontoonStabilityConfig::default(),
            pontoons: BTreeMap::new(),
            tick: 0,
            state: PontoonStabilityState::Stable,
            roll_tilt_bps: 0,
            pitch_tilt_bps: 0,
            capsize_streak: 0,
            sunk_streak: 0,
            last_report: None,
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建一个空的浮筒稳定性求解器。
    ///
    /// 若配置参数越界或逻辑倒置，返回 [`PontoonSolverError::InvalidConfig`]。
    pub fn with_config(config: PontoonStabilityConfig) -> Result<Self, PontoonSolverError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            pontoons: BTreeMap::new(),
            tick: 0,
            state: PontoonStabilityState::Stable,
            roll_tilt_bps: 0,
            pitch_tilt_bps: 0,
            capsize_streak: 0,
            sunk_streak: 0,
            last_report: None,
            pie_snapshot: None,
        })
    }

    /// 获取当前求解器配置。
    #[must_use]
    pub fn config(&self) -> &PontoonStabilityConfig {
        &self.config
    }

    /// 注册或更新一个浮筒节点规格。
    ///
    /// 若规格非法返回 [`PontoonSolverError::InvalidSpec`]；
    /// 若新增节点导致超出 `max_pontoons` 上限返回 [`PontoonSolverError::CapacityExceeded`]。
    pub fn register_pontoon(&mut self, spec: PontoonSpec) -> Result<(), PontoonSolverError> {
        validate_spec(&spec)?;
        if !self.pontoons.contains_key(&spec.id) && self.pontoons.len() >= self.config.max_pontoons
        {
            return Err(PontoonSolverError::CapacityExceeded {
                max_pontoons: self.config.max_pontoons,
            });
        }
        self.pontoons.insert(spec.id, spec);
        Ok(())
    }

    /// 移除指定浮筒节点并返回原规格（若存在）。
    pub fn remove_pontoon(&mut self, id: PontoonId) -> Option<PontoonSpec> {
        self.pontoons.remove(&id)
    }

    /// 直接设置指定浮筒的破损进水系数（万分比，`0..=10_000`）。
    pub fn set_pontoon_flooding(
        &mut self,
        id: PontoonId,
        flooding_bps: u32,
    ) -> Result<(), PontoonSolverError> {
        if flooding_bps > PONTOON_BPS_SCALE {
            return Err(PontoonSolverError::InvalidSpec(
                "flooding_bps 必须在 0..=10_000 范围内",
            ));
        }
        let Some(spec) = self.pontoons.get_mut(&id) else {
            return Err(PontoonSolverError::UnknownPontoon(id));
        };
        spec.flooding_bps = flooding_bps;
        Ok(())
    }

    /// 对指定浮筒叠加饱和破损进水增量（上限 `10_000`），返回更新后的进水系数。
    pub fn apply_pontoon_damage(
        &mut self,
        id: PontoonId,
        delta_flooding_bps: u32,
    ) -> Result<u32, PontoonSolverError> {
        let Some(spec) = self.pontoons.get_mut(&id) else {
            return Err(PontoonSolverError::UnknownPontoon(id));
        };
        spec.flooding_bps = spec
            .flooding_bps
            .saturating_add(delta_flooding_bps)
            .min(PONTOON_BPS_SCALE);
        Ok(spec.flooding_bps)
    }

    /// 查询指定浮筒节点规格。
    #[must_use]
    pub fn pontoon(&self, id: PontoonId) -> Option<&PontoonSpec> {
        self.pontoons.get(&id)
    }

    /// 返回当前已注册的浮筒数量。
    #[must_use]
    pub fn pontoon_count(&self) -> usize {
        self.pontoons.len()
    }

    /// 返回当前已推进的 tick 计数。
    #[must_use]
    pub fn tick(&self) -> u64 {
        self.tick
    }

    /// 返回当前稳定状态机状态。
    #[must_use]
    pub fn stability_state(&self) -> PontoonStabilityState {
        self.state
    }

    /// 返回当前横摇倾角（万分比斜率）。
    #[must_use]
    pub fn roll_tilt_bps(&self) -> i32 {
        self.roll_tilt_bps
    }

    /// 返回当前纵摇倾角（万分比斜率）。
    #[must_use]
    pub fn pitch_tilt_bps(&self) -> i32 {
        self.pitch_tilt_bps
    }

    /// 返回最近一次 tick 的求解报告。
    #[must_use]
    pub fn last_report(&self) -> Option<&PontoonStabilityStepReport> {
        self.last_report.as_ref()
    }

    /// 推进单 tick 浮力、横摇/纵摇力矩与稳定性状态机求解。
    pub fn step(&mut self, input: WaterSurfaceInput) -> PontoonStabilityStepReport {
        self.tick = self.tick.saturating_add(1);

        let scale_i128 = i128::from(PONTOON_BPS_SCALE);
        let scale_u128 = u128::from(PONTOON_BPS_SCALE);

        let mut total_buoyancy_u128: u128 = 0;
        let mut roll_torque_i128: i128 = 0;
        let mut pitch_torque_i128: i128 = 0;
        let mut pontoon_forces = Vec::with_capacity(self.pontoons.len());

        for (&id, spec) in &self.pontoons {
            let x_i128 = i128::from(spec.offset_mm.x_mm);
            let y_i128 = i128::from(spec.offset_mm.y_mm);
            let z_i128 = i128::from(spec.offset_mm.z_mm);

            let wave_dx = (x_i128.saturating_mul(i128::from(input.wave_slope_x_bps))) / scale_i128;
            let wave_dz = (z_i128.saturating_mul(i128::from(input.wave_slope_z_bps))) / scale_i128;
            let local_water_i128 = i128::from(input.water_level_mm)
                .saturating_add(wave_dx)
                .saturating_add(wave_dz);
            let local_water_level_mm = clamp_i128_to_i64(local_water_i128);

            let tilt_dy_x = (x_i128.saturating_mul(i128::from(self.roll_tilt_bps))) / scale_i128;
            let tilt_dy_z = (z_i128.saturating_mul(i128::from(self.pitch_tilt_bps))) / scale_i128;
            let pontoon_elevation_i128 = i128::from(input.hull_elevation_mm)
                .saturating_add(y_i128)
                .saturating_add(tilt_dy_x)
                .saturating_add(tilt_dy_z);

            let raw_submergence = local_water_i128.saturating_sub(pontoon_elevation_i128);
            let submergence_mm = if raw_submergence <= 0 {
                0
            } else {
                raw_submergence.min(i128::from(u32::MAX)) as u32
            };

            let clamped_draft = submergence_mm.min(spec.draft_threshold_mm);
            let intact_buoyancy_u128 = (u128::from(spec.max_buoyancy_mn)
                .saturating_mul(u128::from(clamped_draft)))
                / u128::from(spec.draft_threshold_mm);
            let integrity_bps =
                PONTOON_BPS_SCALE.saturating_sub(spec.flooding_bps.min(PONTOON_BPS_SCALE));
            let effective_buoyancy_u128 =
                (intact_buoyancy_u128.saturating_mul(u128::from(integrity_bps))) / scale_u128;
            let effective_buoyancy_mn = effective_buoyancy_u128.min(u128::from(u64::MAX)) as u64;

            let p_roll_i128 = x_i128.saturating_mul(i128::from(effective_buoyancy_mn));
            let p_pitch_i128 = z_i128.saturating_mul(i128::from(effective_buoyancy_mn));
            let roll_torque_mn_mm = clamp_i128_to_i64(p_roll_i128);
            let pitch_torque_mn_mm = clamp_i128_to_i64(p_pitch_i128);

            total_buoyancy_u128 =
                total_buoyancy_u128.saturating_add(u128::from(effective_buoyancy_mn));
            roll_torque_i128 = roll_torque_i128.saturating_add(p_roll_i128);
            pitch_torque_i128 = pitch_torque_i128.saturating_add(p_pitch_i128);

            pontoon_forces.push(PontoonTickForce {
                id,
                local_water_level_mm,
                submergence_mm,
                effective_buoyancy_mn,
                roll_torque_mn_mm,
                pitch_torque_mn_mm,
            });
        }

        let total_buoyancy_mn = total_buoyancy_u128.min(u128::from(u64::MAX)) as u64;
        let net_vertical_force_mn = clamp_i128_to_i64(
            i128::from(total_buoyancy_mn).saturating_sub(i128::from(self.config.hull_weight_mn)),
        );
        let roll_restoring_torque_mn_mm = clamp_i128_to_i64(roll_torque_i128);
        let pitch_restoring_torque_mn_mm = clamp_i128_to_i64(pitch_torque_i128);

        let retain_bps = i128::from(
            PONTOON_BPS_SCALE.saturating_sub(self.config.tilt_damping_bps.min(PONTOON_BPS_SCALE)),
        );
        let divisor_i128 = i128::from(self.config.torque_to_tilt_divisor);

        let next_roll = ((i128::from(self.roll_tilt_bps).saturating_mul(retain_bps)) / scale_i128)
            .saturating_add(i128::from(roll_restoring_torque_mn_mm) / divisor_i128)
            .clamp(-MAX_ABS_TILT_BPS, MAX_ABS_TILT_BPS);
        let next_pitch = ((i128::from(self.pitch_tilt_bps).saturating_mul(retain_bps))
            / scale_i128)
            .saturating_add(i128::from(pitch_restoring_torque_mn_mm) / divisor_i128)
            .clamp(-MAX_ABS_TILT_BPS, MAX_ABS_TILT_BPS);

        self.roll_tilt_bps = next_roll as i32;
        self.pitch_tilt_bps = next_pitch as i32;

        let roll_abs_u128 = u128::from(self.roll_tilt_bps.unsigned_abs());
        let pitch_abs_u128 = u128::from(self.pitch_tilt_bps.unsigned_abs());
        let combined_tilt_u128 = isqrt_u128(
            roll_abs_u128
                .saturating_mul(roll_abs_u128)
                .saturating_add(pitch_abs_u128.saturating_mul(pitch_abs_u128)),
        );
        let combined_tilt_bps = combined_tilt_u128.min(u128::from(u32::MAX)) as u32;

        let buoyancy_ratio_u128 = (u128::from(total_buoyancy_mn).saturating_mul(scale_u128))
            / u128::from(self.config.hull_weight_mn);
        let buoyancy_ratio_bps = buoyancy_ratio_u128.min(MAX_BUOYANCY_RATIO_BPS) as u32;

        let max_torque_abs = roll_restoring_torque_mn_mm
            .unsigned_abs()
            .max(pitch_restoring_torque_mn_mm.unsigned_abs());

        let is_sinking =
            self.pontoons.is_empty() || buoyancy_ratio_bps < self.config.sunk_buoyancy_ratio_bps;
        if is_sinking {
            self.sunk_streak = self.sunk_streak.saturating_add(1);
        } else {
            self.sunk_streak = 0;
        }

        let is_capsize_exceeded = combined_tilt_bps >= self.config.capsizing_tilt_threshold_bps
            || max_torque_abs >= self.config.capsizing_torque_threshold_mn_mm;
        if is_capsize_exceeded {
            self.capsize_streak = self.capsize_streak.saturating_add(1);
        } else {
            self.capsize_streak = 0;
        }

        let is_listing_exceeded = combined_tilt_bps >= self.config.listing_tilt_threshold_bps
            || max_torque_abs >= self.config.listing_torque_threshold_mn_mm;

        if self.state == PontoonStabilityState::Sunk
            || self.sunk_streak >= self.config.sunk_confirm_ticks
        {
            self.state = PontoonStabilityState::Sunk;
        } else if self.capsize_streak >= self.config.capsizing_confirm_ticks {
            self.state = PontoonStabilityState::Capsizing;
        } else if is_listing_exceeded {
            self.state = PontoonStabilityState::Listing;
        } else {
            self.state = PontoonStabilityState::Stable;
        }

        let report = PontoonStabilityStepReport {
            tick: self.tick,
            state: self.state,
            capsize_warning: self.state != PontoonStabilityState::Stable,
            total_buoyancy_mn,
            net_vertical_force_mn,
            roll_restoring_torque_mn_mm,
            pitch_restoring_torque_mn_mm,
            roll_tilt_bps: self.roll_tilt_bps,
            pitch_tilt_bps: self.pitch_tilt_bps,
            combined_tilt_bps,
            buoyancy_ratio_bps,
            pontoon_forces,
        };
        self.last_report = Some(report.clone());
        report
    }

    /// 计算与浮筒插入顺序无关的域隔离 BLAKE3 完整状态哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(BUOYANT_PONTOON_STABILITY_SOLVER_HASH_DOMAIN);

        hasher.write_u64(self.config.hull_weight_mn);
        hasher.write_u64(self.config.listing_torque_threshold_mn_mm);
        hasher.write_u64(self.config.capsizing_torque_threshold_mn_mm);
        hasher.write_u32(self.config.listing_tilt_threshold_bps);
        hasher.write_u32(self.config.capsizing_tilt_threshold_bps);
        hasher.write_u32(self.config.capsizing_confirm_ticks);
        hasher.write_u32(self.config.sunk_buoyancy_ratio_bps);
        hasher.write_u32(self.config.sunk_confirm_ticks);
        hasher.write_u32(self.config.tilt_damping_bps);
        hasher.write_u64(self.config.torque_to_tilt_divisor);
        hasher.write_u64(self.config.max_pontoons as u64);

        hasher.write_u64(self.tick);
        hasher.write_u32(self.state.as_u32());
        hasher.write_i64(i64::from(self.roll_tilt_bps));
        hasher.write_i64(i64::from(self.pitch_tilt_bps));
        hasher.write_u32(self.capsize_streak);
        hasher.write_u32(self.sunk_streak);

        hasher.write_u64(self.pontoons.len() as u64);
        for (&id, spec) in &self.pontoons {
            hasher.write_u64(id.0);
            hasher.write_i64(i64::from(spec.offset_mm.x_mm));
            hasher.write_i64(i64::from(spec.offset_mm.y_mm));
            hasher.write_i64(i64::from(spec.offset_mm.z_mm));
            hasher.write_u32(spec.draft_threshold_mm);
            hasher.write_u64(spec.max_buoyancy_mn);
            hasher.write_u32(spec.flooding_bps);
        }

        match &self.last_report {
            None => hasher.write_u32(0),
            Some(report) => {
                hasher.write_u32(1);
                hasher.write_u64(report.tick);
                hasher.write_u32(report.state.as_u32());
                hasher.write_u32(u32::from(report.capsize_warning));
                hasher.write_u64(report.total_buoyancy_mn);
                hasher.write_i64(report.net_vertical_force_mn);
                hasher.write_i64(report.roll_restoring_torque_mn_mm);
                hasher.write_i64(report.pitch_restoring_torque_mn_mm);
                hasher.write_i64(i64::from(report.roll_tilt_bps));
                hasher.write_i64(i64::from(report.pitch_tilt_bps));
                hasher.write_u32(report.combined_tilt_bps);
                hasher.write_u32(report.buoyancy_ratio_bps);
                hasher.write_u64(report.pontoon_forces.len() as u64);
                for force in &report.pontoon_forces {
                    hasher.write_u64(force.id.0);
                    hasher.write_i64(force.local_water_level_mm);
                    hasher.write_u32(force.submergence_mm);
                    hasher.write_u64(force.effective_buoyancy_mn);
                    hasher.write_i64(force.roll_torque_mn_mm);
                    hasher.write_i64(force.pitch_torque_mn_mm);
                }
            }
        }

        hasher.finalize()
    }

    /// 返回十六进制编码的 BLAKE3 状态哈希。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// 清空全部浮筒节点与运行时求解状态，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.pontoons.clear();
        self.tick = 0;
        self.state = PontoonStabilityState::Stable;
        self.roll_tilt_bps = 0;
        self.pitch_tilt_bps = 0;
        self.capsize_streak = 0;
        self.sunk_streak = 0;
        self.last_report = None;
    }
}

impl PieParticipant for BuoyantPontoonStabilitySolver {
    fn participant_name(&self) -> &'static str {
        "physics.buoyant_pontoon_stability_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PontoonSolverPieSnapshot {
            config: self.config,
            pontoons: self.pontoons.clone(),
            tick: self.tick,
            state: self.state,
            roll_tilt_bps: self.roll_tilt_bps,
            pitch_tilt_bps: self.pitch_tilt_bps,
            capsize_streak: self.capsize_streak,
            sunk_streak: self.sunk_streak,
            last_report: self.last_report.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.pontoons = snapshot.pontoons;
            self.tick = snapshot.tick;
            self.state = snapshot.state;
            self.roll_tilt_bps = snapshot.roll_tilt_bps;
            self.pitch_tilt_bps = snapshot.pitch_tilt_bps;
            self.capsize_streak = snapshot.capsize_streak;
            self.sunk_streak = snapshot.sunk_streak;
            self.last_report = snapshot.last_report;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &PontoonStabilityConfig) -> Result<(), PontoonSolverError> {
    if config.hull_weight_mn == 0 {
        return Err(PontoonSolverError::InvalidConfig(
            "hull_weight_mn 必须大于 0",
        ));
    }
    if config.capsizing_torque_threshold_mn_mm < config.listing_torque_threshold_mn_mm {
        return Err(PontoonSolverError::InvalidConfig(
            "capsizing_torque_threshold_mn_mm 不得小于 listing_torque_threshold_mn_mm",
        ));
    }
    if config.capsizing_tilt_threshold_bps < config.listing_tilt_threshold_bps {
        return Err(PontoonSolverError::InvalidConfig(
            "capsizing_tilt_threshold_bps 不得小于 listing_tilt_threshold_bps",
        ));
    }
    if config.capsizing_confirm_ticks == 0 {
        return Err(PontoonSolverError::InvalidConfig(
            "capsizing_confirm_ticks 必须大于 0",
        ));
    }
    if config.sunk_buoyancy_ratio_bps > PONTOON_BPS_SCALE {
        return Err(PontoonSolverError::InvalidConfig(
            "sunk_buoyancy_ratio_bps 必须在 0..=10_000 范围内",
        ));
    }
    if config.sunk_confirm_ticks == 0 {
        return Err(PontoonSolverError::InvalidConfig(
            "sunk_confirm_ticks 必须大于 0",
        ));
    }
    if config.tilt_damping_bps > PONTOON_BPS_SCALE {
        return Err(PontoonSolverError::InvalidConfig(
            "tilt_damping_bps 必须在 0..=10_000 范围内",
        ));
    }
    if config.torque_to_tilt_divisor == 0 {
        return Err(PontoonSolverError::InvalidConfig(
            "torque_to_tilt_divisor 必须大于 0",
        ));
    }
    if config.max_pontoons == 0 {
        return Err(PontoonSolverError::InvalidConfig("max_pontoons 必须大于 0"));
    }
    Ok(())
}

fn validate_spec(spec: &PontoonSpec) -> Result<(), PontoonSolverError> {
    if spec.draft_threshold_mm == 0 {
        return Err(PontoonSolverError::InvalidSpec(
            "draft_threshold_mm 必须大于 0",
        ));
    }
    if spec.max_buoyancy_mn == 0 {
        return Err(PontoonSolverError::InvalidSpec(
            "max_buoyancy_mn 必须大于 0",
        ));
    }
    if spec.flooding_bps > PONTOON_BPS_SCALE {
        return Err(PontoonSolverError::InvalidSpec(
            "flooding_bps 必须在 0..=10_000 范围内",
        ));
    }
    Ok(())
}

#[must_use]
fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[must_use]
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_quad_pontoon_solver() -> BuoyantPontoonStabilitySolver {
        let mut solver = BuoyantPontoonStabilitySolver::new();
        let specs = [
            PontoonSpec {
                id: PontoonId(1),
                offset_mm: PontoonOffsetMm {
                    x_mm: -2_000,
                    y_mm: -500,
                    z_mm: 2_000,
                },
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 20_000,
                flooding_bps: 0,
            },
            PontoonSpec {
                id: PontoonId(2),
                offset_mm: PontoonOffsetMm {
                    x_mm: 2_000,
                    y_mm: -500,
                    z_mm: 2_000,
                },
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 20_000,
                flooding_bps: 0,
            },
            PontoonSpec {
                id: PontoonId(3),
                offset_mm: PontoonOffsetMm {
                    x_mm: -2_000,
                    y_mm: -500,
                    z_mm: -2_000,
                },
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 20_000,
                flooding_bps: 0,
            },
            PontoonSpec {
                id: PontoonId(4),
                offset_mm: PontoonOffsetMm {
                    x_mm: 2_000,
                    y_mm: -500,
                    z_mm: -2_000,
                },
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 20_000,
                flooding_bps: 0,
            },
        ];
        for spec in specs {
            solver.register_pontoon(spec).expect("注册四角浮筒");
        }
        solver
    }

    #[test]
    fn symmetric_draft_equilibrium_remains_stable_with_zero_torque() {
        let mut solver = make_quad_pontoon_solver();
        let report = solver.step(WaterSurfaceInput {
            water_level_mm: 0,
            wave_slope_x_bps: 0,
            wave_slope_z_bps: 0,
            hull_elevation_mm: 0,
        });

        assert_eq!(report.tick, 1);
        assert_eq!(report.state, PontoonStabilityState::Stable);
        assert!(!report.capsize_warning);
        // 4 个浮筒各吃水 500 mm（满载 1000 mm 的 50%），各提供 10_000 mN，总浮力 40_000 mN 恰好平衡重力
        assert_eq!(report.total_buoyancy_mn, 40_000);
        assert_eq!(report.net_vertical_force_mn, 0);
        assert_eq!(report.roll_restoring_torque_mn_mm, 0);
        assert_eq!(report.pitch_restoring_torque_mn_mm, 0);
        assert_eq!(report.roll_tilt_bps, 0);
        assert_eq!(report.pitch_tilt_bps, 0);
        assert_eq!(report.buoyancy_ratio_bps, 10_000);
    }

    #[test]
    fn asymmetric_flooding_causes_listing_and_warning() {
        let mut solver = make_quad_pontoon_solver();
        // 右舷两个浮筒（id=2, 4）发生 50% 破损进水
        solver
            .set_pontoon_flooding(PontoonId(2), 5_000)
            .expect("设置右前浮筒进水");
        solver
            .set_pontoon_flooding(PontoonId(4), 5_000)
            .expect("设置右后浮筒进水");

        let report = solver.step(WaterSurfaceInput {
            water_level_mm: 0,
            wave_slope_x_bps: 0,
            wave_slope_z_bps: 0,
            hull_elevation_mm: 0,
        });

        // 左舷合计 20_000 mN，右舷合计 10_000 mN，产生负横摇力矩（右舷下沉）
        assert_eq!(report.total_buoyancy_mn, 30_000);
        assert_eq!(report.roll_restoring_torque_mn_mm, -20_000_000);
        assert_eq!(report.pitch_restoring_torque_mn_mm, 0);
        assert!(report.roll_tilt_bps < 0);
        assert_eq!(report.state, PontoonStabilityState::Listing);
        assert!(report.capsize_warning);
    }

    #[test]
    fn severe_damage_and_wave_slope_flips_state_to_capsizing_then_sunk() {
        let mut solver = make_quad_pontoon_solver();
        // 右舷浮筒全部彻底进水，同时叠加反向波浪坡度迫使横倾超过倾覆阈值
        solver
            .apply_pontoon_damage(PontoonId(2), 10_000)
            .expect("右前完全进水");
        solver
            .apply_pontoon_damage(PontoonId(4), 10_000)
            .expect("右后完全进水");

        let wave_input = WaterSurfaceInput {
            water_level_mm: 200,
            wave_slope_x_bps: -2_000,
            wave_slope_z_bps: 0,
            hull_elevation_mm: 0,
        };

        let mut last = PontoonStabilityStepReport::default();
        for _ in 0..DEFAULT_CAPSIZING_CONFIRM_TICKS {
            last = solver.step(wave_input);
        }
        assert_eq!(last.state, PontoonStabilityState::Capsizing);
        assert!(last.capsize_warning);

        // 左舷也严重破损进水，总浮力跌破沉没浮重比阈值并持续确认 tick，进入 Sunk
        solver
            .apply_pontoon_damage(PontoonId(1), 9_000)
            .expect("左前重创");
        solver
            .apply_pontoon_damage(PontoonId(3), 9_000)
            .expect("左后重创");

        for _ in 0..DEFAULT_SUNK_CONFIRM_TICKS {
            last = solver.step(wave_input);
        }
        assert_eq!(last.state, PontoonStabilityState::Sunk);
        assert!(last.capsize_warning);
        assert!(last.buoyancy_ratio_bps < DEFAULT_SUNK_BUOYANCY_RATIO_BPS);
    }

    #[test]
    fn deterministic_replay_produces_identical_state_hashes_regardless_of_insert_order() {
        let specs = [
            PontoonSpec {
                id: PontoonId(10),
                offset_mm: PontoonOffsetMm {
                    x_mm: -1_800,
                    y_mm: -400,
                    z_mm: 1_500,
                },
                draft_threshold_mm: 900,
                max_buoyancy_mn: 18_000,
                flooding_bps: 500,
            },
            PontoonSpec {
                id: PontoonId(20),
                offset_mm: PontoonOffsetMm {
                    x_mm: 1_800,
                    y_mm: -400,
                    z_mm: 1_500,
                },
                draft_threshold_mm: 900,
                max_buoyancy_mn: 18_000,
                flooding_bps: 2_500,
            },
            PontoonSpec {
                id: PontoonId(30),
                offset_mm: PontoonOffsetMm {
                    x_mm: 0,
                    y_mm: -450,
                    z_mm: -2_000,
                },
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 24_000,
                flooding_bps: 0,
            },
        ];

        let mut forward = BuoyantPontoonStabilitySolver::new();
        for spec in specs {
            forward.register_pontoon(spec).expect("正序注册");
        }

        let mut reversed = BuoyantPontoonStabilitySolver::new();
        for spec in specs.into_iter().rev() {
            reversed.register_pontoon(spec).expect("逆序注册");
        }

        assert_eq!(forward.state_hash(), reversed.state_hash());

        let inputs = [
            WaterSurfaceInput {
                water_level_mm: 100,
                wave_slope_x_bps: 300,
                wave_slope_z_bps: -200,
                hull_elevation_mm: 0,
            },
            WaterSurfaceInput {
                water_level_mm: 150,
                wave_slope_x_bps: -450,
                wave_slope_z_bps: 350,
                hull_elevation_mm: 20,
            },
            WaterSurfaceInput {
                water_level_mm: 80,
                wave_slope_x_bps: 100,
                wave_slope_z_bps: 100,
                hull_elevation_mm: -10,
            },
        ];

        for input in inputs {
            let r1 = forward.step(input);
            let r2 = reversed.step(input);
            assert_eq!(r1, r2);
            assert_eq!(forward.state_hash(), reversed.state_hash());
            assert_eq!(forward.state_hash_hex(), reversed.state_hash_hex());
        }
    }

    #[test]
    fn pie_snapshot_restore_and_reset_leave_zero_residue() {
        let mut solver = make_quad_pontoon_solver();
        let baseline_hash = solver.state_hash();
        assert_eq!(
            solver.participant_name(),
            "physics.buoyant_pontoon_stability_solver"
        );

        solver.capture_pie_snapshot();
        solver
            .apply_pontoon_damage(PontoonId(2), 8_000)
            .expect("PIE 中损坏浮筒");
        let _ = solver.step(WaterSurfaceInput {
            water_level_mm: 100,
            wave_slope_x_bps: -500,
            wave_slope_z_bps: 200,
            hull_elevation_mm: 0,
        });
        assert_ne!(solver.state_hash(), baseline_hash);
        assert_eq!(solver.tick(), 1);

        solver.restore_pie_snapshot();
        assert_eq!(solver.state_hash(), baseline_hash);
        assert_eq!(solver.tick(), 0);
        assert_eq!(solver.stability_state(), PontoonStabilityState::Stable);
        assert_eq!(
            solver.pontoon(PontoonId(2)).map(|s| s.flooding_bps),
            Some(0)
        );

        solver.reset_pie_state();
        assert_eq!(solver.pontoon_count(), 0);
        assert_eq!(solver.tick(), 0);
        assert_eq!(
            solver.state_hash(),
            BuoyantPontoonStabilitySolver::new().state_hash()
        );
    }

    #[test]
    fn rejects_invalid_config_specs_and_capacity_overflow() {
        let bad_cfg = PontoonStabilityConfig {
            hull_weight_mn: 0,
            ..PontoonStabilityConfig::default()
        };
        assert!(matches!(
            BuoyantPontoonStabilitySolver::with_config(bad_cfg),
            Err(PontoonSolverError::InvalidConfig(_))
        ));

        let tiny_cfg = PontoonStabilityConfig {
            max_pontoons: 1,
            ..PontoonStabilityConfig::default()
        };
        let mut solver =
            BuoyantPontoonStabilitySolver::with_config(tiny_cfg).expect("合法最小容量配置");

        assert!(matches!(
            solver.register_pontoon(PontoonSpec {
                id: PontoonId(1),
                offset_mm: PontoonOffsetMm::default(),
                draft_threshold_mm: 0,
                max_buoyancy_mn: 10_000,
                flooding_bps: 0,
            }),
            Err(PontoonSolverError::InvalidSpec(_))
        ));

        solver
            .register_pontoon(PontoonSpec {
                id: PontoonId(1),
                offset_mm: PontoonOffsetMm::default(),
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 10_000,
                flooding_bps: 0,
            })
            .expect("注册首个浮筒");

        assert_eq!(
            solver.register_pontoon(PontoonSpec {
                id: PontoonId(2),
                offset_mm: PontoonOffsetMm::default(),
                draft_threshold_mm: 1_000,
                max_buoyancy_mn: 10_000,
                flooding_bps: 0,
            }),
            Err(PontoonSolverError::CapacityExceeded { max_pontoons: 1 })
        );
        assert_eq!(
            solver.set_pontoon_flooding(PontoonId(99), 1_000),
            Err(PontoonSolverError::UnknownPontoon(PontoonId(99)))
        );
    }
}
