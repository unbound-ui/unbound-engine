//! 确定性纯整数绳索滑轮张力求解器。
//!
//! 本模块采用纯整数毫米、克、毫牛与万分比（bps）定点数算术，面向多节点滑轮悬吊、
//! 配重平衡、摩擦阻尼损耗与限载断裂触发等物理子系统场景。
//! 严禁浮点运算、非确定性哈希集合与系统时钟依赖，全部状态均以 `BTreeMap` 有序维护，
//! 并支持域隔离 BLAKE3 状态摘要与完整 PIE 快照回滚。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 绳索滑轮张力求解器的 BLAKE3 状态摘要域隔离前缀。
pub const ROPE_PULLEY_TENSION_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.rope_pulley_tension_solver.v1";

/// 毫秒/毫米/克/毫牛千分固定点刻度（`1_000` ms = 1 s，`1_000` mm = 1 m）。
pub const ROPE_PULLEY_MILLI_SCALE: u32 = 1_000;

/// 万分比固定点刻度（`10_000` bps = 100.00%）。
pub const ROPE_PULLEY_BPS_SCALE: u32 = 10_000;

/// 默认重力加速度（毫米/秒²，`9_800` = 9.8 m/s²）。
pub const DEFAULT_PULLEY_GRAVITY_MM_S2: u32 = 9_800;

/// 默认固定仿真步长（毫秒）。
pub const DEFAULT_PULLEY_DT_MS: u32 = 16;

/// 默认允许注册的最大绳索滑轮系统数量。
pub const DEFAULT_MAX_ROPE_SYSTEMS: usize = 64;

/// 默认单个绳索系统允许串联的最大滑轮节点数量。
pub const DEFAULT_MAX_PULLEYS_PER_SYSTEM: usize = 16;

/// 默认平衡态判定的加速度容忍阈值（毫米/秒²）。
pub const DEFAULT_PULLEY_EQUILIBRIUM_ACCEL_TOLERANCE_MM_S2: u32 = 5;

/// 默认平衡态判定的速度容忍阈值（毫米/秒）。
pub const DEFAULT_PULLEY_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S: u32 = 5;

/// 默认事件日志最大保留条数。
pub const DEFAULT_ROPE_PULLEY_MAX_EVENT_LOG_LEN: usize = 256;

/// 触发张力预警事件的负载比例阈值（万分比，`8_000` = 80.00%）。
pub const TENSION_WARNING_RATIO_BPS: u32 = 8_000;

/// 有效机械增益上限，防止级联倍率溢出。
const MAX_EFFECTIVE_MECHANICAL_ADVANTAGE: u32 = 64;

/// 绳索滑轮系统唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct RopeSystemId(pub u64);

/// 滑轮节点唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct PulleyNodeId(pub u64);

/// 绳索滑轮张力求解器全局配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopePulleyConfig {
    /// 重力加速度（毫米/秒²，必须大于 0）。
    pub gravity_mm_s2: u32,
    /// 默认固定步长（毫秒，必须大于 0）。
    pub default_dt_ms: u32,
    /// 允许注册的最大绳索系统数量（必须大于 0）。
    pub max_systems: usize,
    /// 单个系统允许包含的最大滑轮节点数（必须大于 0）。
    pub max_pulleys_per_system: usize,
    /// 平衡态判定允许的最大绝对加速度（毫米/秒²）。
    pub equilibrium_accel_tolerance_mm_s2: u32,
    /// 平衡态判定允许的最大绝对速度（毫米/秒）。
    pub equilibrium_velocity_tolerance_mm_s: u32,
    /// 事件日志最大保留条数（0 表示不缓存历史事件，仅通过步进报告返回）。
    pub max_event_log_len: usize,
}

impl Default for RopePulleyConfig {
    fn default() -> Self {
        Self {
            gravity_mm_s2: DEFAULT_PULLEY_GRAVITY_MM_S2,
            default_dt_ms: DEFAULT_PULLEY_DT_MS,
            max_systems: DEFAULT_MAX_ROPE_SYSTEMS,
            max_pulleys_per_system: DEFAULT_MAX_PULLEYS_PER_SYSTEM,
            equilibrium_accel_tolerance_mm_s2: DEFAULT_PULLEY_EQUILIBRIUM_ACCEL_TOLERANCE_MM_S2,
            equilibrium_velocity_tolerance_mm_s: DEFAULT_PULLEY_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S,
            max_event_log_len: DEFAULT_ROPE_PULLEY_MAX_EVENT_LOG_LEN,
        }
    }
}

/// 单个滑轮节点的规格定义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulleyNodeSpec {
    /// 滑轮节点唯一标识符。
    pub id: PulleyNodeId,
    /// 经过该滑轮时的张力摩擦损耗比例（万分比，`0..10_000`）。
    pub friction_loss_bps: u32,
    /// 滑轮轴承静摩擦起动阻力阈值（毫牛）。
    pub static_friction_threshold_mn: u64,
    /// 该滑轮提供的机械增益倍率（`>= 1`，定滑轮为 1，动滑轮为 2）。
    pub mechanical_advantage: u32,
    /// 滑轮轴承最大允许径向承载力（毫牛，必须大于 0）。
    pub max_bearing_load_mn: u64,
}

/// 单个绳索滑轮系统的规格定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopeSystemSpec {
    /// 绳索系统唯一标识符。
    pub id: RopeSystemId,
    /// 左端（载重侧）质量（克，必须大于 0）。
    pub left_mass_grams: u64,
    /// 右端（配重侧）质量（克，必须大于 0）。
    pub right_mass_grams: u64,
    /// 绳索有效总行程长度（毫米，必须大于 0）。
    pub total_rope_length_mm: u32,
    /// 初始左端下垂长度（毫米，须位于 `[min_drop_mm, total_rope_length_mm - min_drop_mm]`）。
    pub initial_left_drop_mm: u32,
    /// 两端允许的最小下垂限位距离（毫米，`min_drop_mm * 2 <= total_rope_length_mm`）。
    pub min_drop_mm: u32,
    /// 绳索最大允许断裂张力阈值（毫牛，必须大于 0）。
    pub max_tension_mn: u64,
    /// 沿绳索方向的粘性阻尼系数（毫牛 / (毫米/秒)）。
    pub linear_damping_mn_per_mm_s: u64,
    /// 按绳索路径顺序排列的滑轮节点列表（至少 1 个，ID 不可重复）。
    pub pulleys: Vec<PulleyNodeSpec>,
}

/// 绳索滑轮系统运行状态分类。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RopeSystemStatus {
    /// 处于静止或准静态平衡态。
    #[default]
    Balanced,
    /// 正在受净力驱动加速或滑行。
    Moving,
    /// 已触及行程限位止挡。
    AtTravelLimit,
    /// 因绳索过载或滑轮轴承过载而断裂失效。
    Snapped,
}

impl RopeSystemStatus {
    #[must_use]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Balanced => 0,
            Self::Moving => 1,
            Self::AtTravelLimit => 2,
            Self::Snapped => 3,
        }
    }
}

/// 绳索滑轮系统断裂原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RopeBreakReason {
    /// 绳索峰值张力超过 `max_tension_mn`。
    RopeTensionOverload,
    /// 指定滑轮节点的轴承承载力超过 `max_bearing_load_mn`。
    PulleyBearingOverload {
        /// 发生轴承过载的滑轮节点 ID。
        pulley_id: PulleyNodeId,
    },
}

/// 单 tick 施加于指定绳索系统的外部输入。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopeSystemExternalInput {
    /// 施加在左端载重上的外部竖直力（毫牛；正值向下拉，负值向上托举）。
    pub left_external_force_mn: i64,
    /// 施加在右端配重上的外部竖直力（毫牛；正值向下拉，负值向上托举）。
    pub right_external_force_mn: i64,
    /// 可选动态覆盖左端质量（克，若提供则必须大于 0）。
    pub left_mass_override_grams: Option<u64>,
    /// 可选动态覆盖右端质量（克，若提供则必须大于 0）。
    pub right_mass_override_grams: Option<u64>,
}

/// 单 tick 绳索滑轮求解器步进输入。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopePulleyStepInput {
    /// 本 tick 自定义固定步长（毫秒）；为 `None` 时使用配置中的 `default_dt_ms`。
    pub dt_ms: Option<u32>,
    /// 按系统 ID 有序映射的外部负载与质量覆写输入。
    pub external_inputs: BTreeMap<RopeSystemId, RopeSystemExternalInput>,
}

impl RopePulleyStepInput {
    /// 创建空的单 tick 输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置自定义固定步长（毫秒）。
    #[must_use]
    pub fn with_dt_ms(mut self, dt_ms: u32) -> Self {
        self.dt_ms = Some(dt_ms);
        self
    }

    /// 为指定系统附加外部输入。
    #[must_use]
    pub fn with_system_input(
        mut self,
        system_id: RopeSystemId,
        input: RopeSystemExternalInput,
    ) -> Self {
        self.external_inputs.insert(system_id, input);
        self
    }
}

/// 单个滑轮节点在当前 tick 的求解结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulleyNodeState {
    /// 滑轮节点唯一标识符。
    pub id: PulleyNodeId,
    /// 进入该滑轮的绳段张力（毫牛）。
    pub incoming_tension_mn: u64,
    /// 离开该滑轮后的绳段张力（毫牛）。
    pub outgoing_tension_mn: u64,
    /// 该滑轮消耗的摩擦张力损失（毫牛）。
    pub friction_loss_mn: u64,
    /// 滑轮轴承承受的合载荷（毫牛，`incoming + outgoing`）。
    pub bearing_load_mn: u64,
    /// 是否触发轴承过载。
    pub overloaded: bool,
}

/// 单个绳索滑轮系统的当前确定性状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopeSystemState {
    /// 系统唯一标识符。
    pub id: RopeSystemId,
    /// 当前运行状态分类。
    pub status: RopeSystemStatus,
    /// 当前左端质量（克）。
    pub left_mass_grams: u64,
    /// 当前右端质量（克）。
    pub right_mass_grams: u64,
    /// 左端当前下垂长度（毫米）。
    pub left_drop_mm: u32,
    /// 右端当前下垂长度（毫米）。
    pub right_drop_mm: u32,
    /// 绳索当前速度（毫米/秒；正值表示左端下降、右端上升）。
    pub velocity_mm_s: i64,
    /// 绳索当前加速度（毫米/秒²；正值表示向左端下降方向加速）。
    pub acceleration_mm_s2: i64,
    /// 左端绳段张力（毫牛）。
    pub left_tension_mn: u64,
    /// 右端绳段张力（毫牛）。
    pub right_tension_mn: u64,
    /// 整条绳索当前峰值张力（毫牛）。
    pub peak_tension_mn: u64,
    /// 本 tick 全部滑轮累计摩擦张力损耗（毫牛）。
    pub total_friction_loss_mn: u64,
    /// 系统有效机械增益倍率（所有滑轮增益之积，上限 64）。
    pub effective_mechanical_advantage: u32,
    /// 是否已断裂。
    pub snapped: bool,
    /// 断裂原因（未断裂时为 `None`）。
    pub break_reason: Option<RopeBreakReason>,
    /// 断裂发生的 tick 编号（未断裂时为 `None`）。
    pub snapped_at_tick: Option<u64>,
    /// 各滑轮节点在当前 tick 的有序求解状态。
    pub pulley_states: Vec<PulleyNodeState>,
}

/// 绳索滑轮事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RopePulleyEventKind {
    /// 系统由运动态收敛进入平衡态。
    EquilibriumReached {
        /// 进入平衡态时的绳索峰值张力（毫牛）。
        peak_tension_mn: u64,
    },
    /// 系统触及两端行程止挡。
    TravelLimitReached {
        /// 触限时的左端下垂长度（毫米）。
        left_drop_mm: u32,
        /// 触限时的右端下垂长度（毫米）。
        right_drop_mm: u32,
    },
    /// 绳索峰值张力达到预警线（`>= 80%` 最大张力）但尚未断裂。
    TensionWarning {
        /// 当前峰值张力（毫牛）。
        peak_tension_mn: u64,
        /// 允许最大张力（毫牛）。
        max_tension_mn: u64,
        /// 当前负载占比（万分比）。
        load_ratio_bps: u32,
    },
    /// 绳索或滑轮轴承发生过载断裂。
    RopeSnapped {
        /// 触发断裂的具体原因。
        reason: RopeBreakReason,
        /// 触发断裂瞬间的实测峰值张力或轴承合载荷（毫牛）。
        peak_tension_mn: u64,
        /// 被突破的额定阈值（毫牛）。
        threshold_mn: u64,
    },
}

/// 绳索滑轮系统确定性事件记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RopePulleyEvent {
    /// 事件发生的 tick 编号。
    pub tick: u64,
    /// 关联的绳索系统 ID。
    pub system_id: RopeSystemId,
    /// 事件具体负载。
    pub kind: RopePulleyEventKind,
}

/// 单 tick 绳索滑轮求解报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopePulleyStepReport {
    /// 当前步进完成后的 tick 编号。
    pub tick: u64,
    /// 本 tick 实际采用的固定步长（毫秒）。
    pub dt_ms: u32,
    /// 按 `RopeSystemId` 升序排列的全部系统状态。
    pub system_states: BTreeMap<RopeSystemId, RopeSystemState>,
    /// 本 tick 产生的确定性有序事件列表。
    pub events: Vec<RopePulleyEvent>,
    /// 本 tick 处于平衡态的系统数量。
    pub balanced_systems: usize,
    /// 本 tick 处于运动态或触限态的系统数量。
    pub moving_systems: usize,
    /// 本 tick 已断裂的系统数量。
    pub snapped_systems: usize,
    /// 本 tick 全部未断裂系统峰值张力总和（毫牛）。
    pub total_peak_tension_mn: u64,
}

/// 绳索滑轮张力求解器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RopePulleyError {
    /// 全局配置不合法。
    InvalidConfig(&'static str),
    /// 系统或滑轮规格不合法。
    InvalidSpec(&'static str),
    /// 重复注册相同系统 ID。
    DuplicateSystem(RopeSystemId),
    /// 已达到系统注册数量上限。
    SystemLimitReached {
        /// 配置允许的最大系统数量。
        max_systems: usize,
    },
    /// 引用了未注册的系统 ID。
    UnknownSystem(RopeSystemId),
    /// 步进输入参数不合法。
    InvalidStepInput(&'static str),
}

impl fmt::Display for RopePulleyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid rope pulley config: {msg}"),
            Self::InvalidSpec(msg) => write!(f, "invalid rope pulley spec: {msg}"),
            Self::DuplicateSystem(id) => write!(f, "duplicate rope system id: {}", id.0),
            Self::SystemLimitReached { max_systems } => {
                write!(f, "rope system limit reached (max: {max_systems})")
            }
            Self::UnknownSystem(id) => write!(f, "unknown rope system id: {}", id.0),
            Self::InvalidStepInput(msg) => write!(f, "invalid rope pulley step input: {msg}"),
        }
    }
}

impl std::error::Error for RopePulleyError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RopeSystemEntry {
    spec: RopeSystemSpec,
    state: RopeSystemState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RopePulleyPieSnapshot {
    config: RopePulleyConfig,
    systems: BTreeMap<RopeSystemId, RopeSystemEntry>,
    tick: u64,
    event_log: Vec<RopePulleyEvent>,
    last_report: Option<RopePulleyStepReport>,
}

/// 确定性绳索滑轮张力求解器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopePulleyTensionSolver {
    config: RopePulleyConfig,
    systems: BTreeMap<RopeSystemId, RopeSystemEntry>,
    tick: u64,
    event_log: Vec<RopePulleyEvent>,
    last_report: Option<RopePulleyStepReport>,
    pie_snapshot: Option<RopePulleyPieSnapshot>,
}

impl Default for RopePulleyTensionSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl RopePulleyTensionSolver {
    /// 使用默认配置创建新的绳索滑轮张力求解器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: RopePulleyConfig::default(),
            systems: BTreeMap::new(),
            tick: 0,
            event_log: Vec::new(),
            last_report: None,
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建绳索滑轮张力求解器并校验配置合法性。
    pub fn with_config(config: RopePulleyConfig) -> Result<Self, RopePulleyError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            systems: BTreeMap::new(),
            tick: 0,
            event_log: Vec::new(),
            last_report: None,
            pie_snapshot: None,
        })
    }

    /// 获取当前全局配置。
    #[must_use]
    pub const fn config(&self) -> RopePulleyConfig {
        self.config
    }

    /// 获取当前已推进的 tick 编号。
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    /// 获取当前已注册的绳索系统数量。
    #[must_use]
    pub fn system_count(&self) -> usize {
        self.systems.len()
    }

    /// 返回按升序排列的所有已注册系统 ID。
    #[must_use]
    pub fn system_ids(&self) -> Vec<RopeSystemId> {
        self.systems.keys().copied().collect()
    }

    /// 查询指定系统的当前状态。
    #[must_use]
    pub fn system_state(&self, id: RopeSystemId) -> Option<&RopeSystemState> {
        self.systems.get(&id).map(|entry| &entry.state)
    }

    /// 获取已缓存的历史事件日志。
    #[must_use]
    pub fn event_log(&self) -> &[RopePulleyEvent] {
        &self.event_log
    }

    /// 清空历史事件日志。
    pub fn clear_event_log(&mut self) {
        self.event_log.clear();
    }

    /// 获取最近一次步进的汇总报告。
    #[must_use]
    pub fn last_report(&self) -> Option<&RopePulleyStepReport> {
        self.last_report.as_ref()
    }

    /// 注册一个新的绳索滑轮系统。
    pub fn register_system(&mut self, spec: RopeSystemSpec) -> Result<(), RopePulleyError> {
        validate_spec(&spec, &self.config)?;
        if self.systems.contains_key(&spec.id) {
            return Err(RopePulleyError::DuplicateSystem(spec.id));
        }
        if self.systems.len() >= self.config.max_systems {
            return Err(RopePulleyError::SystemLimitReached {
                max_systems: self.config.max_systems,
            });
        }

        let ma = compute_effective_mechanical_advantage(&spec.pulleys);
        let right_drop_mm = spec.total_rope_length_mm - spec.initial_left_drop_mm;
        let pulley_states = spec
            .pulleys
            .iter()
            .map(|p| PulleyNodeState {
                id: p.id,
                incoming_tension_mn: 0,
                outgoing_tension_mn: 0,
                friction_loss_mn: 0,
                bearing_load_mn: 0,
                overloaded: false,
            })
            .collect();

        let state = RopeSystemState {
            id: spec.id,
            status: RopeSystemStatus::Balanced,
            left_mass_grams: spec.left_mass_grams,
            right_mass_grams: spec.right_mass_grams,
            left_drop_mm: spec.initial_left_drop_mm,
            right_drop_mm,
            velocity_mm_s: 0,
            acceleration_mm_s2: 0,
            left_tension_mn: 0,
            right_tension_mn: 0,
            peak_tension_mn: 0,
            total_friction_loss_mn: 0,
            effective_mechanical_advantage: ma,
            snapped: false,
            break_reason: None,
            snapped_at_tick: None,
            pulley_states,
        };

        self.systems
            .insert(spec.id, RopeSystemEntry { spec, state });
        Ok(())
    }

    /// 注销指定绳索滑轮系统，返回是否原本存在。
    pub fn unregister_system(&mut self, id: RopeSystemId) -> bool {
        self.systems.remove(&id).is_some()
    }

    /// 在固定步长下推进全部已注册绳索滑轮系统一个 tick。
    pub fn step(
        &mut self,
        input: &RopePulleyStepInput,
    ) -> Result<RopePulleyStepReport, RopePulleyError> {
        let dt_ms = input.dt_ms.unwrap_or(self.config.default_dt_ms);
        if dt_ms == 0 {
            return Err(RopePulleyError::InvalidStepInput("dt_ms 必须大于 0"));
        }

        for (&sys_id, ext) in &input.external_inputs {
            if !self.systems.contains_key(&sys_id) {
                return Err(RopePulleyError::UnknownSystem(sys_id));
            }
            if ext.left_mass_override_grams == Some(0) {
                return Err(RopePulleyError::InvalidStepInput(
                    "left_mass_override_grams 必须大于 0",
                ));
            }
            if ext.right_mass_override_grams == Some(0) {
                return Err(RopePulleyError::InvalidStepInput(
                    "right_mass_override_grams 必须大于 0",
                ));
            }
        }

        let next_tick = self.tick.saturating_add(1);
        let mut tick_events = Vec::new();
        let mut report_states = BTreeMap::new();
        let mut balanced_systems = 0usize;
        let mut moving_systems = 0usize;
        let mut snapped_systems = 0usize;
        let mut total_peak_tension_mn = 0u64;

        let default_ext = RopeSystemExternalInput::default();
        let config = self.config;

        for (&sys_id, entry) in &mut self.systems {
            let ext = input.external_inputs.get(&sys_id).unwrap_or(&default_ext);
            let mut local_events = Vec::new();
            step_single_system(entry, ext, dt_ms, next_tick, &config, &mut local_events);

            match entry.state.status {
                RopeSystemStatus::Balanced => balanced_systems += 1,
                RopeSystemStatus::Moving | RopeSystemStatus::AtTravelLimit => moving_systems += 1,
                RopeSystemStatus::Snapped => snapped_systems += 1,
            }
            if !entry.state.snapped {
                total_peak_tension_mn =
                    total_peak_tension_mn.saturating_add(entry.state.peak_tension_mn);
            }

            report_states.insert(sys_id, entry.state.clone());
            tick_events.extend(local_events);
        }

        self.tick = next_tick;
        if self.config.max_event_log_len > 0 && !tick_events.is_empty() {
            self.event_log.extend_from_slice(&tick_events);
            if self.event_log.len() > self.config.max_event_log_len {
                let overflow = self.event_log.len() - self.config.max_event_log_len;
                self.event_log.drain(0..overflow);
            }
        }

        let report = RopePulleyStepReport {
            tick: next_tick,
            dt_ms,
            system_states: report_states,
            events: tick_events,
            balanced_systems,
            moving_systems,
            snapped_systems,
            total_peak_tension_mn,
        };
        self.last_report = Some(report.clone());
        Ok(report)
    }

    /// 计算当前全部状态的域隔离 BLAKE3 确定性摘要。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ROPE_PULLEY_TENSION_SOLVER_HASH_DOMAIN);

        hasher.write_u32(self.config.gravity_mm_s2);
        hasher.write_u32(self.config.default_dt_ms);
        hasher.write_u64(self.config.max_systems as u64);
        hasher.write_u64(self.config.max_pulleys_per_system as u64);
        hasher.write_u32(self.config.equilibrium_accel_tolerance_mm_s2);
        hasher.write_u32(self.config.equilibrium_velocity_tolerance_mm_s);
        hasher.write_u64(self.config.max_event_log_len as u64);

        hasher.write_u64(self.tick);

        hasher.write_u64(self.systems.len() as u64);
        for (&id, entry) in &self.systems {
            hasher.write_u64(id.0);
            hash_spec(&mut hasher, &entry.spec);
            hash_system_state(&mut hasher, &entry.state);
        }

        hasher.write_u64(self.event_log.len() as u64);
        for event in &self.event_log {
            hash_event(&mut hasher, event);
        }

        match &self.last_report {
            None => hasher.write_u32(0),
            Some(report) => {
                hasher.write_u32(1);
                hasher.write_u64(report.tick);
                hasher.write_u32(report.dt_ms);
                hasher.write_u64(report.balanced_systems as u64);
                hasher.write_u64(report.moving_systems as u64);
                hasher.write_u64(report.snapped_systems as u64);
                hasher.write_u64(report.total_peak_tension_mn);
                hasher.write_u64(report.events.len() as u64);
                for event in &report.events {
                    hash_event(&mut hasher, event);
                }
            }
        }

        hasher.finalize()
    }

    /// 返回十六进制编码的 BLAKE3 状态摘要字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    /// 清空全部已注册系统与运行时状态，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.systems.clear();
        self.tick = 0;
        self.event_log.clear();
        self.last_report = None;
    }
}

impl PieParticipant for RopePulleyTensionSolver {
    fn participant_name(&self) -> &'static str {
        "physics.rope_pulley_tension_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RopePulleyPieSnapshot {
            config: self.config,
            systems: self.systems.clone(),
            tick: self.tick,
            event_log: self.event_log.clone(),
            last_report: self.last_report.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.systems = snapshot.systems;
            self.tick = snapshot.tick;
            self.event_log = snapshot.event_log;
            self.last_report = snapshot.last_report;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn validate_config(config: &RopePulleyConfig) -> Result<(), RopePulleyError> {
    if config.gravity_mm_s2 == 0 {
        return Err(RopePulleyError::InvalidConfig("gravity_mm_s2 必须大于 0"));
    }
    if config.default_dt_ms == 0 {
        return Err(RopePulleyError::InvalidConfig("default_dt_ms 必须大于 0"));
    }
    if config.max_systems == 0 {
        return Err(RopePulleyError::InvalidConfig("max_systems 必须大于 0"));
    }
    if config.max_pulleys_per_system == 0 {
        return Err(RopePulleyError::InvalidConfig(
            "max_pulleys_per_system 必须大于 0",
        ));
    }
    Ok(())
}

fn validate_spec(spec: &RopeSystemSpec, config: &RopePulleyConfig) -> Result<(), RopePulleyError> {
    if spec.left_mass_grams == 0 {
        return Err(RopePulleyError::InvalidSpec("left_mass_grams 必须大于 0"));
    }
    if spec.right_mass_grams == 0 {
        return Err(RopePulleyError::InvalidSpec("right_mass_grams 必须大于 0"));
    }
    if spec.total_rope_length_mm == 0 {
        return Err(RopePulleyError::InvalidSpec(
            "total_rope_length_mm 必须大于 0",
        ));
    }
    if u64::from(spec.min_drop_mm).saturating_mul(2) > u64::from(spec.total_rope_length_mm) {
        return Err(RopePulleyError::InvalidSpec(
            "min_drop_mm 不可超过 total_rope_length_mm 的一半",
        ));
    }
    let max_left_drop = spec.total_rope_length_mm - spec.min_drop_mm;
    if spec.initial_left_drop_mm < spec.min_drop_mm || spec.initial_left_drop_mm > max_left_drop {
        return Err(RopePulleyError::InvalidSpec(
            "initial_left_drop_mm 超出有效行程区间",
        ));
    }
    if spec.max_tension_mn == 0 {
        return Err(RopePulleyError::InvalidSpec("max_tension_mn 必须大于 0"));
    }
    if spec.pulleys.is_empty() {
        return Err(RopePulleyError::InvalidSpec("至少需要配置 1 个滑轮节点"));
    }
    if spec.pulleys.len() > config.max_pulleys_per_system {
        return Err(RopePulleyError::InvalidSpec("滑轮节点数量超过系统上限"));
    }

    let mut seen_pulleys = BTreeSet::new();
    for pulley in &spec.pulleys {
        if !seen_pulleys.insert(pulley.id) {
            return Err(RopePulleyError::InvalidSpec("滑轮节点 ID 不可重复"));
        }
        if pulley.friction_loss_bps >= ROPE_PULLEY_BPS_SCALE {
            return Err(RopePulleyError::InvalidSpec(
                "friction_loss_bps 必须小于 10_000",
            ));
        }
        if pulley.mechanical_advantage == 0 {
            return Err(RopePulleyError::InvalidSpec(
                "mechanical_advantage 必须大于 0",
            ));
        }
        if pulley.max_bearing_load_mn == 0 {
            return Err(RopePulleyError::InvalidSpec(
                "max_bearing_load_mn 必须大于 0",
            ));
        }
    }

    Ok(())
}

fn compute_effective_mechanical_advantage(pulleys: &[PulleyNodeSpec]) -> u32 {
    let mut product: u32 = 1;
    for pulley in pulleys {
        product = product
            .saturating_mul(pulley.mechanical_advantage)
            .min(MAX_EFFECTIVE_MECHANICAL_ADVANTAGE);
    }
    product.max(1)
}

fn step_single_system(
    entry: &mut RopeSystemEntry,
    ext: &RopeSystemExternalInput,
    dt_ms: u32,
    tick: u64,
    config: &RopePulleyConfig,
    events: &mut Vec<RopePulleyEvent>,
) {
    let spec = &entry.spec;
    let state = &mut entry.state;

    if let Some(m) = ext.left_mass_override_grams {
        state.left_mass_grams = m;
    }
    if let Some(m) = ext.right_mass_override_grams {
        state.right_mass_grams = m;
    }

    if state.snapped {
        state.status = RopeSystemStatus::Snapped;
        state.velocity_mm_s = 0;
        state.acceleration_mm_s2 = 0;
        state.left_tension_mn = 0;
        state.right_tension_mn = 0;
        state.peak_tension_mn = 0;
        state.total_friction_loss_mn = 0;
        for ps in &mut state.pulley_states {
            ps.incoming_tension_mn = 0;
            ps.outgoing_tension_mn = 0;
            ps.friction_loss_mn = 0;
            ps.bearing_load_mn = 0;
        }
        return;
    }

    let prev_status = state.status;
    let ma = u128::from(state.effective_mechanical_advantage.max(1));
    let gravity = u128::from(config.gravity_mm_s2);
    let milli = u128::from(ROPE_PULLEY_MILLI_SCALE);
    let bps = u128::from(ROPE_PULLEY_BPS_SCALE);

    // 重力（毫牛）= mass_g * gravity_mm_s2 / 1_000
    let left_weight_mn = u128::from(state.left_mass_grams).saturating_mul(gravity) / milli;
    let right_weight_mn = u128::from(state.right_mass_grams).saturating_mul(gravity) / milli;

    let left_load_mn = (left_weight_mn as i128)
        .saturating_add(i128::from(ext.left_external_force_mn))
        .max(0) as u128;
    let right_load_mn = (right_weight_mn as i128)
        .saturating_add(i128::from(ext.right_external_force_mn))
        .max(0) as u128;

    // 折算到单股绳索上的驱动力（毫牛）
    let left_strand_pull_mn = left_load_mn / ma;
    let right_strand_pull_mn = right_load_mn;
    let raw_drive_mn = (left_strand_pull_mn as i128).saturating_sub(right_strand_pull_mn as i128);

    // 汇总滑轮静摩擦阈值与基于基准张力的滑轮摩擦损耗
    let total_static_friction_mn: u128 = spec.pulleys.iter().fold(0u128, |acc, p| {
        acc.saturating_add(u128::from(p.static_friction_threshold_mn))
    });

    let base_strand_mn = left_strand_pull_mn.max(right_strand_pull_mn);
    let (_, static_pulley_loss_mn) = propagate_pulley_friction(&spec.pulleys, base_strand_mn, bps);

    let prev_vel = i128::from(state.velocity_mm_s);
    let viscous_damping_mn =
        u128::from(spec.linear_damping_mn_per_mm_s).saturating_mul(prev_vel.unsigned_abs());

    // 折算有效惯性质量（克）：左端经机械增益折算 + 右端配重
    let ma_sq = ma.saturating_mul(ma);
    let left_eff_mass_g = (u128::from(state.left_mass_grams) / ma_sq).max(1);
    let right_eff_mass_g = u128::from(state.right_mass_grams);
    let effective_mass_g = left_eff_mass_g.saturating_add(right_eff_mass_g).max(1);

    let (accel_mm_s2, mut new_vel_mm_s) = if prev_vel == 0 {
        let total_hold_mn = total_static_friction_mn.saturating_add(static_pulley_loss_mn);
        if raw_drive_mn.unsigned_abs() <= total_hold_mn {
            (0i128, 0i128)
        } else {
            let net_drive = raw_drive_mn
                .saturating_sub(raw_drive_mn.signum().saturating_mul(total_hold_mn as i128));
            let acc = net_drive.saturating_mul(milli as i128) / (effective_mass_g as i128);
            let dv = acc.saturating_mul(i128::from(dt_ms)) / (milli as i128);
            (acc, dv)
        }
    } else {
        let motion_dir = prev_vel.signum();
        let total_resist_mn = total_static_friction_mn
            .saturating_add(static_pulley_loss_mn)
            .saturating_add(viscous_damping_mn);
        let net_drive =
            raw_drive_mn.saturating_sub(motion_dir.saturating_mul(total_resist_mn as i128));
        let acc = net_drive.saturating_mul(milli as i128) / (effective_mass_g as i128);
        let dv = acc.saturating_mul(i128::from(dt_ms)) / (milli as i128);
        let candidate_vel = prev_vel.saturating_add(dv);

        // 防止摩擦/阻尼在单步内反向越过零点产生数值振荡
        if candidate_vel.signum() != 0 && candidate_vel.signum() != motion_dir {
            let total_hold_mn = total_static_friction_mn.saturating_add(static_pulley_loss_mn);
            if raw_drive_mn.unsigned_abs() <= total_hold_mn {
                (0i128, 0i128)
            } else {
                (acc, 0i128)
            }
        } else {
            (acc, candidate_vel)
        }
    };

    // 积分位移并施加行程止挡限位
    let min_drop = i128::from(spec.min_drop_mm);
    let max_drop = i128::from(spec.total_rope_length_mm - spec.min_drop_mm);
    let delta_drop_mm = new_vel_mm_s.saturating_mul(i128::from(dt_ms)) / (milli as i128);
    let candidate_left_drop = i128::from(state.left_drop_mm).saturating_add(delta_drop_mm);

    let mut hit_travel_limit = false;
    let clamped_left_drop = if candidate_left_drop <= min_drop {
        if delta_drop_mm < 0 || state.left_drop_mm == spec.min_drop_mm && new_vel_mm_s < 0 {
            hit_travel_limit = true;
            new_vel_mm_s = 0;
        }
        min_drop
    } else if candidate_left_drop >= max_drop {
        if delta_drop_mm > 0
            || state.left_drop_mm == spec.total_rope_length_mm - spec.min_drop_mm
                && new_vel_mm_s > 0
        {
            hit_travel_limit = true;
            new_vel_mm_s = 0;
        }
        max_drop
    } else {
        candidate_left_drop
    };

    let final_accel_mm_s2 = if hit_travel_limit { 0 } else { accel_mm_s2 };
    let new_left_drop_mm = clamped_left_drop as u32;
    let new_right_drop_mm = spec.total_rope_length_mm - new_left_drop_mm;

    // 计算动态绳段张力：
    // 左端绳段 T_left = left_strand_pull - m_left_eff * a / 1000
    // 右端绳段 T_right = right_strand_pull + m_right_eff * a / 1000
    let left_inertial_mn =
        (left_eff_mass_g as i128).saturating_mul(final_accel_mm_s2) / (milli as i128);
    let right_inertial_mn =
        (right_eff_mass_g as i128).saturating_mul(final_accel_mm_s2) / (milli as i128);

    let dynamic_left_tension = (left_strand_pull_mn as i128)
        .saturating_sub(left_inertial_mn)
        .max(0) as u128;
    let dynamic_right_tension = (right_strand_pull_mn as i128)
        .saturating_add(right_inertial_mn)
        .max(0) as u128;

    // 沿滑轮节点链顺序传播张力与摩擦损耗
    let chain_entry_tension = dynamic_left_tension.max(dynamic_right_tension);
    let (pulley_states, total_friction_loss) =
        propagate_pulley_friction(&spec.pulleys, chain_entry_tension, bps);

    let peak_tension = chain_entry_tension
        .max(dynamic_left_tension)
        .max(dynamic_right_tension);

    let peak_tension_u64 = u64::try_from(peak_tension).unwrap_or(u64::MAX);
    let left_tension_u64 = u64::try_from(dynamic_left_tension).unwrap_or(u64::MAX);
    let right_tension_u64 = u64::try_from(dynamic_right_tension).unwrap_or(u64::MAX);
    let total_friction_u64 = u64::try_from(total_friction_loss).unwrap_or(u64::MAX);

    // 判定过载断裂：优先检查绳索极限张力，再按确定性顺序检查各滑轮轴承极限
    let break_check = if peak_tension_u64 > spec.max_tension_mn {
        Some((
            RopeBreakReason::RopeTensionOverload,
            peak_tension_u64,
            spec.max_tension_mn,
        ))
    } else {
        pulley_states
            .iter()
            .zip(spec.pulleys.iter())
            .find(|(ps, pspec)| ps.bearing_load_mn > pspec.max_bearing_load_mn)
            .map(|(ps, pspec)| {
                (
                    RopeBreakReason::PulleyBearingOverload { pulley_id: ps.id },
                    ps.bearing_load_mn,
                    pspec.max_bearing_load_mn,
                )
            })
    };

    state.left_drop_mm = new_left_drop_mm;
    state.right_drop_mm = new_right_drop_mm;

    if let Some((reason, measured_mn, threshold_mn)) = break_check {
        state.snapped = true;
        state.status = RopeSystemStatus::Snapped;
        state.break_reason = Some(reason);
        state.snapped_at_tick = Some(tick);
        state.velocity_mm_s = 0;
        state.acceleration_mm_s2 = 0;
        state.left_tension_mn = 0;
        state.right_tension_mn = 0;
        state.peak_tension_mn = 0;
        state.total_friction_loss_mn = total_friction_u64;
        state.pulley_states = pulley_states
            .into_iter()
            .map(|mut ps| {
                ps.incoming_tension_mn = 0;
                ps.outgoing_tension_mn = 0;
                ps.bearing_load_mn = 0;
                ps
            })
            .collect();
        events.push(RopePulleyEvent {
            tick,
            system_id: spec.id,
            kind: RopePulleyEventKind::RopeSnapped {
                reason,
                peak_tension_mn: measured_mn,
                threshold_mn,
            },
        });
        return;
    }

    state.velocity_mm_s = i64::try_from(new_vel_mm_s).unwrap_or_else(|_| {
        if new_vel_mm_s.is_negative() {
            i64::MIN
        } else {
            i64::MAX
        }
    });
    state.acceleration_mm_s2 = i64::try_from(final_accel_mm_s2).unwrap_or_else(|_| {
        if final_accel_mm_s2.is_negative() {
            i64::MIN
        } else {
            i64::MAX
        }
    });
    state.left_tension_mn = left_tension_u64;
    state.right_tension_mn = right_tension_u64;
    state.peak_tension_mn = peak_tension_u64;
    state.total_friction_loss_mn = total_friction_u64;
    state.pulley_states = pulley_states;

    let is_balanced = state.acceleration_mm_s2.unsigned_abs()
        <= u64::from(config.equilibrium_accel_tolerance_mm_s2)
        && state.velocity_mm_s.unsigned_abs()
            <= u64::from(config.equilibrium_velocity_tolerance_mm_s);

    state.status = if hit_travel_limit {
        RopeSystemStatus::AtTravelLimit
    } else if is_balanced {
        RopeSystemStatus::Balanced
    } else {
        RopeSystemStatus::Moving
    };

    if hit_travel_limit && prev_status != RopeSystemStatus::AtTravelLimit {
        events.push(RopePulleyEvent {
            tick,
            system_id: spec.id,
            kind: RopePulleyEventKind::TravelLimitReached {
                left_drop_mm: new_left_drop_mm,
                right_drop_mm: new_right_drop_mm,
            },
        });
    } else if state.status == RopeSystemStatus::Balanced && prev_status == RopeSystemStatus::Moving
    {
        events.push(RopePulleyEvent {
            tick,
            system_id: spec.id,
            kind: RopePulleyEventKind::EquilibriumReached {
                peak_tension_mn: peak_tension_u64,
            },
        });
    }

    let load_ratio_bps =
        u32::try_from(peak_tension.saturating_mul(bps) / u128::from(spec.max_tension_mn))
            .unwrap_or(u32::MAX);
    if load_ratio_bps >= TENSION_WARNING_RATIO_BPS {
        events.push(RopePulleyEvent {
            tick,
            system_id: spec.id,
            kind: RopePulleyEventKind::TensionWarning {
                peak_tension_mn: peak_tension_u64,
                max_tension_mn: spec.max_tension_mn,
                load_ratio_bps,
            },
        });
    }
}

fn propagate_pulley_friction(
    pulleys: &[PulleyNodeSpec],
    entry_tension_mn: u128,
    bps_scale: u128,
) -> (Vec<PulleyNodeState>, u128) {
    let mut states = Vec::with_capacity(pulleys.len());
    let mut current_tension = entry_tension_mn;
    let mut total_loss = 0u128;

    for pulley in pulleys {
        let loss = current_tension.saturating_mul(u128::from(pulley.friction_loss_bps)) / bps_scale;
        let outgoing = current_tension.saturating_sub(loss);
        let bearing_load = current_tension.saturating_add(outgoing);
        let bearing_u64 = u64::try_from(bearing_load).unwrap_or(u64::MAX);
        let overloaded = bearing_u64 > pulley.max_bearing_load_mn;

        states.push(PulleyNodeState {
            id: pulley.id,
            incoming_tension_mn: u64::try_from(current_tension).unwrap_or(u64::MAX),
            outgoing_tension_mn: u64::try_from(outgoing).unwrap_or(u64::MAX),
            friction_loss_mn: u64::try_from(loss).unwrap_or(u64::MAX),
            bearing_load_mn: bearing_u64,
            overloaded,
        });

        total_loss = total_loss.saturating_add(loss);
        current_tension = outgoing;
    }

    (states, total_loss)
}

fn hash_spec(hasher: &mut Blake3Hasher, spec: &RopeSystemSpec) {
    hasher.write_u64(spec.id.0);
    hasher.write_u64(spec.left_mass_grams);
    hasher.write_u64(spec.right_mass_grams);
    hasher.write_u32(spec.total_rope_length_mm);
    hasher.write_u32(spec.initial_left_drop_mm);
    hasher.write_u32(spec.min_drop_mm);
    hasher.write_u64(spec.max_tension_mn);
    hasher.write_u64(spec.linear_damping_mn_per_mm_s);
    hasher.write_u64(spec.pulleys.len() as u64);
    for pulley in &spec.pulleys {
        hasher.write_u64(pulley.id.0);
        hasher.write_u32(pulley.friction_loss_bps);
        hasher.write_u64(pulley.static_friction_threshold_mn);
        hasher.write_u32(pulley.mechanical_advantage);
        hasher.write_u64(pulley.max_bearing_load_mn);
    }
}

fn hash_system_state(hasher: &mut Blake3Hasher, state: &RopeSystemState) {
    hasher.write_u64(state.id.0);
    hasher.write_u32(state.status.as_u32());
    hasher.write_u64(state.left_mass_grams);
    hasher.write_u64(state.right_mass_grams);
    hasher.write_u32(state.left_drop_mm);
    hasher.write_u32(state.right_drop_mm);
    hasher.write_i64(state.velocity_mm_s);
    hasher.write_i64(state.acceleration_mm_s2);
    hasher.write_u64(state.left_tension_mn);
    hasher.write_u64(state.right_tension_mn);
    hasher.write_u64(state.peak_tension_mn);
    hasher.write_u64(state.total_friction_loss_mn);
    hasher.write_u32(state.effective_mechanical_advantage);
    hasher.write_u32(u32::from(state.snapped));
    match state.break_reason {
        None => hasher.write_u32(0),
        Some(RopeBreakReason::RopeTensionOverload) => hasher.write_u32(1),
        Some(RopeBreakReason::PulleyBearingOverload { pulley_id }) => {
            hasher.write_u32(2);
            hasher.write_u64(pulley_id.0);
        }
    }
    match state.snapped_at_tick {
        None => hasher.write_u32(0),
        Some(t) => {
            hasher.write_u32(1);
            hasher.write_u64(t);
        }
    }
    hasher.write_u64(state.pulley_states.len() as u64);
    for ps in &state.pulley_states {
        hasher.write_u64(ps.id.0);
        hasher.write_u64(ps.incoming_tension_mn);
        hasher.write_u64(ps.outgoing_tension_mn);
        hasher.write_u64(ps.friction_loss_mn);
        hasher.write_u64(ps.bearing_load_mn);
        hasher.write_u32(u32::from(ps.overloaded));
    }
}

fn hash_event(hasher: &mut Blake3Hasher, event: &RopePulleyEvent) {
    hasher.write_u64(event.tick);
    hasher.write_u64(event.system_id.0);
    match event.kind {
        RopePulleyEventKind::EquilibriumReached { peak_tension_mn } => {
            hasher.write_u32(1);
            hasher.write_u64(peak_tension_mn);
        }
        RopePulleyEventKind::TravelLimitReached {
            left_drop_mm,
            right_drop_mm,
        } => {
            hasher.write_u32(2);
            hasher.write_u32(left_drop_mm);
            hasher.write_u32(right_drop_mm);
        }
        RopePulleyEventKind::TensionWarning {
            peak_tension_mn,
            max_tension_mn,
            load_ratio_bps,
        } => {
            hasher.write_u32(3);
            hasher.write_u64(peak_tension_mn);
            hasher.write_u64(max_tension_mn);
            hasher.write_u32(load_ratio_bps);
        }
        RopePulleyEventKind::RopeSnapped {
            reason,
            peak_tension_mn,
            threshold_mn,
        } => {
            hasher.write_u32(4);
            match reason {
                RopeBreakReason::RopeTensionOverload => hasher.write_u32(1),
                RopeBreakReason::PulleyBearingOverload { pulley_id } => {
                    hasher.write_u32(2);
                    hasher.write_u64(pulley_id.0);
                }
            }
            hasher.write_u64(peak_tension_mn);
            hasher.write_u64(threshold_mn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_pulley(
        id: u64,
        friction_loss_bps: u32,
        static_friction_threshold_mn: u64,
        mechanical_advantage: u32,
    ) -> PulleyNodeSpec {
        PulleyNodeSpec {
            id: PulleyNodeId(id),
            friction_loss_bps,
            static_friction_threshold_mn,
            mechanical_advantage,
            max_bearing_load_mn: 500_000,
        }
    }

    #[test]
    fn validates_config_and_spec_boundaries() {
        assert!(matches!(
            RopePulleyTensionSolver::with_config(RopePulleyConfig {
                gravity_mm_s2: 0,
                ..RopePulleyConfig::default()
            }),
            Err(RopePulleyError::InvalidConfig(_))
        ));

        let mut solver = RopePulleyTensionSolver::new();
        let bad_spec = RopeSystemSpec {
            id: RopeSystemId(1),
            left_mass_grams: 0,
            right_mass_grams: 1_000,
            total_rope_length_mm: 5_000,
            initial_left_drop_mm: 2_500,
            min_drop_mm: 200,
            max_tension_mn: 50_000,
            linear_damping_mn_per_mm_s: 0,
            pulleys: vec![single_pulley(1, 0, 0, 1)],
        };
        assert!(matches!(
            solver.register_system(bad_spec),
            Err(RopePulleyError::InvalidSpec(_))
        ));
    }

    #[test]
    fn frictionless_atwood_matches_exact_analytical_acceleration_and_tension() {
        let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
            default_dt_ms: 100,
            ..RopePulleyConfig::default()
        })
        .expect("创建无摩擦阿特伍德机");

        solver
            .register_system(RopeSystemSpec {
                id: RopeSystemId(1),
                left_mass_grams: 3_000,
                right_mass_grams: 1_000,
                total_rope_length_mm: 10_000,
                initial_left_drop_mm: 5_000,
                min_drop_mm: 500,
                max_tension_mn: 100_000,
                linear_damping_mn_per_mm_s: 0,
                pulleys: vec![single_pulley(1, 0, 0, 1)],
            })
            .expect("注册系统");

        let report = solver.step(&RopePulleyStepInput::new()).expect("步进");
        let st = report
            .system_states
            .get(&RopeSystemId(1))
            .expect("系统状态存在");
        assert_eq!(st.acceleration_mm_s2, 4_900);
        assert_eq!(st.velocity_mm_s, 490);
        assert_eq!(st.left_tension_mn, 14_700);
        assert_eq!(st.right_tension_mn, 14_700);
        assert_eq!(st.status, RopeSystemStatus::Moving);
    }
}
