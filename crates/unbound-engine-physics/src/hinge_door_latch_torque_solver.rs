//! 确定性铰链门闩力矩与阻尼闭门求解器（[`HingeDoorLatchTorqueSolver`]）。
//!
//! 全部状态、配置与步进计算均采用整数/定点数模型（毫弧度 `mrad` / 微牛米 `u_nm` / `tick`），
//! 零浮点运算、零 `HashMap`/`HashSet`、零系统时钟与非确定性随机源，统一使用
//! `BTreeMap`/`BTreeSet` 保持确定性遍历与事件输出，并提供域分离 `blake3` 状态摘要与完整
//! 5/5 [`PieParticipant`] 状态回滚支持。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 铰链门闩力矩求解器的 BLAKE3 状态摘要域隔离前缀。
pub const HINGE_DOOR_LATCH_TORQUE_SOLVER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.hinge_door_latch_torque_solver.v1";

/// 万分比固定点刻度（`10_000` bps = 100%）。
pub const HINGE_DOOR_BPS_SCALE: u32 = 10_000;

/// 默认允许注册的最大门扇数量。
pub const DEFAULT_MAX_DOORS: usize = 256;

/// 默认事件历史缓冲区容量上限。
pub const DEFAULT_HINGE_DOOR_MAX_EVENT_LOG_LEN: usize = 4_096;

/// 默认最大开角（毫弧度，`1_571` mrad ≈ 90°）。
pub const DEFAULT_MAX_OPEN_ANGLE_MRAD: i32 = 1_571;

/// 默认门闩锁合角度区间下界（毫弧度）。
pub const DEFAULT_LATCH_MIN_ANGLE_MRAD: i32 = 0;

/// 默认门闩锁合角度区间上界（毫弧度，`50` mrad ≈ 2.86°）。
pub const DEFAULT_LATCH_MAX_ANGLE_MRAD: i32 = 50;

/// 默认门闩允许自动啮合的最大角速度幅值（毫弧度/tick）。
pub const DEFAULT_LATCH_MAX_ENGAGE_SPEED_MRAD_PER_TICK: u32 = 40;

/// 默认门闩解锁力矩阈值（微牛米）。
pub const DEFAULT_UNLOCK_TORQUE_THRESHOLD_U_NM: u64 = 150_000;

/// 默认闭门弹簧刚度（微牛米/毫弧度）。
pub const DEFAULT_SPRING_STIFFNESS_U_NM_PER_MRAD: u64 = 120;

/// 默认铰链阻尼系数（微牛米 / (毫弧度/tick)）。
pub const DEFAULT_DAMPING_U_NM_PER_MRAD_TICK: u64 = 6_000;

/// 默认受阻安全反推力矩阈值（微牛米）。
pub const DEFAULT_OBSTRUCTION_REVERSE_TORQUE_THRESHOLD_U_NM: u64 = 100_000;

/// 默认等效转动惯量（微牛米 / (毫弧度/tick^2)）。
pub const DEFAULT_INERTIA_U_NM_PER_MRAD_TICK2: u64 = 10_000;

/// 默认受阻/撞击安全回弹恢复系数（万分比，`3_500` = 35%）。
pub const DEFAULT_REBOUND_RESTITUTION_BPS: u16 = 3_500;

/// 默认安全回弹最小脱离角速度（毫弧度/tick）。
pub const DEFAULT_SAFE_REBOUND_MIN_SPEED_MRAD_PER_TICK: u32 = 25;

/// 默认最大角速度限幅（毫弧度/tick）。
pub const DEFAULT_MAX_ANGULAR_SPEED_MRAD_PER_TICK: u32 = 250;

/// 铰链门扇唯一标识符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HingeDoorId(pub u64);

/// 门闩锁扣状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DoorLatchState {
    /// 门闩处于锁合状态，门扇角速度归零，需施加不低于解锁阈值的开门力矩方可解锁。
    Latched,
    /// 门闩已解锁，门扇在推拉力矩、闭门弹簧与阻尼作用下自由运动。
    Unlatched,
}

impl DoorLatchState {
    #[inline]
    const fn tag(self) -> u8 {
        match self {
            Self::Latched => 1,
            Self::Unlatched => 2,
        }
    }
}

/// 铰链门扇求解器输出事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HingeDoorEventKind {
    /// 推拉力矩达到解锁阈值，门闩解除锁合。
    LatchDisengaged,
    /// 门扇在低速下进入门闩锁合角度区间，门闩自动啮合。
    LatchEngaged,
    /// 门扇处于锁合状态且外部力矩未达到解锁阈值，被门闩抵挡。
    LatchResisted,
    /// 门扇运动路径上检测到障碍物阻挡并停止穿透。
    ObstructionDetected,
    /// 碰撞受阻力矩达到反推阈值，触发安全回弹脱离障碍物。
    SafeReboundTriggered,
    /// 门扇到达关闭限位（`0`）或最大开角限位（`max_open_angle_mrad`）。
    HingeLimitReached,
}

impl HingeDoorEventKind {
    #[inline]
    const fn tag(self) -> u8 {
        match self {
            Self::LatchDisengaged => 1,
            Self::LatchEngaged => 2,
            Self::LatchResisted => 3,
            Self::ObstructionDetected => 4,
            Self::SafeReboundTriggered => 5,
            Self::HingeLimitReached => 6,
        }
    }
}

/// 单条确定性门扇事件记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorEvent {
    /// 产生事件的仿真 tick 序号。
    pub tick: u64,
    /// 目标门扇标识。
    pub door_id: HingeDoorId,
    /// 事件类别。
    pub kind: HingeDoorEventKind,
    /// 事件发生时的门扇角度（毫弧度）。
    pub angle_mrad: i32,
    /// 事件发生后的门扇角速度（毫弧度/tick）。
    pub angular_velocity_mrad_per_tick: i32,
    /// 与事件关联的力矩读数（微牛米）。
    pub torque_u_nm: i64,
}

/// 铰链门闩力矩求解器错误类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HingeDoorSolverError {
    /// 求解器全局配置非法。
    InvalidConfig(&'static str),
    /// 门扇注册规格非法。
    InvalidDoorSpec(&'static str),
    /// 门扇 ID 重复注册。
    DuplicateDoor(HingeDoorId),
    /// 引用了未注册的门扇 ID。
    UnknownDoor(HingeDoorId),
    /// 注册门扇数量超出配置容量上限。
    DoorCapacityExceeded {
        /// 当前求解器允许的最大门扇数量。
        max_doors: usize,
    },
    /// 单 tick 步进输入非法。
    InvalidStepInput(&'static str),
}

impl fmt::Display for HingeDoorSolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid hinge door solver config: {msg}"),
            Self::InvalidDoorSpec(msg) => write!(f, "invalid hinge door spec: {msg}"),
            Self::DuplicateDoor(id) => write!(f, "duplicate hinge door id: {}", id.0),
            Self::UnknownDoor(id) => write!(f, "unknown hinge door id: {}", id.0),
            Self::DoorCapacityExceeded { max_doors } => {
                write!(f, "hinge door capacity exceeded (max_doors={max_doors})")
            }
            Self::InvalidStepInput(msg) => write!(f, "invalid hinge door step input: {msg}"),
        }
    }
}

impl std::error::Error for HingeDoorSolverError {}

/// 铰链门闩力矩求解器全局配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorSolverConfig {
    /// 允许同时管理的最大门扇数量。
    pub max_doors: usize,
    /// 内部滚动事件日志最大保留条数。
    pub max_event_log_len: usize,
}

impl Default for HingeDoorSolverConfig {
    fn default() -> Self {
        Self {
            max_doors: DEFAULT_MAX_DOORS,
            max_event_log_len: DEFAULT_HINGE_DOOR_MAX_EVENT_LOG_LEN,
        }
    }
}

/// 单个铰链门扇的物理与门闩静态规格。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorSpec {
    /// 门扇唯一标识。
    pub id: HingeDoorId,
    /// 最大开角（毫弧度，必须 `> 0`）。
    pub max_open_angle_mrad: i32,
    /// 门闩锁合角度区间下界（毫弧度，`>= 0`）。
    pub latch_min_angle_mrad: i32,
    /// 门闩锁合角度区间上界（毫弧度，`>= latch_min_angle_mrad` 且 `< max_open_angle_mrad`）。
    pub latch_max_angle_mrad: i32,
    /// 门闩自动啮合允许的最大角速度幅值（毫弧度/tick）。
    pub latch_max_engage_speed_mrad_per_tick: u32,
    /// 解除门闩锁合所需的最小开门力矩阈值（微牛米，必须 `> 0`）。
    pub unlock_torque_threshold_u_nm: u64,
    /// 闭门回位弹簧刚度（微牛米/毫弧度）。
    pub spring_stiffness_u_nm_per_mrad: u64,
    /// 铰链粘性阻尼系数（微牛米 / (毫弧度/tick)）。
    pub damping_u_nm_per_mrad_tick: u64,
    /// 碰撞受阻触发安全回弹的反推力矩阈值（微牛米，必须 `> 0`）。
    pub obstruction_reverse_torque_threshold_u_nm: u64,
    /// 门扇等效转动惯量（微牛米 / (毫弧度/tick^2)，必须 `> 0`）。
    pub inertia_u_nm_per_mrad_tick2: u64,
    /// 回弹恢复系数（万分比，`0..=10_000`）。
    pub rebound_restitution_bps: u16,
    /// 安全回弹最小脱离角速度（毫弧度/tick）。
    pub safe_rebound_min_speed_mrad_per_tick: u32,
    /// 门扇角速度绝对值上限（毫弧度/tick，必须 `> 0`）。
    pub max_angular_speed_mrad_per_tick: u32,
    /// 初始角度（毫弧度，`0..=max_open_angle_mrad`）。
    pub initial_angle_mrad: i32,
    /// 初始角速度（毫弧度/tick）。
    pub initial_angular_velocity_mrad_per_tick: i32,
    /// 初始是否处于门闩锁合状态。
    pub initially_latched: bool,
}

impl HingeDoorSpec {
    /// 以默认标准参数构造指定 ID 的闭门锁合门扇规格。
    #[must_use]
    pub const fn standard(id: HingeDoorId) -> Self {
        Self {
            id,
            max_open_angle_mrad: DEFAULT_MAX_OPEN_ANGLE_MRAD,
            latch_min_angle_mrad: DEFAULT_LATCH_MIN_ANGLE_MRAD,
            latch_max_angle_mrad: DEFAULT_LATCH_MAX_ANGLE_MRAD,
            latch_max_engage_speed_mrad_per_tick: DEFAULT_LATCH_MAX_ENGAGE_SPEED_MRAD_PER_TICK,
            unlock_torque_threshold_u_nm: DEFAULT_UNLOCK_TORQUE_THRESHOLD_U_NM,
            spring_stiffness_u_nm_per_mrad: DEFAULT_SPRING_STIFFNESS_U_NM_PER_MRAD,
            damping_u_nm_per_mrad_tick: DEFAULT_DAMPING_U_NM_PER_MRAD_TICK,
            obstruction_reverse_torque_threshold_u_nm:
                DEFAULT_OBSTRUCTION_REVERSE_TORQUE_THRESHOLD_U_NM,
            inertia_u_nm_per_mrad_tick2: DEFAULT_INERTIA_U_NM_PER_MRAD_TICK2,
            rebound_restitution_bps: DEFAULT_REBOUND_RESTITUTION_BPS,
            safe_rebound_min_speed_mrad_per_tick: DEFAULT_SAFE_REBOUND_MIN_SPEED_MRAD_PER_TICK,
            max_angular_speed_mrad_per_tick: DEFAULT_MAX_ANGULAR_SPEED_MRAD_PER_TICK,
            initial_angle_mrad: 0,
            initial_angular_velocity_mrad_per_tick: 0,
            initially_latched: true,
        }
    }
}

/// 单个铰链门扇的运行时物理状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorState {
    /// 门扇唯一标识。
    pub id: HingeDoorId,
    /// 当前开合角度（毫弧度，`0` 表示完全关闭）。
    pub angle_mrad: i32,
    /// 当前角速度（毫弧度/tick，正值表示开启方向，负值表示闭合方向）。
    pub angular_velocity_mrad_per_tick: i32,
    /// 当前门闩锁扣状态。
    pub latch_state: DoorLatchState,
    /// 本 tick 是否处于碰撞受阻状态。
    pub obstructed: bool,
    /// 最近一次步进施加的外部推拉力矩（微牛米）。
    pub last_applied_torque_u_nm: i64,
    /// 最近一次步进计算的闭门弹簧力矩（微牛米）。
    pub last_spring_torque_u_nm: i64,
    /// 最近一次步进计算的铰链阻尼力矩（微牛米）。
    pub last_damping_torque_u_nm: i64,
    /// 最近一次步进合成的净力矩（微牛米）。
    pub last_net_torque_u_nm: i64,
    /// 最近一次触发阻挡的障碍物接触角度（毫弧度）。
    pub last_obstruction_angle_mrad: Option<i32>,
    /// 累计安全回弹次数。
    pub rebound_count: u64,
    /// 累计门闩状态切换（啮合/解锁）次数。
    pub latch_cycle_count: u64,
}

/// 单 tick 障碍物碰撞受阻输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorObstructionInput {
    /// 障碍物阻挡门扇的接触角度（毫弧度，必须在 `0..=max_open_angle_mrad`）。
    pub contact_angle_mrad: i32,
    /// 障碍物反推阻力力矩幅值（微牛米）。
    pub resistance_torque_u_nm: u64,
}

/// 单扇门在单个 tick 内的外部推拉与受阻输入。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorTickInput {
    /// 施加于门扇的外部推拉力矩（微牛米，正值推开，负值拉合）。
    pub applied_torque_u_nm: i64,
    /// 可选的障碍物碰撞接触采样。
    pub obstruction: Option<DoorObstructionInput>,
}

/// 单 tick 全门扇确定性步进输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorStepInput {
    /// 按门扇 ID 升序排列的外部输入映射；未列出的已注册门扇默认零外部力矩且无阻挡。
    pub door_inputs: BTreeMap<HingeDoorId, DoorTickInput>,
}

impl HingeDoorStepInput {
    /// 创建空的步进输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 链式设置指定门扇的完整输入。
    #[must_use]
    pub fn with_door_input(mut self, id: HingeDoorId, input: DoorTickInput) -> Self {
        self.door_inputs.insert(id, input);
        self
    }

    /// 链式设置指定门扇的外部推拉力矩（无障碍物阻挡）。
    #[must_use]
    pub fn with_torque(mut self, id: HingeDoorId, applied_torque_u_nm: i64) -> Self {
        self.door_inputs.insert(
            id,
            DoorTickInput {
                applied_torque_u_nm,
                obstruction: None,
            },
        );
        self
    }
}

/// 单扇门在单个 tick 步进后的确定性结果摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorStepOutcome {
    /// 目标门扇标识。
    pub door_id: HingeDoorId,
    /// 步进后的开合角度（毫弧度）。
    pub angle_mrad: i32,
    /// 步进后的角速度（毫弧度/tick）。
    pub angular_velocity_mrad_per_tick: i32,
    /// 步进后的门闩状态。
    pub latch_state: DoorLatchState,
    /// 本 tick 是否触发碰撞受阻。
    pub obstructed: bool,
    /// 本 tick 是否触发安全回弹。
    pub rebounded: bool,
    /// 本 tick 生效的净力矩（微牛米）。
    pub net_torque_u_nm: i64,
}

/// 单 tick 步进完整确定性报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorStepReport {
    /// 步进完成后的仿真 tick 序号。
    pub tick: u64,
    /// 按门扇 ID 升序排列的步进结果。
    pub outcomes: BTreeMap<HingeDoorId, DoorStepOutcome>,
    /// 本 tick 产生的确定性事件列表（按门扇 ID 升序与因果顺序排列）。
    pub events: Vec<HingeDoorEvent>,
    /// 步进完成后的域分离 BLAKE3 状态摘要。
    pub state_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct DoorRecord {
    spec: HingeDoorSpec,
    state: HingeDoorState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HingeDoorPieSnapshot {
    config: HingeDoorSolverConfig,
    doors: BTreeMap<HingeDoorId, DoorRecord>,
    obstructed_doors: BTreeSet<HingeDoorId>,
    tick: u64,
    event_log: Vec<HingeDoorEvent>,
    last_report: Option<HingeDoorStepReport>,
}

/// 确定性铰链门闩力矩与阻尼闭门求解器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HingeDoorLatchTorqueSolver {
    config: HingeDoorSolverConfig,
    doors: BTreeMap<HingeDoorId, DoorRecord>,
    obstructed_doors: BTreeSet<HingeDoorId>,
    tick: u64,
    event_log: Vec<HingeDoorEvent>,
    last_report: Option<HingeDoorStepReport>,
    pie_snapshot: Option<HingeDoorPieSnapshot>,
}

impl Default for HingeDoorLatchTorqueSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl HingeDoorLatchTorqueSolver {
    /// 使用默认配置创建空求解器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: HingeDoorSolverConfig::default(),
            doors: BTreeMap::new(),
            obstructed_doors: BTreeSet::new(),
            tick: 0,
            event_log: Vec::new(),
            last_report: None,
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建空求解器。
    ///
    /// # Errors
    /// 当配置中 `max_doors == 0` 或 `max_event_log_len == 0` 时返回 [`HingeDoorSolverError::InvalidConfig`]。
    pub fn with_config(config: HingeDoorSolverConfig) -> Result<Self, HingeDoorSolverError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            doors: BTreeMap::new(),
            obstructed_doors: BTreeSet::new(),
            tick: 0,
            event_log: Vec::new(),
            last_report: None,
            pie_snapshot: None,
        })
    }

    /// 获取当前求解器配置。
    #[must_use]
    pub const fn config(&self) -> HingeDoorSolverConfig {
        self.config
    }

    /// 获取已完成的仿真 tick 序号。
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    /// 获取当前已注册门扇数量。
    #[must_use]
    pub fn door_count(&self) -> usize {
        self.doors.len()
    }

    /// 注册一扇新的铰链门。
    ///
    /// # Errors
    /// 当门扇规格非法、ID 重复或超出 `max_doors` 容量时返回对应错误。
    pub fn register_door(&mut self, spec: HingeDoorSpec) -> Result<(), HingeDoorSolverError> {
        validate_door_spec(&spec)?;
        if self.doors.contains_key(&spec.id) {
            return Err(HingeDoorSolverError::DuplicateDoor(spec.id));
        }
        if self.doors.len() >= self.config.max_doors {
            return Err(HingeDoorSolverError::DoorCapacityExceeded {
                max_doors: self.config.max_doors,
            });
        }
        let state = HingeDoorState {
            id: spec.id,
            angle_mrad: spec.initial_angle_mrad,
            angular_velocity_mrad_per_tick: spec.initial_angular_velocity_mrad_per_tick,
            latch_state: if spec.initially_latched {
                DoorLatchState::Latched
            } else {
                DoorLatchState::Unlatched
            },
            obstructed: false,
            last_applied_torque_u_nm: 0,
            last_spring_torque_u_nm: 0,
            last_damping_torque_u_nm: 0,
            last_net_torque_u_nm: 0,
            last_obstruction_angle_mrad: None,
            rebound_count: 0,
            latch_cycle_count: 0,
        };
        self.doors.insert(spec.id, DoorRecord { spec, state });
        Ok(())
    }

    /// 注销指定门扇并返回其最后状态。
    ///
    /// # Errors
    /// 当门扇不存在时返回 [`HingeDoorSolverError::UnknownDoor`]。
    pub fn unregister_door(
        &mut self,
        id: HingeDoorId,
    ) -> Result<HingeDoorState, HingeDoorSolverError> {
        let Some(record) = self.doors.remove(&id) else {
            return Err(HingeDoorSolverError::UnknownDoor(id));
        };
        self.obstructed_doors.remove(&id);
        Ok(record.state)
    }

    /// 查询指定门扇的注册规格。
    #[must_use]
    pub fn door_spec(&self, id: HingeDoorId) -> Option<&HingeDoorSpec> {
        self.doors.get(&id).map(|record| &record.spec)
    }

    /// 查询指定门扇的运行时状态。
    #[must_use]
    pub fn door_state(&self, id: HingeDoorId) -> Option<&HingeDoorState> {
        self.doors.get(&id).map(|record| &record.state)
    }

    /// 返回按升序排列的所有已注册门扇 ID 集合。
    #[must_use]
    pub fn door_ids(&self) -> BTreeSet<HingeDoorId> {
        self.doors.keys().copied().collect()
    }

    /// 返回最近一次步进处于碰撞受阻状态的门扇 ID 集合。
    #[must_use]
    pub const fn obstructed_doors(&self) -> &BTreeSet<HingeDoorId> {
        &self.obstructed_doors
    }

    /// 返回累计事件日志切片。
    #[must_use]
    pub fn event_log(&self) -> &[HingeDoorEvent] {
        &self.event_log
    }

    /// 返回最近一次步进的报告。
    #[must_use]
    pub const fn last_report(&self) -> Option<&HingeDoorStepReport> {
        self.last_report.as_ref()
    }

    /// 执行单个确定性仿真 tick。
    ///
    /// 输入校验在状态修改之前完成：若引用了未知门扇或提供了越界障碍角度，则直接返回错误并保持状态不变。
    ///
    /// # Errors
    /// 当输入引用未注册门扇或障碍物接触角度超出门扇 `[0, max_open_angle_mrad]` 区间时返回错误。
    pub fn step(
        &mut self,
        input: &HingeDoorStepInput,
    ) -> Result<HingeDoorStepReport, HingeDoorSolverError> {
        for (&door_id, tick_input) in &input.door_inputs {
            let Some(record) = self.doors.get(&door_id) else {
                return Err(HingeDoorSolverError::UnknownDoor(door_id));
            };
            if let Some(obs) = tick_input.obstruction
                && (obs.contact_angle_mrad < 0
                    || obs.contact_angle_mrad > record.spec.max_open_angle_mrad)
            {
                return Err(HingeDoorSolverError::InvalidStepInput(
                    "obstruction contact_angle_mrad must be within 0..=max_open_angle_mrad",
                ));
            }
        }

        self.tick = self.tick.saturating_add(1);
        let current_tick = self.tick;
        self.obstructed_doors.clear();

        let mut outcomes = BTreeMap::new();
        let mut tick_events = Vec::new();

        for (&door_id, record) in &mut self.doors {
            let tick_input = input.door_inputs.get(&door_id).copied().unwrap_or_default();
            let outcome = step_single_door(
                current_tick,
                &record.spec,
                &mut record.state,
                tick_input,
                &mut tick_events,
            );
            if outcome.obstructed {
                self.obstructed_doors.insert(door_id);
            }
            outcomes.insert(door_id, outcome);
        }

        self.event_log.extend_from_slice(&tick_events);
        if self.event_log.len() > self.config.max_event_log_len {
            let overflow = self.event_log.len() - self.config.max_event_log_len;
            self.event_log.drain(..overflow);
        }

        let state_digest = self.state_digest();
        let report = HingeDoorStepReport {
            tick: current_tick,
            outcomes,
            events: tick_events,
            state_digest,
        };
        self.last_report = Some(report.clone());
        Ok(report)
    }

    /// 计算当前全部状态的域分离 BLAKE3 确定性摘要。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(HINGE_DOOR_LATCH_TORQUE_SOLVER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_doors as u64);
        hasher.write_u64(self.config.max_event_log_len as u64);
        hasher.write_u64(self.tick);

        hasher.write_u64(self.doors.len() as u64);
        for (&door_id, record) in &self.doors {
            hasher.write_u64(door_id.0);
            hash_door_spec(&mut hasher, &record.spec);
            hash_door_state(&mut hasher, &record.state);
        }

        hasher.write_u64(self.obstructed_doors.len() as u64);
        for &door_id in &self.obstructed_doors {
            hasher.write_u64(door_id.0);
        }

        hasher.write_u64(self.event_log.len() as u64);
        for event in &self.event_log {
            hash_door_event(&mut hasher, event);
        }

        hasher.finalize()
    }

    /// 计算当前全部状态的域分离 BLAKE3 确定性哈希（与 [`Self::state_digest`] 等价）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    /// 返回十六进制编码的 BLAKE3 状态摘要字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    /// 清空全部已注册门扇与运行时状态，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.doors.clear();
        self.obstructed_doors.clear();
        self.tick = 0;
        self.event_log.clear();
        self.last_report = None;
    }
}

impl PieParticipant for HingeDoorLatchTorqueSolver {
    fn participant_name(&self) -> &'static str {
        "physics.hinge_door_latch_torque_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(HingeDoorPieSnapshot {
            config: self.config,
            doors: self.doors.clone(),
            obstructed_doors: self.obstructed_doors.clone(),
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
            self.doors = snapshot.doors;
            self.obstructed_doors = snapshot.obstructed_doors;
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

fn step_single_door(
    tick: u64,
    spec: &HingeDoorSpec,
    state: &mut HingeDoorState,
    tick_input: DoorTickInput,
    events: &mut Vec<HingeDoorEvent>,
) -> DoorStepOutcome {
    state.obstructed = false;
    state.last_obstruction_angle_mrad = None;
    state.last_applied_torque_u_nm = tick_input.applied_torque_u_nm;

    let mut just_unlatched = false;
    let mut effective_applied_torque = i128::from(tick_input.applied_torque_u_nm);

    if state.latch_state == DoorLatchState::Latched {
        let unlock_threshold = i128::from(spec.unlock_torque_threshold_u_nm);
        if effective_applied_torque >= unlock_threshold {
            state.latch_state = DoorLatchState::Unlatched;
            state.latch_cycle_count = state.latch_cycle_count.saturating_add(1);
            just_unlatched = true;
            effective_applied_torque -= unlock_threshold;
            events.push(HingeDoorEvent {
                tick,
                door_id: spec.id,
                kind: HingeDoorEventKind::LatchDisengaged,
                angle_mrad: state.angle_mrad,
                angular_velocity_mrad_per_tick: state.angular_velocity_mrad_per_tick,
                torque_u_nm: tick_input.applied_torque_u_nm,
            });
        } else {
            state.angular_velocity_mrad_per_tick = 0;
            state.last_spring_torque_u_nm = 0;
            state.last_damping_torque_u_nm = 0;
            state.last_net_torque_u_nm = 0;
            if tick_input.applied_torque_u_nm != 0 {
                events.push(HingeDoorEvent {
                    tick,
                    door_id: spec.id,
                    kind: HingeDoorEventKind::LatchResisted,
                    angle_mrad: state.angle_mrad,
                    angular_velocity_mrad_per_tick: 0,
                    torque_u_nm: tick_input.applied_torque_u_nm,
                });
            }
            return DoorStepOutcome {
                door_id: spec.id,
                angle_mrad: state.angle_mrad,
                angular_velocity_mrad_per_tick: 0,
                latch_state: DoorLatchState::Latched,
                obstructed: false,
                rebounded: false,
                net_torque_u_nm: 0,
            };
        }
    }

    let spring_torque =
        -i128::from(state.angle_mrad) * i128::from(spec.spring_stiffness_u_nm_per_mrad);
    let damping_torque = -i128::from(state.angular_velocity_mrad_per_tick)
        * i128::from(spec.damping_u_nm_per_mrad_tick);
    let net_torque = effective_applied_torque + spring_torque + damping_torque;

    let inertia = i128::from(spec.inertia_u_nm_per_mrad_tick2);
    let angular_accel = net_torque / inertia;

    let max_speed = i128::from(spec.max_angular_speed_mrad_per_tick);
    let mut next_vel = (i128::from(state.angular_velocity_mrad_per_tick) + angular_accel)
        .clamp(-max_speed, max_speed) as i32;

    let prev_angle = state.angle_mrad;
    let mut next_angle = prev_angle.saturating_add(next_vel);
    let mut obstructed = false;
    let mut rebounded = false;

    if let Some(obs) = tick_input.obstruction {
        let blocked_dir = if prev_angle <= obs.contact_angle_mrad
            && (next_angle >= obs.contact_angle_mrad
                || (prev_angle == obs.contact_angle_mrad && net_torque > 0))
        {
            1_i8
        } else if prev_angle >= obs.contact_angle_mrad
            && (next_angle <= obs.contact_angle_mrad
                || (prev_angle == obs.contact_angle_mrad && net_torque < 0))
        {
            -1_i8
        } else {
            0_i8
        };

        if blocked_dir != 0 {
            obstructed = true;
            state.obstructed = true;
            state.last_obstruction_angle_mrad = Some(obs.contact_angle_mrad);
            next_angle = obs.contact_angle_mrad;

            let push_effort_u_nm = net_torque.unsigned_abs().min(u128::from(u64::MAX)) as u64;
            let trigger_torque_u_nm = obs.resistance_torque_u_nm.max(push_effort_u_nm);

            events.push(HingeDoorEvent {
                tick,
                door_id: spec.id,
                kind: HingeDoorEventKind::ObstructionDetected,
                angle_mrad: next_angle,
                angular_velocity_mrad_per_tick: next_vel,
                torque_u_nm: clamp_i128_to_i64(i128::from(trigger_torque_u_nm)),
            });

            if trigger_torque_u_nm >= spec.obstruction_reverse_torque_threshold_u_nm {
                rebounded = true;
                state.rebound_count = state.rebound_count.saturating_add(1);
                let impact_speed = next_vel.unsigned_abs();
                let scaled_speed = ((u64::from(impact_speed)
                    * u64::from(spec.rebound_restitution_bps))
                    / u64::from(HINGE_DOOR_BPS_SCALE)) as u32;
                let rebound_speed = scaled_speed
                    .max(spec.safe_rebound_min_speed_mrad_per_tick)
                    .min(spec.max_angular_speed_mrad_per_tick);
                next_vel = if blocked_dir > 0 {
                    -(rebound_speed as i32)
                } else {
                    rebound_speed as i32
                };
                events.push(HingeDoorEvent {
                    tick,
                    door_id: spec.id,
                    kind: HingeDoorEventKind::SafeReboundTriggered,
                    angle_mrad: next_angle,
                    angular_velocity_mrad_per_tick: next_vel,
                    torque_u_nm: clamp_i128_to_i64(i128::from(trigger_torque_u_nm)),
                });
            } else {
                next_vel = 0;
            }
        }
    }

    if next_angle <= 0 {
        next_angle = 0;
        if next_vel < 0 {
            let impact_speed = next_vel.unsigned_abs();
            if impact_speed > spec.latch_max_engage_speed_mrad_per_tick
                && spec.rebound_restitution_bps > 0
            {
                let bounce_speed = ((u64::from(impact_speed)
                    * u64::from(spec.rebound_restitution_bps))
                    / u64::from(HINGE_DOOR_BPS_SCALE)) as u32;
                next_vel = bounce_speed.min(spec.max_angular_speed_mrad_per_tick) as i32;
            } else {
                next_vel = 0;
            }
            events.push(HingeDoorEvent {
                tick,
                door_id: spec.id,
                kind: HingeDoorEventKind::HingeLimitReached,
                angle_mrad: 0,
                angular_velocity_mrad_per_tick: next_vel,
                torque_u_nm: clamp_i128_to_i64(net_torque),
            });
        }
    } else if next_angle >= spec.max_open_angle_mrad {
        next_angle = spec.max_open_angle_mrad;
        if next_vel > 0 {
            next_vel = 0;
            events.push(HingeDoorEvent {
                tick,
                door_id: spec.id,
                kind: HingeDoorEventKind::HingeLimitReached,
                angle_mrad: spec.max_open_angle_mrad,
                angular_velocity_mrad_per_tick: 0,
                torque_u_nm: clamp_i128_to_i64(net_torque),
            });
        }
    }

    let in_latch_zone =
        next_angle >= spec.latch_min_angle_mrad && next_angle <= spec.latch_max_angle_mrad;
    let hold_open_unlock =
        i128::from(tick_input.applied_torque_u_nm) >= i128::from(spec.unlock_torque_threshold_u_nm);
    if !just_unlatched
        && !rebounded
        && !obstructed
        && in_latch_zone
        && next_vel <= 0
        && next_vel.unsigned_abs() <= spec.latch_max_engage_speed_mrad_per_tick
        && !hold_open_unlock
    {
        state.latch_state = DoorLatchState::Latched;
        state.latch_cycle_count = state.latch_cycle_count.saturating_add(1);
        next_vel = 0;
        events.push(HingeDoorEvent {
            tick,
            door_id: spec.id,
            kind: HingeDoorEventKind::LatchEngaged,
            angle_mrad: next_angle,
            angular_velocity_mrad_per_tick: 0,
            torque_u_nm: clamp_i128_to_i64(net_torque),
        });
    }

    let spring_i64 = clamp_i128_to_i64(spring_torque);
    let damping_i64 = clamp_i128_to_i64(damping_torque);
    let net_i64 = clamp_i128_to_i64(net_torque);

    state.angle_mrad = next_angle;
    state.angular_velocity_mrad_per_tick = next_vel;
    state.last_spring_torque_u_nm = spring_i64;
    state.last_damping_torque_u_nm = damping_i64;
    state.last_net_torque_u_nm = net_i64;

    DoorStepOutcome {
        door_id: spec.id,
        angle_mrad: state.angle_mrad,
        angular_velocity_mrad_per_tick: state.angular_velocity_mrad_per_tick,
        latch_state: state.latch_state,
        obstructed,
        rebounded,
        net_torque_u_nm: net_i64,
    }
}

fn validate_config(config: &HingeDoorSolverConfig) -> Result<(), HingeDoorSolverError> {
    if config.max_doors == 0 {
        return Err(HingeDoorSolverError::InvalidConfig(
            "max_doors must be greater than zero",
        ));
    }
    if config.max_event_log_len == 0 {
        return Err(HingeDoorSolverError::InvalidConfig(
            "max_event_log_len must be greater than zero",
        ));
    }
    Ok(())
}

fn validate_door_spec(spec: &HingeDoorSpec) -> Result<(), HingeDoorSolverError> {
    if spec.max_open_angle_mrad <= 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "max_open_angle_mrad must be positive",
        ));
    }
    if spec.latch_min_angle_mrad < 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "latch_min_angle_mrad must be non-negative",
        ));
    }
    if spec.latch_max_angle_mrad < spec.latch_min_angle_mrad {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "latch_max_angle_mrad must be >= latch_min_angle_mrad",
        ));
    }
    if spec.latch_max_angle_mrad >= spec.max_open_angle_mrad {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "latch_max_angle_mrad must be < max_open_angle_mrad",
        ));
    }
    if spec.unlock_torque_threshold_u_nm == 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "unlock_torque_threshold_u_nm must be positive",
        ));
    }
    if spec.obstruction_reverse_torque_threshold_u_nm == 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "obstruction_reverse_torque_threshold_u_nm must be positive",
        ));
    }
    if spec.inertia_u_nm_per_mrad_tick2 == 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "inertia_u_nm_per_mrad_tick2 must be positive",
        ));
    }
    if u32::from(spec.rebound_restitution_bps) > HINGE_DOOR_BPS_SCALE {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "rebound_restitution_bps must be <= 10_000",
        ));
    }
    if spec.max_angular_speed_mrad_per_tick == 0 {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "max_angular_speed_mrad_per_tick must be positive",
        ));
    }
    if spec.initial_angle_mrad < 0 || spec.initial_angle_mrad > spec.max_open_angle_mrad {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "initial_angle_mrad must be within 0..=max_open_angle_mrad",
        ));
    }
    if spec.initial_angular_velocity_mrad_per_tick.unsigned_abs()
        > spec.max_angular_speed_mrad_per_tick
    {
        return Err(HingeDoorSolverError::InvalidDoorSpec(
            "initial_angular_velocity_mrad_per_tick exceeds max_angular_speed_mrad_per_tick",
        ));
    }
    if spec.initially_latched {
        if spec.initial_angle_mrad < spec.latch_min_angle_mrad
            || spec.initial_angle_mrad > spec.latch_max_angle_mrad
        {
            return Err(HingeDoorSolverError::InvalidDoorSpec(
                "initially_latched door must start inside latch angle range",
            ));
        }
        if spec.initial_angular_velocity_mrad_per_tick != 0 {
            return Err(HingeDoorSolverError::InvalidDoorSpec(
                "initially_latched door must start with zero angular velocity",
            ));
        }
    }
    Ok(())
}

#[inline]
fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn hash_door_spec(hasher: &mut Blake3Hasher, spec: &HingeDoorSpec) {
    hasher.write_u64(spec.id.0);
    hasher.write_bytes(&spec.max_open_angle_mrad.to_le_bytes());
    hasher.write_bytes(&spec.latch_min_angle_mrad.to_le_bytes());
    hasher.write_bytes(&spec.latch_max_angle_mrad.to_le_bytes());
    hasher.write_u32(spec.latch_max_engage_speed_mrad_per_tick);
    hasher.write_u64(spec.unlock_torque_threshold_u_nm);
    hasher.write_u64(spec.spring_stiffness_u_nm_per_mrad);
    hasher.write_u64(spec.damping_u_nm_per_mrad_tick);
    hasher.write_u64(spec.obstruction_reverse_torque_threshold_u_nm);
    hasher.write_u64(spec.inertia_u_nm_per_mrad_tick2);
    hasher.write_bytes(&spec.rebound_restitution_bps.to_le_bytes());
    hasher.write_u32(spec.safe_rebound_min_speed_mrad_per_tick);
    hasher.write_u32(spec.max_angular_speed_mrad_per_tick);
    hasher.write_bytes(&spec.initial_angle_mrad.to_le_bytes());
    hasher.write_bytes(&spec.initial_angular_velocity_mrad_per_tick.to_le_bytes());
    hasher.write_bytes(&[u8::from(spec.initially_latched)]);
}

fn hash_door_state(hasher: &mut Blake3Hasher, state: &HingeDoorState) {
    hasher.write_u64(state.id.0);
    hasher.write_bytes(&state.angle_mrad.to_le_bytes());
    hasher.write_bytes(&state.angular_velocity_mrad_per_tick.to_le_bytes());
    hasher.write_bytes(&[state.latch_state.tag()]);
    hasher.write_bytes(&[u8::from(state.obstructed)]);
    hasher.write_bytes(&state.last_applied_torque_u_nm.to_le_bytes());
    hasher.write_bytes(&state.last_spring_torque_u_nm.to_le_bytes());
    hasher.write_bytes(&state.last_damping_torque_u_nm.to_le_bytes());
    hasher.write_bytes(&state.last_net_torque_u_nm.to_le_bytes());
    match state.last_obstruction_angle_mrad {
        Some(angle) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&angle.to_le_bytes());
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hasher.write_u64(state.rebound_count);
    hasher.write_u64(state.latch_cycle_count);
}

fn hash_door_event(hasher: &mut Blake3Hasher, event: &HingeDoorEvent) {
    hasher.write_u64(event.tick);
    hasher.write_u64(event.door_id.0);
    hasher.write_bytes(&[event.kind.tag()]);
    hasher.write_bytes(&event.angle_mrad.to_le_bytes());
    hasher.write_bytes(&event.angular_velocity_mrad_per_tick.to_le_bytes());
    hasher.write_bytes(&event.torque_u_nm.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_spec_validation_rejects_invalid_parameters() {
        assert!(matches!(
            HingeDoorLatchTorqueSolver::with_config(HingeDoorSolverConfig {
                max_doors: 0,
                ..HingeDoorSolverConfig::default()
            }),
            Err(HingeDoorSolverError::InvalidConfig(_))
        ));

        let mut solver = HingeDoorLatchTorqueSolver::new();
        let bad_spec = HingeDoorSpec {
            latch_max_angle_mrad: 2_000,
            ..HingeDoorSpec::standard(HingeDoorId(1))
        };
        assert!(matches!(
            solver.register_door(bad_spec),
            Err(HingeDoorSolverError::InvalidDoorSpec(_))
        ));

        let bad_latched = HingeDoorSpec {
            initial_angle_mrad: 200,
            initially_latched: true,
            ..HingeDoorSpec::standard(HingeDoorId(2))
        };
        assert!(matches!(
            solver.register_door(bad_latched),
            Err(HingeDoorSolverError::InvalidDoorSpec(_))
        ));
    }

    #[test]
    fn latched_door_resists_below_threshold_and_unlocks_at_threshold() {
        let mut solver = HingeDoorLatchTorqueSolver::new();
        solver
            .register_door(HingeDoorSpec::standard(HingeDoorId(1)))
            .expect("register standard door");

        let r1 = solver
            .step(&HingeDoorStepInput::new().with_torque(HingeDoorId(1), 100_000))
            .expect("step below unlock threshold");
        assert_eq!(
            r1.outcomes[&HingeDoorId(1)].latch_state,
            DoorLatchState::Latched
        );
        assert_eq!(r1.outcomes[&HingeDoorId(1)].angle_mrad, 0);
        assert!(
            r1.events
                .iter()
                .any(|e| e.kind == HingeDoorEventKind::LatchResisted)
        );

        let r2 = solver
            .step(&HingeDoorStepInput::new().with_torque(HingeDoorId(1), 350_000))
            .expect("step above unlock threshold");
        assert_eq!(
            r2.outcomes[&HingeDoorId(1)].latch_state,
            DoorLatchState::Unlatched
        );
        assert!(r2.outcomes[&HingeDoorId(1)].angle_mrad > 0);
        assert!(
            r2.events
                .iter()
                .any(|e| e.kind == HingeDoorEventKind::LatchDisengaged)
        );
    }

    #[test]
    fn spring_damper_closes_door_and_auto_latches() {
        let mut solver = HingeDoorLatchTorqueSolver::new();
        let spec = HingeDoorSpec {
            initial_angle_mrad: 600,
            initially_latched: false,
            ..HingeDoorSpec::standard(HingeDoorId(7))
        };
        solver.register_door(spec).expect("register open door");

        let mut latched_tick = None;
        for _ in 0..300 {
            let report = solver.step(&HingeDoorStepInput::new()).expect("step");
            if report
                .events
                .iter()
                .any(|e| e.kind == HingeDoorEventKind::LatchEngaged)
            {
                latched_tick = Some(report.tick);
                break;
            }
        }
        assert!(
            latched_tick.is_some(),
            "door must auto-latch under spring-damper"
        );
        let state = solver.door_state(HingeDoorId(7)).expect("door state");
        assert_eq!(state.latch_state, DoorLatchState::Latched);
        assert_eq!(state.angular_velocity_mrad_per_tick, 0);
    }
}
