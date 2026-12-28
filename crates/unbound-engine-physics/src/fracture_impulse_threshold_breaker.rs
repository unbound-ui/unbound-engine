//! 确定性刚体断裂冲量阈值与碎片预算仲裁器。
//!
//! 本模块全程采用纯整数与万分比定点数运算，在固定仿真步内评估刚体冲击冲量、
//! 推进累积损伤、判定单次超阈值或累积损伤触发的断裂拆分子碎片，并在超出全局
//! `max_active_fragments` 预算时按确定性优先级执行淘汰或降级。
//! 严禁浮点运算与非确定性哈希集合，所有状态均支持域隔离 BLAKE3 哈希与 PIE 快照回滚。

use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 确定性刚体断裂冲量阈值仲裁器的 BLAKE3 状态哈希域隔离前缀。
pub const FRACTURE_IMPULSE_THRESHOLD_BREAKER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.fracture_impulse_threshold_breaker.v1";

/// 万分比定点数基准刻度（`10_000` 表示 100.00%）。
pub const FRACTURE_BPS_SCALE: u32 = 10_000;

/// 默认全局活跃碎片预算上限。
pub const DEFAULT_MAX_ACTIVE_FRAGMENTS: usize = 256;

/// 默认事件日志环形缓冲区最大保留条数。
pub const DEFAULT_MAX_EVENT_LOG_LEN: usize = 512;

/// 默认允许分裂的最大碎片层级（超过该层级的碎片不再继续拆分）。
pub const DEFAULT_MAX_FRACTURE_TIER: u8 = 3;

/// 默认触发累积损伤所需的最低冲量占比万分比（`2_000` = 20% 阈值，低于此值视为弹性吸收）。
pub const DEFAULT_MIN_IMPULSE_TO_DAMAGE_BPS: u32 = 2_000;

/// 默认冲量转累积损伤的缩放比例万分比（`10_000` = 1:1）。
pub const DEFAULT_DAMAGE_SCALE_BPS: u32 = 10_000;

/// 默认子碎片继承父刚体抗冲击阈值的保留比例万分比（`6_500` = 65%）。
pub const DEFAULT_CHILD_THRESHOLD_RETENTION_BPS: u32 = 6_500;

/// 默认子碎片继承父刚体累积损伤上限的保留比例万分比（`6_000` = 60%）。
pub const DEFAULT_CHILD_DAMAGE_CAPACITY_RETENTION_BPS: u32 = 6_000;

/// 可破坏刚体唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct FractureBodyId(pub u64);

/// 断裂生成碎片的确定性唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct FragmentId(pub u64);

/// 刚体断裂冲量阈值与碎片预算仲裁器配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FractureBreakerConfig {
    /// 全局同时允许存在的最大活跃碎片数量。
    pub max_active_fragments: usize,
    /// 事件日志环形缓冲区的最大保留条数（`0` 表示不保留日志）。
    pub max_event_log_len: usize,
    /// 允许生成子碎片的最高碎片层级。
    pub max_fracture_tier: u8,
    /// 触发累积损伤的最低冲量占比（万分比，`0..=10_000`）。
    pub min_impulse_to_damage_bps: u32,
    /// 冲量换算为累积损伤的万分比系数（必须大于 `0`）。
    pub damage_scale_bps: u32,
    /// 自动注册次级可破坏子碎片时，抗冲击阈值的继承比例（万分比，`1..=10_000`）。
    pub child_threshold_retention_bps: u32,
    /// 自动注册次级可破坏子碎片时，累积损伤上限的继承比例（万分比，`1..=10_000`）。
    pub child_damage_capacity_retention_bps: u32,
}

impl Default for FractureBreakerConfig {
    fn default() -> Self {
        Self {
            max_active_fragments: DEFAULT_MAX_ACTIVE_FRAGMENTS,
            max_event_log_len: DEFAULT_MAX_EVENT_LOG_LEN,
            max_fracture_tier: DEFAULT_MAX_FRACTURE_TIER,
            min_impulse_to_damage_bps: DEFAULT_MIN_IMPULSE_TO_DAMAGE_BPS,
            damage_scale_bps: DEFAULT_DAMAGE_SCALE_BPS,
            child_threshold_retention_bps: DEFAULT_CHILD_THRESHOLD_RETENTION_BPS,
            child_damage_capacity_retention_bps: DEFAULT_CHILD_DAMAGE_CAPACITY_RETENTION_BPS,
        }
    }
}

/// 可破坏刚体的静态结构规格。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FracturableBodySpec {
    /// 刚体唯一标识符。
    pub id: FractureBodyId,
    /// 单次冲击立即触发断裂的冲量阈值（整数标度，例如纳牛·秒 / 毫牛·秒，必须大于 `0`）。
    pub impulse_threshold_ns: u64,
    /// 累积损伤触发断裂的上限（必须大于 `0`）。
    pub max_cumulative_damage: u64,
    /// 断裂时最多拆分的子碎片数量（必须大于等于 `1`）。
    pub max_splits: u16,
    /// 当前刚体所处的碎片层级（`0` 表示完整根刚体）。
    pub fragment_tier: u8,
    /// 碎片预算仲裁优先级（数值越大越不易被淘汰）。
    pub priority: u16,
    /// 刚体质量（克，必须大于 `0`）。
    pub mass_grams: u64,
    /// 是否将新生成的次级子碎片自动注册为下一层级可破坏刚体。
    pub auto_register_fragments: bool,
}

/// 已注册可破坏刚体的运行时状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FracturableBodyState {
    /// 刚体注册规格。
    pub spec: FracturableBodySpec,
    /// 归属的根刚体标识符（用于追踪级联断裂血缘）。
    pub root_body_id: FractureBodyId,
    /// 当前已累积损伤值。
    pub accumulated_damage: u64,
    /// 是否已经发生断裂。
    pub fractured: bool,
    /// 发生断裂时的仿真步编号。
    pub fractured_at_tick: Option<u64>,
    /// 累计承受的有效冲击次数。
    pub hit_count: u64,
    /// 最近一次承受的冲击冲量。
    pub last_impulse_ns: u64,
}

/// 单次冲击输入样本（纯整数表示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ImpulseSample {
    /// 受冲击的目标刚体标识符。
    pub body_id: FractureBodyId,
    /// 冲击冲量大小（整数标度）。
    pub impulse_ns: u64,
    /// 冲击接触点（毫米三维坐标）。
    pub impact_point_mm: [i64; 3],
    /// 冲击法线方向（万分比定点数三维向量）。
    pub impact_normal_bps: [i32; 3],
    /// 冲击来源标签（用于同 tick 内多冲击样本的确定性规范排序）。
    pub source_tag: u64,
}

/// 触发刚体断裂的原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FractureTriggerReason {
    /// 单次冲击冲量达到或超过 `impulse_threshold_ns`。
    SingleImpulseExceeded,
    /// 多次冲击累积损伤达到或超过 `max_cumulative_damage`。
    CumulativeDamageExceeded,
}

impl FractureTriggerReason {
    const fn discriminant(self) -> u8 {
        match self {
            Self::SingleImpulseExceeded => 1,
            Self::CumulativeDamageExceeded => 2,
        }
    }
}

/// 碎片被移除/淘汰的原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FragmentEvictionReason {
    /// 超出全局 `max_active_fragments` 预算上限时按确定性优先级淘汰。
    BudgetExceeded,
    /// 调用方主动销毁该碎片。
    ManualDespawn,
}

impl FragmentEvictionReason {
    const fn discriminant(self) -> u8 {
        match self {
            Self::BudgetExceeded => 1,
            Self::ManualDespawn => 2,
        }
    }
}

/// 全局碎片池中的活跃碎片记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFragment {
    /// 碎片唯一标识符。
    pub fragment_id: FragmentId,
    /// 直接父刚体标识符。
    pub parent_body_id: FractureBodyId,
    /// 原始根刚体标识符。
    pub root_body_id: FractureBodyId,
    /// 碎片层级（`parent.fragment_tier + 1`）。
    pub tier: u8,
    /// 在本次拆分中的确定性槽位索引（`0..splits`）。
    pub slot_index: u16,
    /// 碎片预算留存优先级（数值越高越优先保留）。
    pub priority: u16,
    /// 分配给该碎片的质量（克）。
    pub mass_grams: u64,
    /// 碎片生成时的仿真步编号。
    pub spawned_at_tick: u64,
    /// 分配给该碎片的平均冲击冲量份额。
    pub impulse_share_ns: u64,
    /// 触发断裂的接触点（毫米）。
    pub impact_point_mm: [i64; 3],
    /// 触发断裂的法线（万分比）。
    pub impact_normal_bps: [i32; 3],
}

/// 断裂仲裁器产生的结构化事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FractureEventKind {
    /// 冲击被刚体吸收（未立即断裂）。
    ImpulseAbsorbed {
        /// 受击刚体标识符。
        body_id: FractureBodyId,
        /// 本次冲击冲量。
        impulse_ns: u64,
        /// 本次折算增加的累积损伤。
        damage_added: u64,
        /// 更新后的总累积损伤。
        accumulated_damage: u64,
    },
    /// 刚体达到断裂条件并完成拆分仲裁。
    BodyFractured {
        /// 断裂刚体标识符。
        body_id: FractureBodyId,
        /// 触发断裂原因。
        reason: FractureTriggerReason,
        /// 触发本次断裂的冲击冲量。
        trigger_impulse_ns: u64,
        /// 断裂时的累积损伤值。
        accumulated_damage: u64,
        /// 实际成功生成的子碎片数量。
        spawned_fragments: u16,
        /// 因预算不足且优先级不足而被降级丢弃的子碎片数量。
        degraded_fragments: u16,
        /// 断裂刚体所处的原始层级。
        tier: u8,
    },
    /// 新碎片成功进入活跃碎片池。
    FragmentSpawned {
        /// 新碎片标识符。
        fragment_id: FragmentId,
        /// 父刚体标识符。
        parent_body_id: FractureBodyId,
        /// 新碎片层级。
        tier: u8,
        /// 新碎片质量（克）。
        mass_grams: u64,
    },
    /// 活跃碎片被淘汰或手动移除。
    FragmentEvicted {
        /// 被移除碎片标识符。
        fragment_id: FragmentId,
        /// 父刚体标识符。
        parent_body_id: FractureBodyId,
        /// 碎片层级。
        tier: u8,
        /// 碎片优先级。
        priority: u16,
        /// 淘汰原因。
        reason: FragmentEvictionReason,
    },
}

/// 带单调序号与仿真步戳的断裂事件日志条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FractureEvent {
    /// 全局单调递增事件序号。
    pub sequence: u64,
    /// 事件发生时的仿真步编号。
    pub tick: u64,
    /// 事件详细载荷。
    pub kind: FractureEventKind,
}

/// 单仿真步冲量评估与断裂仲裁报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FractureStepReport {
    /// 本次完成的仿真步编号。
    pub tick: u64,
    /// 本步处理的有效冲击样本数量。
    pub evaluated_impulses: u32,
    /// 本步发生断裂的刚体列表（按确定性触发顺序排列）。
    pub fractured_bodies: Vec<FractureBodyId>,
    /// 本步新生成的碎片标识符列表。
    pub spawned_fragments: Vec<FragmentId>,
    /// 本步因预算淘汰的碎片标识符列表。
    pub evicted_fragments: Vec<FragmentId>,
    /// 本步因预算降级未生成的碎片数量。
    pub degraded_fragment_count: u32,
    /// 本步结束时的全局活跃碎片总数。
    pub active_fragment_count: usize,
    /// 本步结束时的域隔离 BLAKE3 状态哈希。
    pub state_hash: [u8; 32],
}

/// 断裂冲量阈值仲裁器的实时统计快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FractureBreakerStats {
    /// 当前仿真步编号。
    pub tick: u64,
    /// 当前已注册刚体总数。
    pub registered_bodies: usize,
    /// 当前仍完好（未断裂）的刚体数。
    pub intact_bodies: usize,
    /// 当前已断裂的刚体数。
    pub fractured_bodies: usize,
    /// 当前活跃碎片数。
    pub active_fragments: usize,
    /// 配置的全局活跃碎片预算上限。
    pub max_active_fragments: usize,
    /// 累计评估的冲击次数。
    pub total_impulses_evaluated: u64,
    /// 累计发生的刚体断裂次数。
    pub total_fractures: u64,
    /// 累计生成的碎片总数。
    pub total_fragments_spawned: u64,
    /// 累计淘汰/移除的碎片总数。
    pub total_fragments_evicted: u64,
    /// 累计因预算降级跳过的碎片总数。
    pub total_fragments_degraded: u64,
    /// 当前事件日志缓冲区条数。
    pub event_log_len: usize,
}

/// 断裂冲量阈值仲裁器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FractureBreakerError {
    /// 配置参数非法。
    InvalidConfig(&'static str),
    /// 刚体规格参数非法。
    InvalidBodySpec(&'static str),
    /// 重复注册同一刚体标识符。
    DuplicateBody(FractureBodyId),
    /// 指定的刚体不存在。
    UnknownBody(FractureBodyId),
    /// 指定的碎片不存在。
    UnknownFragment(FragmentId),
}

impl fmt::Display for FractureBreakerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "非法断裂仲裁器配置: {msg}"),
            Self::InvalidBodySpec(msg) => write!(f, "非法可破坏刚体规格: {msg}"),
            Self::DuplicateBody(id) => write!(f, "重复注册可破坏刚体: {:?}", id),
            Self::UnknownBody(id) => write!(f, "未找到可破坏刚体: {:?}", id),
            Self::UnknownFragment(id) => write!(f, "未找到活跃碎片: {:?}", id),
        }
    }
}

impl std::error::Error for FractureBreakerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FractureBreakerPieSnapshot {
    config: FractureBreakerConfig,
    bodies: BTreeMap<FractureBodyId, FracturableBodyState>,
    active_fragments: BTreeMap<FragmentId, ActiveFragment>,
    event_log: VecDeque<FractureEvent>,
    tick: u64,
    next_fragment_id: u64,
    next_body_auto_id: u64,
    next_event_sequence: u64,
    total_impulses_evaluated: u64,
    total_fractures: u64,
    total_fragments_spawned: u64,
    total_fragments_evicted: u64,
    total_fragments_degraded: u64,
    last_report: Option<FractureStepReport>,
}

/// 确定性刚体断裂冲量阈值与碎片预算仲裁器。
#[derive(Debug, Clone)]
pub struct FractureImpulseThresholdBreaker {
    config: FractureBreakerConfig,
    bodies: BTreeMap<FractureBodyId, FracturableBodyState>,
    active_fragments: BTreeMap<FragmentId, ActiveFragment>,
    event_log: VecDeque<FractureEvent>,
    tick: u64,
    next_fragment_id: u64,
    next_body_auto_id: u64,
    next_event_sequence: u64,
    total_impulses_evaluated: u64,
    total_fractures: u64,
    total_fragments_spawned: u64,
    total_fragments_evicted: u64,
    total_fragments_degraded: u64,
    last_report: Option<FractureStepReport>,
    pie_snapshot: Option<FractureBreakerPieSnapshot>,
}

/// 自动注册次级碎片刚体时使用的保留起始 ID（避免与常见低位业务 ID 冲突）。
const AUTO_FRAGMENT_BODY_ID_BASE: u64 = 1_u64 << 48;

impl Default for FractureImpulseThresholdBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl FractureImpulseThresholdBreaker {
    /// 使用默认配置创建断裂冲量阈值仲裁器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: FractureBreakerConfig::default(),
            bodies: BTreeMap::new(),
            active_fragments: BTreeMap::new(),
            event_log: VecDeque::new(),
            tick: 0,
            next_fragment_id: 1,
            next_body_auto_id: AUTO_FRAGMENT_BODY_ID_BASE,
            next_event_sequence: 1,
            total_impulses_evaluated: 0,
            total_fractures: 0,
            total_fragments_spawned: 0,
            total_fragments_evicted: 0,
            total_fragments_degraded: 0,
            last_report: None,
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建断裂冲量阈值仲裁器。
    pub fn with_config(config: FractureBreakerConfig) -> Result<Self, FractureBreakerError> {
        validate_config(&config)?;
        let mut breaker = Self::new();
        breaker.config = config;
        Ok(breaker)
    }

    /// 返回当前生效的仲裁器配置。
    #[must_use]
    pub fn config(&self) -> FractureBreakerConfig {
        self.config
    }

    /// 返回当前仿真步编号。
    #[must_use]
    pub fn tick(&self) -> u64 {
        self.tick
    }

    /// 注册一个可破坏刚体。
    pub fn register_body(&mut self, spec: FracturableBodySpec) -> Result<(), FractureBreakerError> {
        validate_body_spec(&spec)?;
        if self.bodies.contains_key(&spec.id) {
            return Err(FractureBreakerError::DuplicateBody(spec.id));
        }
        self.bodies.insert(
            spec.id,
            FracturableBodyState {
                spec,
                root_body_id: spec.id,
                accumulated_damage: 0,
                fractured: false,
                fractured_at_tick: None,
                hit_count: 0,
                last_impulse_ns: 0,
            },
        );
        Ok(())
    }

    /// 注销一个已注册的可破坏刚体。
    pub fn unregister_body(
        &mut self,
        id: FractureBodyId,
    ) -> Result<FracturableBodyState, FractureBreakerError> {
        self.bodies
            .remove(&id)
            .ok_or(FractureBreakerError::UnknownBody(id))
    }

    /// 查询指定可破坏刚体的当前状态。
    #[must_use]
    pub fn body_state(&self, id: FractureBodyId) -> Option<&FracturableBodyState> {
        self.bodies.get(&id)
    }

    /// 返回所有已注册刚体的有序映射。
    #[must_use]
    pub fn bodies(&self) -> &BTreeMap<FractureBodyId, FracturableBodyState> {
        &self.bodies
    }

    /// 查询指定活跃碎片记录。
    #[must_use]
    pub fn active_fragment(&self, id: FragmentId) -> Option<&ActiveFragment> {
        self.active_fragments.get(&id)
    }

    /// 返回所有活跃碎片的有序映射。
    #[must_use]
    pub fn active_fragments(&self) -> &BTreeMap<FragmentId, ActiveFragment> {
        &self.active_fragments
    }

    /// 主动移除一个活跃碎片并记录淘汰事件。
    pub fn despawn_fragment(
        &mut self,
        id: FragmentId,
    ) -> Result<ActiveFragment, FractureBreakerError> {
        let removed = self
            .active_fragments
            .remove(&id)
            .ok_or(FractureBreakerError::UnknownFragment(id))?;
        self.total_fragments_evicted = self.total_fragments_evicted.saturating_add(1);
        self.push_event(FractureEventKind::FragmentEvicted {
            fragment_id: removed.fragment_id,
            parent_body_id: removed.parent_body_id,
            tier: removed.tier,
            priority: removed.priority,
            reason: FragmentEvictionReason::ManualDespawn,
        });
        Ok(removed)
    }

    /// 返回当前事件日志环形缓冲区视图。
    #[must_use]
    pub fn event_log(&self) -> &VecDeque<FractureEvent> {
        &self.event_log
    }

    /// 返回最近一次仿真步的仲裁报告。
    #[must_use]
    pub fn last_report(&self) -> Option<&FractureStepReport> {
        self.last_report.as_ref()
    }

    /// 返回当前实时统计指标快照。
    #[must_use]
    pub fn stats(&self) -> FractureBreakerStats {
        let fractured_bodies = self.bodies.values().filter(|b| b.fractured).count();
        let registered_bodies = self.bodies.len();
        FractureBreakerStats {
            tick: self.tick,
            registered_bodies,
            intact_bodies: registered_bodies.saturating_sub(fractured_bodies),
            fractured_bodies,
            active_fragments: self.active_fragments.len(),
            max_active_fragments: self.config.max_active_fragments,
            total_impulses_evaluated: self.total_impulses_evaluated,
            total_fractures: self.total_fractures,
            total_fragments_spawned: self.total_fragments_spawned,
            total_fragments_evicted: self.total_fragments_evicted,
            total_fragments_degraded: self.total_fragments_degraded,
            event_log_len: self.event_log.len(),
        }
    }

    /// 执行单个确定性仿真步：对本步所有冲击样本进行规范排序、损伤推进、断裂判定与碎片预算仲裁。
    ///
    /// 同一仿真步内以任意排列顺序传入相同冲击样本集合，均会产生逐字节一致的状态与哈希。
    pub fn step_tick(&mut self, impulses: &[ImpulseSample]) -> FractureStepReport {
        self.tick = self.tick.saturating_add(1);

        let mut canonical_impulses: Vec<ImpulseSample> = impulses.to_vec();
        canonical_impulses.sort_unstable_by_key(|sample| {
            (
                sample.body_id,
                sample.source_tag,
                sample.impulse_ns,
                sample.impact_point_mm,
                sample.impact_normal_bps,
            )
        });

        let mut evaluated_impulses: u32 = 0;
        let mut fractured_bodies: Vec<FractureBodyId> = Vec::new();
        let mut spawned_fragments: Vec<FragmentId> = Vec::new();
        let mut evicted_fragments: Vec<FragmentId> = Vec::new();
        let mut degraded_fragment_count: u32 = 0;

        for sample in canonical_impulses {
            let Some(body_snapshot) = self.bodies.get(&sample.body_id).copied() else {
                continue;
            };
            if body_snapshot.fractured {
                continue;
            }

            evaluated_impulses = evaluated_impulses.saturating_add(1);
            self.total_impulses_evaluated = self.total_impulses_evaluated.saturating_add(1);

            let spec = body_snapshot.spec;
            let min_damage_impulse = scaled_bps_u64(
                spec.impulse_threshold_ns,
                self.config.min_impulse_to_damage_bps,
            );

            let mut trigger_reason: Option<FractureTriggerReason> = None;
            let mut damage_added: u64 = 0;
            let mut new_accumulated = body_snapshot.accumulated_damage;

            if sample.impulse_ns >= spec.impulse_threshold_ns {
                new_accumulated = spec.max_cumulative_damage;
                damage_added = spec
                    .max_cumulative_damage
                    .saturating_sub(body_snapshot.accumulated_damage);
                trigger_reason = Some(FractureTriggerReason::SingleImpulseExceeded);
            } else if sample.impulse_ns >= min_damage_impulse && sample.impulse_ns > 0 {
                let raw_damage =
                    scaled_bps_u64(sample.impulse_ns, self.config.damage_scale_bps).max(1);
                damage_added = raw_damage;
                new_accumulated = body_snapshot
                    .accumulated_damage
                    .saturating_add(raw_damage)
                    .min(spec.max_cumulative_damage);
                if new_accumulated >= spec.max_cumulative_damage {
                    trigger_reason = Some(FractureTriggerReason::CumulativeDamageExceeded);
                }
            }

            if let Some(body) = self.bodies.get_mut(&sample.body_id) {
                body.accumulated_damage = new_accumulated;
                body.hit_count = body.hit_count.saturating_add(1);
                body.last_impulse_ns = sample.impulse_ns;
                if trigger_reason.is_some() {
                    body.fractured = true;
                    body.fractured_at_tick = Some(self.tick);
                }
            }

            match trigger_reason {
                None => {
                    self.push_event(FractureEventKind::ImpulseAbsorbed {
                        body_id: sample.body_id,
                        impulse_ns: sample.impulse_ns,
                        damage_added,
                        accumulated_damage: new_accumulated,
                    });
                }
                Some(reason) => {
                    self.total_fractures = self.total_fractures.saturating_add(1);
                    fractured_bodies.push(sample.body_id);

                    let (spawned_count, degraded_count) = self.spawn_fragments_for_fracture(
                        body_snapshot,
                        sample,
                        &mut spawned_fragments,
                        &mut evicted_fragments,
                    );
                    degraded_fragment_count =
                        degraded_fragment_count.saturating_add(u32::from(degraded_count));

                    self.push_event(FractureEventKind::BodyFractured {
                        body_id: sample.body_id,
                        reason,
                        trigger_impulse_ns: sample.impulse_ns,
                        accumulated_damage: new_accumulated,
                        spawned_fragments: spawned_count,
                        degraded_fragments: degraded_count,
                        tier: spec.fragment_tier,
                    });
                }
            }
        }

        let state_hash = self.state_hash();
        let report = FractureStepReport {
            tick: self.tick,
            evaluated_impulses,
            fractured_bodies,
            spawned_fragments,
            evicted_fragments,
            degraded_fragment_count,
            active_fragment_count: self.active_fragments.len(),
            state_hash,
        };
        self.last_report = Some(report.clone());
        report
    }

    fn spawn_fragments_for_fracture(
        &mut self,
        parent: FracturableBodyState,
        sample: ImpulseSample,
        step_spawned: &mut Vec<FragmentId>,
        step_evicted: &mut Vec<FragmentId>,
    ) -> (u16, u16) {
        let spec = parent.spec;
        if spec.fragment_tier >= self.config.max_fracture_tier {
            return (0, 0);
        }

        let desired_splits = spec.max_splits;
        if desired_splits == 0 {
            return (0, 0);
        }

        if self.config.max_active_fragments == 0 {
            self.total_fragments_degraded = self
                .total_fragments_degraded
                .saturating_add(u64::from(desired_splits));
            return (0, desired_splits);
        }

        let child_tier = spec.fragment_tier.saturating_add(1);
        let splits_u64 = u64::from(desired_splits);
        let base_mass = (spec.mass_grams / splits_u64).max(1);
        let mass_remainder = if spec.mass_grams >= splits_u64 {
            spec.mass_grams % splits_u64
        } else {
            0
        };
        let impulse_share_ns = sample.impulse_ns / splits_u64;

        let mut spawned_count: u16 = 0;
        let mut degraded_count: u16 = 0;

        for slot_index in 0..desired_splits {
            if self.active_fragments.len() >= self.config.max_active_fragments {
                let Some(victim_id) = self.select_eviction_victim(spec.priority) else {
                    degraded_count = degraded_count.saturating_add(1);
                    self.total_fragments_degraded = self.total_fragments_degraded.saturating_add(1);
                    continue;
                };

                if let Some(victim) = self.active_fragments.remove(&victim_id) {
                    self.total_fragments_evicted = self.total_fragments_evicted.saturating_add(1);
                    step_evicted.push(victim.fragment_id);
                    self.push_event(FractureEventKind::FragmentEvicted {
                        fragment_id: victim.fragment_id,
                        parent_body_id: victim.parent_body_id,
                        tier: victim.tier,
                        priority: victim.priority,
                        reason: FragmentEvictionReason::BudgetExceeded,
                    });
                }
            }

            let fragment_id = FragmentId(self.next_fragment_id);
            self.next_fragment_id = self.next_fragment_id.saturating_add(1);

            let extra_gram = u64::from(u64::from(slot_index) < mass_remainder);
            let frag_mass = base_mass.saturating_add(extra_gram);

            let fragment = ActiveFragment {
                fragment_id,
                parent_body_id: spec.id,
                root_body_id: parent.root_body_id,
                tier: child_tier,
                slot_index,
                priority: spec.priority,
                mass_grams: frag_mass,
                spawned_at_tick: self.tick,
                impulse_share_ns,
                impact_point_mm: sample.impact_point_mm,
                impact_normal_bps: sample.impact_normal_bps,
            };

            self.active_fragments.insert(fragment_id, fragment);
            self.total_fragments_spawned = self.total_fragments_spawned.saturating_add(1);
            spawned_count = spawned_count.saturating_add(1);
            step_spawned.push(fragment_id);

            self.push_event(FractureEventKind::FragmentSpawned {
                fragment_id,
                parent_body_id: spec.id,
                tier: child_tier,
                mass_grams: frag_mass,
            });

            if spec.auto_register_fragments && child_tier < self.config.max_fracture_tier {
                self.auto_register_child_body(parent, frag_mass, child_tier);
            }
        }

        (spawned_count, degraded_count)
    }

    fn auto_register_child_body(
        &mut self,
        parent: FracturableBodyState,
        frag_mass: u64,
        child_tier: u8,
    ) {
        let mut candidate_id = FractureBodyId(self.next_body_auto_id);
        while self.bodies.contains_key(&candidate_id) {
            self.next_body_auto_id = self.next_body_auto_id.saturating_add(1);
            candidate_id = FractureBodyId(self.next_body_auto_id);
        }
        self.next_body_auto_id = self.next_body_auto_id.saturating_add(1);

        let child_threshold = scaled_bps_u64(
            parent.spec.impulse_threshold_ns,
            self.config.child_threshold_retention_bps,
        )
        .max(1);
        let child_damage_cap = scaled_bps_u64(
            parent.spec.max_cumulative_damage,
            self.config.child_damage_capacity_retention_bps,
        )
        .max(1);

        let child_spec = FracturableBodySpec {
            id: candidate_id,
            impulse_threshold_ns: child_threshold,
            max_cumulative_damage: child_damage_cap,
            max_splits: parent.spec.max_splits,
            fragment_tier: child_tier,
            priority: parent.spec.priority,
            mass_grams: frag_mass.max(1),
            auto_register_fragments: parent.spec.auto_register_fragments,
        };

        self.bodies.insert(
            candidate_id,
            FracturableBodyState {
                spec: child_spec,
                root_body_id: parent.root_body_id,
                accumulated_damage: 0,
                fractured: false,
                fractured_at_tick: None,
                hit_count: 0,
                last_impulse_ns: 0,
            },
        );
    }

    /// 确定性淘汰选择：仅淘汰优先级不高于新碎片的活跃碎片。
    ///
    /// 淘汰顺序（最小键优先被淘汰）：
    /// 1. 优先级最低 (`priority` 升序)
    /// 2. 碎片层级最高/最细碎 (`Reverse(tier)`)
    /// 3. 生成最早 (`spawned_at_tick` 升序)
    /// 4. 碎片 ID 最小 (`fragment_id` 升序)
    fn select_eviction_victim(&self, incoming_priority: u16) -> Option<FragmentId> {
        self.active_fragments
            .values()
            .filter(|frag| frag.priority <= incoming_priority)
            .min_by_key(|frag| {
                (
                    frag.priority,
                    Reverse(frag.tier),
                    frag.spawned_at_tick,
                    frag.fragment_id,
                )
            })
            .map(|frag| frag.fragment_id)
    }

    fn push_event(&mut self, kind: FractureEventKind) {
        let sequence = self.next_event_sequence;
        self.next_event_sequence = self.next_event_sequence.saturating_add(1);

        if self.config.max_event_log_len == 0 {
            return;
        }
        while self.event_log.len() >= self.config.max_event_log_len {
            let _ = self.event_log.pop_front();
        }
        self.event_log.push_back(FractureEvent {
            sequence,
            tick: self.tick,
            kind,
        });
    }

    /// 计算当前仲裁器完整运行时状态的域隔离 BLAKE3 哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FRACTURE_IMPULSE_THRESHOLD_BREAKER_HASH_DOMAIN);

        // 配置
        hasher.write_u64(self.config.max_active_fragments as u64);
        hasher.write_u64(self.config.max_event_log_len as u64);
        hasher.write_u32(u32::from(self.config.max_fracture_tier));
        hasher.write_u32(self.config.min_impulse_to_damage_bps);
        hasher.write_u32(self.config.damage_scale_bps);
        hasher.write_u32(self.config.child_threshold_retention_bps);
        hasher.write_u32(self.config.child_damage_capacity_retention_bps);

        // 计数器与时钟
        hasher.write_u64(self.tick);
        hasher.write_u64(self.next_fragment_id);
        hasher.write_u64(self.next_body_auto_id);
        hasher.write_u64(self.next_event_sequence);
        hasher.write_u64(self.total_impulses_evaluated);
        hasher.write_u64(self.total_fractures);
        hasher.write_u64(self.total_fragments_spawned);
        hasher.write_u64(self.total_fragments_evicted);
        hasher.write_u64(self.total_fragments_degraded);

        // 已注册刚体（BTreeMap 确定性有序）
        hasher.write_u64(self.bodies.len() as u64);
        for body in self.bodies.values() {
            hasher.write_u64(body.spec.id.0);
            hasher.write_u64(body.spec.impulse_threshold_ns);
            hasher.write_u64(body.spec.max_cumulative_damage);
            hasher.write_u32(u32::from(body.spec.max_splits));
            hasher.write_u32(u32::from(body.spec.fragment_tier));
            hasher.write_u32(u32::from(body.spec.priority));
            hasher.write_u64(body.spec.mass_grams);
            hasher.write_u32(u32::from(body.spec.auto_register_fragments));
            hasher.write_u64(body.root_body_id.0);
            hasher.write_u64(body.accumulated_damage);
            hasher.write_u32(u32::from(body.fractured));
            match body.fractured_at_tick {
                Some(t) => {
                    hasher.write_u32(1);
                    hasher.write_u64(t);
                }
                None => hasher.write_u32(0),
            }
            hasher.write_u64(body.hit_count);
            hasher.write_u64(body.last_impulse_ns);
        }

        // 活跃碎片池（BTreeMap 确定性有序）
        hasher.write_u64(self.active_fragments.len() as u64);
        for frag in self.active_fragments.values() {
            hasher.write_u64(frag.fragment_id.0);
            hasher.write_u64(frag.parent_body_id.0);
            hasher.write_u64(frag.root_body_id.0);
            hasher.write_u32(u32::from(frag.tier));
            hasher.write_u32(u32::from(frag.slot_index));
            hasher.write_u32(u32::from(frag.priority));
            hasher.write_u64(frag.mass_grams);
            hasher.write_u64(frag.spawned_at_tick);
            hasher.write_u64(frag.impulse_share_ns);
            for coord in frag.impact_point_mm {
                hasher.write_i64(coord);
            }
            for normal in frag.impact_normal_bps {
                hasher.write_i32(normal);
            }
        }

        // 事件日志
        hasher.write_u64(self.event_log.len() as u64);
        for event in &self.event_log {
            hasher.write_u64(event.sequence);
            hasher.write_u64(event.tick);
            match event.kind {
                FractureEventKind::ImpulseAbsorbed {
                    body_id,
                    impulse_ns,
                    damage_added,
                    accumulated_damage,
                } => {
                    hasher.write_u32(1);
                    hasher.write_u64(body_id.0);
                    hasher.write_u64(impulse_ns);
                    hasher.write_u64(damage_added);
                    hasher.write_u64(accumulated_damage);
                }
                FractureEventKind::BodyFractured {
                    body_id,
                    reason,
                    trigger_impulse_ns,
                    accumulated_damage,
                    spawned_fragments,
                    degraded_fragments,
                    tier,
                } => {
                    hasher.write_u32(2);
                    hasher.write_u64(body_id.0);
                    hasher.write_u32(u32::from(reason.discriminant()));
                    hasher.write_u64(trigger_impulse_ns);
                    hasher.write_u64(accumulated_damage);
                    hasher.write_u32(u32::from(spawned_fragments));
                    hasher.write_u32(u32::from(degraded_fragments));
                    hasher.write_u32(u32::from(tier));
                }
                FractureEventKind::FragmentSpawned {
                    fragment_id,
                    parent_body_id,
                    tier,
                    mass_grams,
                } => {
                    hasher.write_u32(3);
                    hasher.write_u64(fragment_id.0);
                    hasher.write_u64(parent_body_id.0);
                    hasher.write_u32(u32::from(tier));
                    hasher.write_u64(mass_grams);
                }
                FractureEventKind::FragmentEvicted {
                    fragment_id,
                    parent_body_id,
                    tier,
                    priority,
                    reason,
                } => {
                    hasher.write_u32(4);
                    hasher.write_u64(fragment_id.0);
                    hasher.write_u64(parent_body_id.0);
                    hasher.write_u32(u32::from(tier));
                    hasher.write_u32(u32::from(priority));
                    hasher.write_u32(u32::from(reason.discriminant()));
                }
            }
        }

        hasher.finalize()
    }

    /// 返回当前状态的十六进制 BLAKE3 哈希字符串。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// 重置运行时状态至初始零残留状态（保留配置与已捕获的 PIE 快照）。
    pub fn reset_for_pie(&mut self) {
        self.bodies.clear();
        self.active_fragments.clear();
        self.event_log.clear();
        self.tick = 0;
        self.next_fragment_id = 1;
        self.next_body_auto_id = AUTO_FRAGMENT_BODY_ID_BASE;
        self.next_event_sequence = 1;
        self.total_impulses_evaluated = 0;
        self.total_fractures = 0;
        self.total_fragments_spawned = 0;
        self.total_fragments_evicted = 0;
        self.total_fragments_degraded = 0;
        self.last_report = None;
    }
}

impl PieParticipant for FractureImpulseThresholdBreaker {
    fn participant_name(&self) -> &'static str {
        "physics.fracture_impulse_threshold_breaker"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FractureBreakerPieSnapshot {
            config: self.config,
            bodies: self.bodies.clone(),
            active_fragments: self.active_fragments.clone(),
            event_log: self.event_log.clone(),
            tick: self.tick,
            next_fragment_id: self.next_fragment_id,
            next_body_auto_id: self.next_body_auto_id,
            next_event_sequence: self.next_event_sequence,
            total_impulses_evaluated: self.total_impulses_evaluated,
            total_fractures: self.total_fractures,
            total_fragments_spawned: self.total_fragments_spawned,
            total_fragments_evicted: self.total_fragments_evicted,
            total_fragments_degraded: self.total_fragments_degraded,
            last_report: self.last_report.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.bodies = snapshot.bodies;
            self.active_fragments = snapshot.active_fragments;
            self.event_log = snapshot.event_log;
            self.tick = snapshot.tick;
            self.next_fragment_id = snapshot.next_fragment_id;
            self.next_body_auto_id = snapshot.next_body_auto_id;
            self.next_event_sequence = snapshot.next_event_sequence;
            self.total_impulses_evaluated = snapshot.total_impulses_evaluated;
            self.total_fractures = snapshot.total_fractures;
            self.total_fragments_spawned = snapshot.total_fragments_spawned;
            self.total_fragments_evicted = snapshot.total_fragments_evicted;
            self.total_fragments_degraded = snapshot.total_fragments_degraded;
            self.last_report = snapshot.last_report;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &FractureBreakerConfig) -> Result<(), FractureBreakerError> {
    if config.min_impulse_to_damage_bps > FRACTURE_BPS_SCALE {
        return Err(FractureBreakerError::InvalidConfig(
            "min_impulse_to_damage_bps 不得超过 10_000",
        ));
    }
    if config.damage_scale_bps == 0 {
        return Err(FractureBreakerError::InvalidConfig(
            "damage_scale_bps 必须大于 0",
        ));
    }
    if config.child_threshold_retention_bps == 0
        || config.child_threshold_retention_bps > FRACTURE_BPS_SCALE
    {
        return Err(FractureBreakerError::InvalidConfig(
            "child_threshold_retention_bps 必须在 1..=10_000 范围内",
        ));
    }
    if config.child_damage_capacity_retention_bps == 0
        || config.child_damage_capacity_retention_bps > FRACTURE_BPS_SCALE
    {
        return Err(FractureBreakerError::InvalidConfig(
            "child_damage_capacity_retention_bps 必须在 1..=10_000 范围内",
        ));
    }
    Ok(())
}

fn validate_body_spec(spec: &FracturableBodySpec) -> Result<(), FractureBreakerError> {
    if spec.impulse_threshold_ns == 0 {
        return Err(FractureBreakerError::InvalidBodySpec(
            "impulse_threshold_ns 必须大于 0",
        ));
    }
    if spec.max_cumulative_damage == 0 {
        return Err(FractureBreakerError::InvalidBodySpec(
            "max_cumulative_damage 必须大于 0",
        ));
    }
    if spec.max_splits == 0 {
        return Err(FractureBreakerError::InvalidBodySpec(
            "max_splits 必须大于等于 1",
        ));
    }
    if spec.mass_grams == 0 {
        return Err(FractureBreakerError::InvalidBodySpec(
            "mass_grams 必须大于 0",
        ));
    }
    Ok(())
}

fn scaled_bps_u64(value: u64, bps: u32) -> u64 {
    let numerator = u128::from(value).saturating_mul(u128::from(bps));
    let scaled = numerator / u128::from(FRACTURE_BPS_SCALE);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(
        id: u64,
        threshold: u64,
        max_damage: u64,
        max_splits: u16,
    ) -> FracturableBodySpec {
        FracturableBodySpec {
            id: FractureBodyId(id),
            impulse_threshold_ns: threshold,
            max_cumulative_damage: max_damage,
            max_splits,
            fragment_tier: 0,
            priority: 100,
            mass_grams: 1_000,
            auto_register_fragments: false,
        }
    }

    fn sample_impulse(body_id: u64, impulse_ns: u64, source_tag: u64) -> ImpulseSample {
        ImpulseSample {
            body_id: FractureBodyId(body_id),
            impulse_ns,
            impact_point_mm: [100, 200, -50],
            impact_normal_bps: [0, 10_000, 0],
            source_tag,
        }
    }

    #[test]
    fn config_and_body_registration_validation() {
        let bad_cfg = FractureBreakerConfig {
            min_impulse_to_damage_bps: 10_001,
            ..FractureBreakerConfig::default()
        };
        assert!(matches!(
            FractureImpulseThresholdBreaker::with_config(bad_cfg),
            Err(FractureBreakerError::InvalidConfig(_))
        ));

        let mut breaker = FractureImpulseThresholdBreaker::new();
        let bad_body = sample_spec(1, 0, 1_000, 4);
        assert!(matches!(
            breaker.register_body(bad_body),
            Err(FractureBreakerError::InvalidBodySpec(_))
        ));

        let valid = sample_spec(1, 10_000, 25_000, 4);
        breaker.register_body(valid).expect("注册合法刚体");
        assert_eq!(
            breaker.register_body(valid),
            Err(FractureBreakerError::DuplicateBody(FractureBodyId(1)))
        );
        let removed = breaker
            .unregister_body(FractureBodyId(1))
            .expect("注销已注册刚体");
        assert_eq!(removed.spec.id, FractureBodyId(1));
        assert_eq!(
            breaker.unregister_body(FractureBodyId(1)),
            Err(FractureBreakerError::UnknownBody(FractureBodyId(1)))
        );
    }

    #[test]
    fn single_impulse_threshold_triggers_immediate_fracture_and_splits_mass() {
        let mut breaker = FractureImpulseThresholdBreaker::new();
        let mut spec = sample_spec(7, 10_000, 30_000, 3);
        spec.mass_grams = 1_001; // 334, 334, 333
        breaker.register_body(spec).expect("注册刚体");

        // 低于 20% 阈值的弹性轻击不产生累积损伤
        let r1 = breaker.step_tick(&[sample_impulse(7, 1_500, 1)]);
        assert!(r1.fractured_bodies.is_empty());
        assert_eq!(
            breaker
                .body_state(FractureBodyId(7))
                .expect("刚体存在")
                .accumulated_damage,
            0
        );

        // 单次冲量达到阈值立即断裂
        let r2 = breaker.step_tick(&[sample_impulse(7, 10_000, 2)]);
        assert_eq!(r2.fractured_bodies, vec![FractureBodyId(7)]);
        assert_eq!(r2.spawned_fragments.len(), 3);
        assert_eq!(r2.active_fragment_count, 3);

        let masses: Vec<u64> = breaker
            .active_fragments()
            .values()
            .map(|f| f.mass_grams)
            .collect();
        assert_eq!(masses, vec![334, 334, 333]);
        assert!(
            breaker
                .body_state(FractureBodyId(7))
                .expect("刚体存在")
                .fractured
        );
    }

    #[test]
    fn cumulative_damage_progression_triggers_fracture() {
        let mut breaker = FractureImpulseThresholdBreaker::new();
        breaker
            .register_body(sample_spec(10, 10_000, 15_000, 2))
            .expect("注册刚体");

        let r1 = breaker.step_tick(&[sample_impulse(10, 6_000, 1)]);
        assert!(r1.fractured_bodies.is_empty());
        assert_eq!(
            breaker
                .body_state(FractureBodyId(10))
                .expect("刚体存在")
                .accumulated_damage,
            6_000
        );

        let r2 = breaker.step_tick(&[sample_impulse(10, 6_000, 2)]);
        assert!(r2.fractured_bodies.is_empty());
        assert_eq!(
            breaker
                .body_state(FractureBodyId(10))
                .expect("刚体存在")
                .accumulated_damage,
            12_000
        );

        let r3 = breaker.step_tick(&[sample_impulse(10, 4_000, 3)]);
        assert_eq!(r3.fractured_bodies, vec![FractureBodyId(10)]);
        assert_eq!(r3.spawned_fragments.len(), 2);

        let saw_cumulative_reason = breaker.event_log().iter().any(|ev| {
            matches!(
                ev.kind,
                FractureEventKind::BodyFractured {
                    body_id: FractureBodyId(10),
                    reason: FractureTriggerReason::CumulativeDamageExceeded,
                    ..
                }
            )
        });
        assert!(saw_cumulative_reason);
    }

    #[test]
    fn budget_eviction_prefers_lowest_priority_then_oldest_and_degrades_low_priority() {
        let cfg = FractureBreakerConfig {
            max_active_fragments: 3,
            ..FractureBreakerConfig::default()
        };
        let mut breaker = FractureImpulseThresholdBreaker::with_config(cfg).expect("合法配置");

        let mut low = sample_spec(1, 1_000, 1_000, 2);
        low.priority = 10;
        let mut mid = sample_spec(2, 1_000, 1_000, 2);
        mid.priority = 50;
        let mut tiny = sample_spec(3, 1_000, 1_000, 2);
        tiny.priority = 5;

        breaker.register_body(low).expect("low");
        breaker.register_body(mid).expect("mid");
        breaker.register_body(tiny).expect("tiny");

        // Tick 1: low 生成 2 个碎片 (ID 1, 2)
        let r1 = breaker.step_tick(&[sample_impulse(1, 1_500, 1)]);
        assert_eq!(r1.spawned_fragments, vec![FragmentId(1), FragmentId(2)]);

        // Tick 2: mid(priority=50) 生成 2 个碎片 -> 超预算 3，淘汰 low 中最旧的 FragmentId(1)
        let r2 = breaker.step_tick(&[sample_impulse(2, 1_500, 2)]);
        assert_eq!(r2.evicted_fragments, vec![FragmentId(1)]);
        assert_eq!(r2.spawned_fragments, vec![FragmentId(3), FragmentId(4)]);
        assert_eq!(r2.active_fragment_count, 3);

        // Tick 3: tiny(priority=5) 优先级低于当前池内所有碎片(10, 50, 50) -> 全部降级不淘汰高优碎片
        let r3 = breaker.step_tick(&[sample_impulse(3, 1_500, 3)]);
        assert!(r3.spawned_fragments.is_empty());
        assert!(r3.evicted_fragments.is_empty());
        assert_eq!(r3.degraded_fragment_count, 2);
        assert_eq!(r3.active_fragment_count, 3);
        assert_eq!(breaker.stats().total_fragments_degraded, 2);
    }

    #[test]
    fn out_of_order_impulses_produce_identical_state_hash() {
        let build_breaker = || {
            let mut b = FractureImpulseThresholdBreaker::new();
            for id in 1..=4 {
                b.register_body(sample_spec(id, 5_000, 10_000, 3))
                    .expect("注册刚体");
            }
            b
        };

        let batch = vec![
            sample_impulse(1, 6_000, 11),
            sample_impulse(2, 3_000, 12),
            sample_impulse(2, 3_500, 13),
            sample_impulse(3, 5_000, 14),
            sample_impulse(4, 2_500, 15),
        ];
        let mut reversed = batch.clone();
        reversed.reverse();

        let mut a = build_breaker();
        let mut b = build_breaker();
        let ra = a.step_tick(&batch);
        let rb = b.step_tick(&reversed);

        assert_eq!(ra, rb);
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.state_hash_hex(), b.state_hash_hex());
    }

    #[test]
    fn pie_participant_snapshot_restore_and_reset_zero_residual() {
        let mut breaker = FractureImpulseThresholdBreaker::new();
        assert_eq!(
            breaker.participant_name(),
            "physics.fracture_impulse_threshold_breaker"
        );
        let fresh_hash = breaker.state_hash();

        breaker
            .register_body(sample_spec(1, 4_000, 8_000, 2))
            .expect("注册刚体 1");
        breaker.step_tick(&[sample_impulse(1, 2_000, 1)]);
        let pre_pie_hash = breaker.state_hash();

        breaker.capture_pie_snapshot();

        // 在 PIE 运行期产生断裂与新碎片
        breaker
            .register_body(sample_spec(2, 2_000, 4_000, 3))
            .expect("注册刚体 2");
        breaker.step_tick(&[sample_impulse(1, 5_000, 2), sample_impulse(2, 3_000, 3)]);
        assert_ne!(breaker.state_hash(), pre_pie_hash);
        assert_eq!(breaker.stats().active_fragments, 5);

        // 重置应归零无残留
        breaker.reset_pie_state();
        assert_eq!(breaker.state_hash(), fresh_hash);
        assert_eq!(breaker.stats().registered_bodies, 0);
        assert_eq!(breaker.stats().active_fragments, 0);

        // 恢复快照应逐字节回到 PIE 前状态
        breaker.restore_pie_snapshot();
        assert_eq!(breaker.state_hash(), pre_pie_hash);
        assert_eq!(breaker.stats().registered_bodies, 1);
        assert_eq!(breaker.stats().active_fragments, 0);
    }
}
