//! 确定性存档快照分层保留规划器（Save Snapshot Retention Tier Planner）。
//!
//! 本模块为 `unbound-engine-persist` 提供热/温/冷（Hot / Warm / Cold）三层存档快照
//! 配额管理、跨层降级、关键里程碑与钉选保护、最小保留数兜底以及确定性淘汰规划：
//! - 全程使用纯整数时间戳（`u64` tick）、字节预算（`u64`/`u128`）与整数优先级，
//!   严禁任何浮点运算；
//! - 全程使用 `BTreeMap` / `BTreeSet`，确保任意注册顺序与跨平台回放结果完全一致；
//! - `plan_retention` 为纯只读规划，按 `Hot -> Warm -> Cold -> Global` 级联生成确定性
//!   降级与淘汰动作序列；
//! - `commit_plan` 提供原子校验提交，任何计划与当前状态不匹配或触碰受保护快照时拒绝提交，
//!   原状态零污染；
//! - 提供域分离 BLAKE3 `state_digest()` 与完整 `PieParticipant` 5/5 生命周期回滚支持。

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// `SaveSnapshotRetentionTierPlanner::state_digest()` 使用的 BLAKE3 域分离前缀。
pub const SAVE_SNAPSHOT_RETENTION_TIER_PLANNER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_snapshot_retention_tier_planner.v1";

/// 存档快照存储层级（热 → 温 → 冷）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RetentionTier {
    /// 热层：最新/高频访问快照，超限时降级至温层。
    Hot,
    /// 温层：中期保留快照，超限时降级至冷层。
    Warm,
    /// 冷层：长期归档快照，超限时按确定性顺序淘汰。
    Cold,
}

impl RetentionTier {
    /// 返回当前层级的下一级降级目标；冷层无更低层级，返回 `None`。
    #[must_use]
    pub const fn next_lower(self) -> Option<Self> {
        match self {
            Self::Hot => Some(Self::Warm),
            Self::Warm => Some(Self::Cold),
            Self::Cold => None,
        }
    }

    /// 返回层级稳定序值（Hot = 0, Warm = 1, Cold = 2）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Hot => 0,
            Self::Warm => 1,
            Self::Cold => 2,
        }
    }

    /// 返回用于 BLAKE3 摘要编码的稳定标签字节。
    #[must_use]
    const fn hash_tag(self) -> u8 {
        self.rank()
    }
}

/// 存档快照保留优先级（数值越低越先降级或淘汰）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SnapshotRetentionPriority {
    /// 自动存档（最低保留优先级，优先降级/淘汰）。
    Autosave,
    /// 快速存档。
    Quicksave,
    /// 手动存档。
    Manual,
    /// 剧情/关卡检查点。
    Checkpoint,
    /// 关键里程碑存档（最高保留优先级）。
    Milestone,
}

impl SnapshotRetentionPriority {
    /// 返回优先级的稳定整数秩（数值越小越优先被降级/淘汰）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Autosave => 0,
            Self::Quicksave => 1,
            Self::Manual => 2,
            Self::Checkpoint => 3,
            Self::Milestone => 4,
        }
    }

    /// 返回用于 BLAKE3 摘要编码的稳定标签字节。
    #[must_use]
    const fn hash_tag(self) -> u8 {
        self.rank()
    }
}

/// 单一存储层级的配额与最小保留策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierQuotaPolicy {
    /// 本层允许保留的最大快照数量。
    pub max_snapshots: usize,
    /// 本层允许占用的最大总字节数。
    pub max_bytes: u64,
    /// 可选的最大驻留年龄（`current_tick - created_tick > max_age_ticks` 触发降级/淘汰）。
    pub max_age_ticks: Option<u64>,
    /// 本层最小保留数量兜底（本层快照数不超过该值时不再向外降级或淘汰）。
    pub min_retain_count: usize,
}

impl TierQuotaPolicy {
    /// 构造并校验单层配额策略。
    pub fn new(
        max_snapshots: usize,
        max_bytes: u64,
        max_age_ticks: Option<u64>,
        min_retain_count: usize,
    ) -> Result<Self, RetentionTierPlannerError> {
        let policy = Self {
            max_snapshots,
            max_bytes,
            max_age_ticks,
            min_retain_count,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// 校验单层配额策略的合法性。
    pub fn validate(&self) -> Result<(), RetentionTierPlannerError> {
        if self.min_retain_count > self.max_snapshots {
            return Err(RetentionTierPlannerError::InvalidConfig(
                "tier min_retain_count cannot exceed max_snapshots",
            ));
        }
        if self.max_snapshots > 0 && self.max_bytes == 0 {
            return Err(RetentionTierPlannerError::InvalidConfig(
                "tier max_bytes must be > 0 when max_snapshots > 0",
            ));
        }
        Ok(())
    }
}

/// 三层存档快照保留规划器全局配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionTierPlannerConfig {
    /// 热层配额策略。
    pub hot: TierQuotaPolicy,
    /// 温层配额策略。
    pub warm: TierQuotaPolicy,
    /// 冷层配额策略。
    pub cold: TierQuotaPolicy,
    /// 可选的跨三层全局总字节预算硬上限。
    pub global_max_bytes: Option<u64>,
    /// 跨三层全局最小保留快照总数兜底。
    pub global_min_retain_count: usize,
    /// 规划器允许跟踪的最大快照总数上限。
    pub max_tracked_snapshots: usize,
    /// 钉选/受保护里程碑快照是否同时豁免跨层降级（淘汰豁免始终生效）。
    pub pin_exempts_from_demotion: bool,
}

impl Default for RetentionTierPlannerConfig {
    fn default() -> Self {
        Self {
            hot: TierQuotaPolicy {
                max_snapshots: 8,
                max_bytes: 64 * 1024 * 1024,
                max_age_ticks: None,
                min_retain_count: 1,
            },
            warm: TierQuotaPolicy {
                max_snapshots: 16,
                max_bytes: 256 * 1024 * 1024,
                max_age_ticks: None,
                min_retain_count: 1,
            },
            cold: TierQuotaPolicy {
                max_snapshots: 32,
                max_bytes: 1024 * 1024 * 1024,
                max_age_ticks: None,
                min_retain_count: 1,
            },
            global_max_bytes: None,
            global_min_retain_count: 1,
            max_tracked_snapshots: 256,
            pin_exempts_from_demotion: true,
        }
    }
}

impl RetentionTierPlannerConfig {
    /// 校验全局配置与各层策略的合法性。
    pub fn validate(&self) -> Result<(), RetentionTierPlannerError> {
        self.hot.validate()?;
        self.warm.validate()?;
        self.cold.validate()?;
        if self.max_tracked_snapshots == 0 {
            return Err(RetentionTierPlannerError::InvalidConfig(
                "max_tracked_snapshots must be > 0",
            ));
        }
        if self.global_min_retain_count > self.max_tracked_snapshots {
            return Err(RetentionTierPlannerError::InvalidConfig(
                "global_min_retain_count cannot exceed max_tracked_snapshots",
            ));
        }
        if matches!(self.global_max_bytes, Some(0)) {
            return Err(RetentionTierPlannerError::InvalidConfig(
                "global_max_bytes must be > 0 when specified",
            ));
        }
        Ok(())
    }

    /// 返回指定层级对应的配额策略。
    #[must_use]
    pub const fn policy_for(&self, tier: RetentionTier) -> TierQuotaPolicy {
        match tier {
            RetentionTier::Hot => self.hot,
            RetentionTier::Warm => self.warm,
            RetentionTier::Cold => self.cold,
        }
    }
}

/// 单个已登记存档快照的元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRetentionMetadata {
    /// 快照全局唯一标识（非空）。
    pub snapshot_id: String,
    /// 所属逻辑存档槽位或战役键（非空）。
    pub slot_key: String,
    /// 当前所在存储层级。
    pub tier: RetentionTier,
    /// 快照占用字节数（必须大于 0）。
    pub size_bytes: u64,
    /// 创建时的逻辑整数时间戳（tick）。
    pub created_tick: u64,
    /// 最近访问/触达时的逻辑整数时间戳（tick）。
    pub last_accessed_tick: u64,
    /// 保留优先级。
    pub priority: SnapshotRetentionPriority,
    /// 用户显式钉选保护标记。
    pub pinned: bool,
    /// 关键里程碑受保护标记。
    pub protected_milestone: bool,
}

impl SnapshotRetentionMetadata {
    /// 判断该快照是否处于钉选或关键里程碑受保护状态。
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.pinned || self.protected_milestone
    }

    /// 校验快照元数据合法性。
    pub fn validate(&self) -> Result<(), RetentionTierPlannerError> {
        if self.snapshot_id.trim().is_empty() {
            return Err(RetentionTierPlannerError::InvalidSnapshot(
                "snapshot_id must not be empty",
            ));
        }
        if self.slot_key.trim().is_empty() {
            return Err(RetentionTierPlannerError::InvalidSnapshot(
                "slot_key must not be empty",
            ));
        }
        if self.size_bytes == 0 {
            return Err(RetentionTierPlannerError::InvalidSnapshot(
                "size_bytes must be > 0",
            ));
        }
        Ok(())
    }
}

/// 分层保留规划生成的单个动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RetentionActionKind {
    /// 将快照从较高层级降级至相邻低一层级（`Hot -> Warm` 或 `Warm -> Cold`）。
    Demote {
        from: RetentionTier,
        to: RetentionTier,
    },
    /// 将快照从指定层级彻底淘汰以回收存储空间。
    Evict { from: RetentionTier },
}

/// 触发降级或淘汰动作的原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RetentionActionReason {
    /// 层级快照数量超出 `max_snapshots`。
    TierCountExceeded,
    /// 层级总字节占用超出 `max_bytes`。
    TierBytesExceeded,
    /// 快照驻留年龄超出 `max_age_ticks`。
    TierAgeExceeded,
    /// 跨层全局总字节占用超出 `global_max_bytes`。
    GlobalBytesExceeded,
}

/// 分层保留规划中的单条确定性执行动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPlanAction {
    /// 目标快照唯一标识。
    pub snapshot_id: String,
    /// 动作类型（降级或淘汰）。
    pub kind: RetentionActionKind,
    /// 触发原因。
    pub reason: RetentionActionReason,
    /// 目标快照字节大小。
    pub size_bytes: u64,
}

/// 单一存储层级的占用汇总。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TierUsageSummary {
    /// 本层快照总数。
    pub snapshot_count: usize,
    /// 本层处于钉选或里程碑保护状态的快照数。
    pub protected_count: usize,
    /// 本层总占用字节数（饱和累加至 `u64::MAX`）。
    pub total_bytes: u64,
}

/// `plan_retention` 生成的只读分层降级与淘汰计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionTierPlan {
    /// 生成本计划时使用的逻辑时间戳（tick）。
    pub plan_tick: u64,
    /// 按确定性执行顺序排列的降级与淘汰动作列表。
    pub actions: Vec<RetentionPlanAction>,
    /// 本计划包含的降级动作次数。
    pub demoted_count: usize,
    /// 本计划包含的淘汰动作次数。
    pub evicted_count: usize,
    /// 本计划通过淘汰预计回收的总字节数（饱和累加至 `u64::MAX`）。
    pub reclaimed_bytes: u64,
    /// 因钉选保护、里程碑保护或最小保留数兜底而被跳过豁免的快照集合。
    pub protected_skipped_ids: BTreeSet<String>,
    /// 计划执行后的预计热层占用。
    pub projected_hot: TierUsageSummary,
    /// 计划执行后的预计温层占用。
    pub projected_warm: TierUsageSummary,
    /// 计划执行后的预计冷层占用。
    pub projected_cold: TierUsageSummary,
    /// 计划执行后的预计跨层总字节数。
    pub projected_total_bytes: u64,
    /// 若热层因保护/兜底限制仍超出配额则为 `true`。
    pub unresolved_hot_overflow: bool,
    /// 若温层因保护/兜底限制仍超出配额则为 `true`。
    pub unresolved_warm_overflow: bool,
    /// 若冷层因保护/兜底限制仍超出配额则为 `true`。
    pub unresolved_cold_overflow: bool,
    /// 若全局字节预算因保护/兜底限制仍超出配额则为 `true`。
    pub unresolved_global_overflow: bool,
}

/// 规划器当前状态与历史提交统计汇总。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionTierPlannerStats {
    /// 当前跟踪的快照总数。
    pub tracked_snapshots: usize,
    /// 当前跨层总字节占用（饱和至 `u64::MAX`）。
    pub total_bytes: u64,
    /// 热层当前占用汇总。
    pub hot: TierUsageSummary,
    /// 温层当前占用汇总。
    pub warm: TierUsageSummary,
    /// 冷层当前占用汇总。
    pub cold: TierUsageSummary,
    /// 累计已提交的保留计划次数。
    pub total_plans_committed: u64,
    /// 累计已提交的跨层降级次数。
    pub total_demotions_committed: u64,
    /// 累计已提交的快照淘汰次数。
    pub total_evictions_committed: u64,
    /// 累计已通过淘汰回收的总字节数。
    pub total_reclaimed_bytes: u64,
}

/// 分层保留规划器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetentionTierPlannerError {
    /// 配置参数非法。
    InvalidConfig(&'static str),
    /// 快照元数据非法。
    InvalidSnapshot(&'static str),
    /// 重复注册已存在的快照标识。
    DuplicateSnapshotId(String),
    /// 未找到目标快照标识。
    SnapshotNotFound(String),
    /// 已达到最大跟踪快照容量上限。
    CapacityExceeded { max_tracked_snapshots: usize },
    /// 提交计划与当前权威状态不匹配或违反保护红线。
    PlanMismatch {
        snapshot_id: String,
        reason: &'static str,
    },
}

impl fmt::Display for RetentionTierPlannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => {
                write!(f, "invalid retention tier planner config: {msg}")
            }
            Self::InvalidSnapshot(msg) => write!(f, "invalid snapshot metadata: {msg}"),
            Self::DuplicateSnapshotId(id) => write!(f, "duplicate snapshot id: {id}"),
            Self::SnapshotNotFound(id) => write!(f, "snapshot not found: {id}"),
            Self::CapacityExceeded {
                max_tracked_snapshots,
            } => write!(
                f,
                "tracked snapshot capacity exceeded (max: {max_tracked_snapshots})"
            ),
            Self::PlanMismatch {
                snapshot_id,
                reason,
            } => write!(f, "retention plan mismatch for '{snapshot_id}': {reason}"),
        }
    }
}

impl std::error::Error for RetentionTierPlannerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveSnapshotRetentionTierPlannerState {
    config: RetentionTierPlannerConfig,
    snapshots: BTreeMap<String, SnapshotRetentionMetadata>,
    total_plans_committed: u64,
    total_demotions_committed: u64,
    total_evictions_committed: u64,
    total_reclaimed_bytes: u64,
    last_committed_tick: Option<u64>,
}

impl SaveSnapshotRetentionTierPlannerState {
    fn new(config: RetentionTierPlannerConfig) -> Self {
        Self {
            config,
            snapshots: BTreeMap::new(),
            total_plans_committed: 0,
            total_demotions_committed: 0,
            total_evictions_committed: 0,
            total_reclaimed_bytes: 0,
            last_committed_tick: None,
        }
    }

    fn reset_runtime_keeping_config(&mut self) {
        self.snapshots.clear();
        self.total_plans_committed = 0;
        self.total_demotions_committed = 0;
        self.total_evictions_committed = 0;
        self.total_reclaimed_bytes = 0;
        self.last_committed_tick = None;
    }
}

/// 确定性存档快照分层保留规划器（支持 PIE 零残留回滚与 BLAKE3 状态摘要）。
#[derive(Debug, Clone)]
pub struct SaveSnapshotRetentionTierPlanner {
    state: SaveSnapshotRetentionTierPlannerState,
    pie_snapshot: Option<SaveSnapshotRetentionTierPlannerState>,
}

impl Default for SaveSnapshotRetentionTierPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveSnapshotRetentionTierPlanner {
    /// 使用默认三层配额配置构造规划器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SaveSnapshotRetentionTierPlannerState::new(RetentionTierPlannerConfig::default()),
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置构造规划器并执行参数合法性校验。
    pub fn with_config(
        config: RetentionTierPlannerConfig,
    ) -> Result<Self, RetentionTierPlannerError> {
        config.validate()?;
        Ok(Self {
            state: SaveSnapshotRetentionTierPlannerState::new(config),
            pie_snapshot: None,
        })
    }

    /// 返回当前生效的不可变配置引用。
    #[must_use]
    pub const fn config(&self) -> &RetentionTierPlannerConfig {
        &self.state.config
    }

    /// 登记一个全新存档快照；若 ID 已存在或超出容量上限则返回错误。
    pub fn register_snapshot(
        &mut self,
        metadata: SnapshotRetentionMetadata,
    ) -> Result<(), RetentionTierPlannerError> {
        metadata.validate()?;
        if self.state.snapshots.contains_key(&metadata.snapshot_id) {
            return Err(RetentionTierPlannerError::DuplicateSnapshotId(
                metadata.snapshot_id,
            ));
        }
        if self.state.snapshots.len() >= self.state.config.max_tracked_snapshots {
            return Err(RetentionTierPlannerError::CapacityExceeded {
                max_tracked_snapshots: self.state.config.max_tracked_snapshots,
            });
        }
        self.state
            .snapshots
            .insert(metadata.snapshot_id.clone(), metadata);
        Ok(())
    }

    /// 插入或更新一个存档快照；返回 `true` 表示新建，`false` 表示覆盖更新。
    pub fn upsert_snapshot(
        &mut self,
        metadata: SnapshotRetentionMetadata,
    ) -> Result<bool, RetentionTierPlannerError> {
        metadata.validate()?;
        let exists = self.state.snapshots.contains_key(&metadata.snapshot_id);
        if !exists && self.state.snapshots.len() >= self.state.config.max_tracked_snapshots {
            return Err(RetentionTierPlannerError::CapacityExceeded {
                max_tracked_snapshots: self.state.config.max_tracked_snapshots,
            });
        }
        self.state
            .snapshots
            .insert(metadata.snapshot_id.clone(), metadata);
        Ok(!exists)
    }

    /// 按 ID 移除已跟踪的快照并返回其元数据。
    pub fn remove_snapshot(
        &mut self,
        snapshot_id: &str,
    ) -> Result<SnapshotRetentionMetadata, RetentionTierPlannerError> {
        self.state
            .snapshots
            .remove(snapshot_id)
            .ok_or_else(|| RetentionTierPlannerError::SnapshotNotFound(snapshot_id.to_owned()))
    }

    /// 单调更新目标快照的最近访问时间戳（`last_accessed_tick = max(old, accessed_tick)`）。
    pub fn touch_snapshot(
        &mut self,
        snapshot_id: &str,
        accessed_tick: u64,
    ) -> Result<(), RetentionTierPlannerError> {
        let entry =
            self.state.snapshots.get_mut(snapshot_id).ok_or_else(|| {
                RetentionTierPlannerError::SnapshotNotFound(snapshot_id.to_owned())
            })?;
        entry.last_accessed_tick = entry.last_accessed_tick.max(accessed_tick);
        Ok(())
    }

    /// 设置目标快照的钉选保护状态。
    pub fn set_pinned(
        &mut self,
        snapshot_id: &str,
        pinned: bool,
    ) -> Result<(), RetentionTierPlannerError> {
        let entry =
            self.state.snapshots.get_mut(snapshot_id).ok_or_else(|| {
                RetentionTierPlannerError::SnapshotNotFound(snapshot_id.to_owned())
            })?;
        entry.pinned = pinned;
        Ok(())
    }

    /// 设置目标快照的关键里程碑保护状态。
    pub fn set_protected_milestone(
        &mut self,
        snapshot_id: &str,
        protected_milestone: bool,
    ) -> Result<(), RetentionTierPlannerError> {
        let entry =
            self.state.snapshots.get_mut(snapshot_id).ok_or_else(|| {
                RetentionTierPlannerError::SnapshotNotFound(snapshot_id.to_owned())
            })?;
        entry.protected_milestone = protected_milestone;
        Ok(())
    }

    /// 按 ID 查询单个快照元数据。
    #[must_use]
    pub fn get_snapshot(&self, snapshot_id: &str) -> Option<&SnapshotRetentionMetadata> {
        self.state.snapshots.get(snapshot_id)
    }

    /// 返回所有已跟踪快照的有序映射（按 `snapshot_id` 字典序）。
    #[must_use]
    pub const fn snapshots(&self) -> &BTreeMap<String, SnapshotRetentionMetadata> {
        &self.state.snapshots
    }

    /// 返回指定层级内按 `snapshot_id` 升序排列的全部快照引用。
    #[must_use]
    pub fn snapshots_in_tier(&self, tier: RetentionTier) -> Vec<&SnapshotRetentionMetadata> {
        self.state
            .snapshots
            .values()
            .filter(|meta| meta.tier == tier)
            .collect()
    }

    /// 统计指定层级的当前占用汇总。
    #[must_use]
    pub fn tier_usage(&self, tier: RetentionTier) -> TierUsageSummary {
        compute_tier_usage(&self.state.snapshots, tier)
    }

    /// 返回规划器当前状态与累计提交统计。
    #[must_use]
    pub fn stats(&self) -> RetentionTierPlannerStats {
        let hot = compute_tier_usage(&self.state.snapshots, RetentionTier::Hot);
        let warm = compute_tier_usage(&self.state.snapshots, RetentionTier::Warm);
        let cold = compute_tier_usage(&self.state.snapshots, RetentionTier::Cold);
        let total_bytes = compute_total_bytes_saturated(&self.state.snapshots);
        RetentionTierPlannerStats {
            tracked_snapshots: self.state.snapshots.len(),
            total_bytes,
            hot,
            warm,
            cold,
            total_plans_committed: self.state.total_plans_committed,
            total_demotions_committed: self.state.total_demotions_committed,
            total_evictions_committed: self.state.total_evictions_committed,
            total_reclaimed_bytes: self.state.total_reclaimed_bytes,
        }
    }

    /// 基于当前状态执行纯只读分层保留规划（按 `Hot -> Warm -> Cold -> Global` 确定性级联）。
    #[must_use]
    pub fn plan_retention(&self, current_tick: u64) -> RetentionTierPlan {
        let mut sim = self.state.snapshots.clone();
        let mut actions = Vec::new();
        let mut protected_skipped_ids = BTreeSet::new();
        let mut demoted_count: usize = 0;
        let mut evicted_count: usize = 0;
        let mut reclaimed_bytes: u128 = 0;

        let unresolved_hot_overflow = self.plan_single_tier(
            &mut sim,
            RetentionTier::Hot,
            current_tick,
            &mut actions,
            &mut protected_skipped_ids,
            &mut demoted_count,
            &mut evicted_count,
            &mut reclaimed_bytes,
        );
        let unresolved_warm_overflow = self.plan_single_tier(
            &mut sim,
            RetentionTier::Warm,
            current_tick,
            &mut actions,
            &mut protected_skipped_ids,
            &mut demoted_count,
            &mut evicted_count,
            &mut reclaimed_bytes,
        );
        let unresolved_cold_overflow = self.plan_single_tier(
            &mut sim,
            RetentionTier::Cold,
            current_tick,
            &mut actions,
            &mut protected_skipped_ids,
            &mut demoted_count,
            &mut evicted_count,
            &mut reclaimed_bytes,
        );
        let unresolved_global_overflow = self.plan_global_bytes(
            &mut sim,
            &mut actions,
            &mut protected_skipped_ids,
            &mut evicted_count,
            &mut reclaimed_bytes,
        );

        let projected_hot = compute_tier_usage(&sim, RetentionTier::Hot);
        let projected_warm = compute_tier_usage(&sim, RetentionTier::Warm);
        let projected_cold = compute_tier_usage(&sim, RetentionTier::Cold);
        let projected_total_bytes = compute_total_bytes_saturated(&sim);

        RetentionTierPlan {
            plan_tick: current_tick,
            actions,
            demoted_count,
            evicted_count,
            reclaimed_bytes: u64::try_from(reclaimed_bytes).unwrap_or(u64::MAX),
            protected_skipped_ids,
            projected_hot,
            projected_warm,
            projected_cold,
            projected_total_bytes,
            unresolved_hot_overflow,
            unresolved_warm_overflow,
            unresolved_cold_overflow,
            unresolved_global_overflow,
        }
    }

    /// 原子校验并提交一份先前生成的 `RetentionTierPlan`。
    ///
    /// 若任一动作与当前状态不匹配、目标层级跃迁非法或试图操作受保护快照，
    /// 则整批拒绝提交并保持规划器原状态完全不变。
    pub fn commit_plan(
        &mut self,
        plan: &RetentionTierPlan,
    ) -> Result<(), RetentionTierPlannerError> {
        let mut sim = self.state.snapshots.clone();
        let mut demotions: u64 = 0;
        let mut evictions: u64 = 0;
        let mut reclaimed: u128 = 0;

        for action in &plan.actions {
            let Some(existing) = sim.get(&action.snapshot_id).cloned() else {
                return Err(RetentionTierPlannerError::PlanMismatch {
                    snapshot_id: action.snapshot_id.clone(),
                    reason: "snapshot not found in current state",
                });
            };
            if existing.size_bytes != action.size_bytes {
                return Err(RetentionTierPlannerError::PlanMismatch {
                    snapshot_id: action.snapshot_id.clone(),
                    reason: "snapshot size_bytes changed since plan generation",
                });
            }

            match action.kind {
                RetentionActionKind::Demote { from, to } => {
                    if existing.tier != from {
                        return Err(RetentionTierPlannerError::PlanMismatch {
                            snapshot_id: action.snapshot_id.clone(),
                            reason: "snapshot source tier mismatch for demotion",
                        });
                    }
                    if from.next_lower() != Some(to) {
                        return Err(RetentionTierPlannerError::PlanMismatch {
                            snapshot_id: action.snapshot_id.clone(),
                            reason: "demotion must target immediate lower tier",
                        });
                    }
                    if self.state.config.pin_exempts_from_demotion && existing.is_protected() {
                        return Err(RetentionTierPlannerError::PlanMismatch {
                            snapshot_id: action.snapshot_id.clone(),
                            reason: "cannot demote protected or pinned snapshot",
                        });
                    }
                    if let Some(slot) = sim.get_mut(&action.snapshot_id) {
                        slot.tier = to;
                    }
                    demotions = demotions.saturating_add(1);
                }
                RetentionActionKind::Evict { from } => {
                    if existing.tier != from {
                        return Err(RetentionTierPlannerError::PlanMismatch {
                            snapshot_id: action.snapshot_id.clone(),
                            reason: "snapshot source tier mismatch for eviction",
                        });
                    }
                    if existing.is_protected() {
                        return Err(RetentionTierPlannerError::PlanMismatch {
                            snapshot_id: action.snapshot_id.clone(),
                            reason: "cannot evict protected or pinned snapshot",
                        });
                    }
                    sim.remove(&action.snapshot_id);
                    evictions = evictions.saturating_add(1);
                    reclaimed = reclaimed.saturating_add(u128::from(existing.size_bytes));
                }
            }
        }

        if self.state.snapshots.len() >= self.state.config.global_min_retain_count
            && sim.len() < self.state.config.global_min_retain_count
        {
            return Err(RetentionTierPlannerError::PlanMismatch {
                snapshot_id: String::new(),
                reason: "plan violates global_min_retain_count floor",
            });
        }

        self.state.snapshots = sim;
        self.state.total_plans_committed = self.state.total_plans_committed.saturating_add(1);
        self.state.total_demotions_committed = self
            .state
            .total_demotions_committed
            .saturating_add(demotions);
        self.state.total_evictions_committed = self
            .state
            .total_evictions_committed
            .saturating_add(evictions);
        let reclaimed_u64 = u64::try_from(reclaimed).unwrap_or(u64::MAX);
        self.state.total_reclaimed_bytes = self
            .state
            .total_reclaimed_bytes
            .saturating_add(reclaimed_u64);
        self.state.last_committed_tick = Some(plan.plan_tick);
        Ok(())
    }

    /// 便捷入口：立即生成分层保留计划并原子提交，返回已生效的计划。
    pub fn plan_and_commit(&mut self, current_tick: u64) -> RetentionTierPlan {
        let plan = self.plan_retention(current_tick);
        // 由当前权威状态即时生成的计划必然满足全部校验不变量。
        let _ = self.commit_plan(&plan);
        plan
    }

    /// 清空全部运行态快照与累计计数器，同时保留不可变配置（供 PIE 重置使用）。
    pub fn reset_for_pie(&mut self) {
        self.state.reset_runtime_keeping_config();
    }

    /// 计算当前规划器完整状态的域分离 BLAKE3 确定性摘要。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_SNAPSHOT_RETENTION_TIER_PLANNER_STATE_DOMAIN);

        let cfg = &self.state.config;
        hash_tier_policy(&mut hasher, &cfg.hot);
        hash_tier_policy(&mut hasher, &cfg.warm);
        hash_tier_policy(&mut hasher, &cfg.cold);
        hash_opt_u64(&mut hasher, cfg.global_max_bytes);
        hasher.update(&(cfg.global_min_retain_count as u64).to_le_bytes());
        hasher.update(&(cfg.max_tracked_snapshots as u64).to_le_bytes());
        hasher.update(&[u8::from(cfg.pin_exempts_from_demotion)]);

        hasher.update(&(self.state.snapshots.len() as u64).to_le_bytes());
        for (id, meta) in &self.state.snapshots {
            hash_str(&mut hasher, id);
            hash_str(&mut hasher, &meta.slot_key);
            hasher.update(&[meta.tier.hash_tag()]);
            hasher.update(&meta.size_bytes.to_le_bytes());
            hasher.update(&meta.created_tick.to_le_bytes());
            hasher.update(&meta.last_accessed_tick.to_le_bytes());
            hasher.update(&[meta.priority.hash_tag()]);
            hasher.update(&[u8::from(meta.pinned)]);
            hasher.update(&[u8::from(meta.protected_milestone)]);
        }

        hasher.update(&self.state.total_plans_committed.to_le_bytes());
        hasher.update(&self.state.total_demotions_committed.to_le_bytes());
        hasher.update(&self.state.total_evictions_committed.to_le_bytes());
        hasher.update(&self.state.total_reclaimed_bytes.to_le_bytes());
        hash_opt_u64(&mut hasher, self.state.last_committed_tick);

        *hasher.finalize().as_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_single_tier(
        &self,
        sim: &mut BTreeMap<String, SnapshotRetentionMetadata>,
        tier: RetentionTier,
        current_tick: u64,
        actions: &mut Vec<RetentionPlanAction>,
        protected_skipped_ids: &mut BTreeSet<String>,
        demoted_count: &mut usize,
        evicted_count: &mut usize,
        reclaimed_bytes: &mut u128,
    ) -> bool {
        let policy = self.state.config.policy_for(tier);
        let next_tier = tier.next_lower();

        // 1. 先处理超龄快照（若配置了 max_age_ticks）。
        if let Some(max_age) = policy.max_age_ticks {
            let mut aged_candidates = Vec::new();
            for meta in sim.values().filter(|m| m.tier == tier) {
                let age = current_tick.saturating_sub(meta.created_tick);
                if age > max_age {
                    if self.is_exempt_from_tier_action(meta, next_tier.is_none()) {
                        protected_skipped_ids.insert(meta.snapshot_id.clone());
                    } else {
                        aged_candidates.push(CandidateKey::from_meta(meta));
                    }
                }
            }
            aged_candidates.sort();

            for cand in aged_candidates {
                let tier_count = count_in_tier(sim, tier);
                if tier_count <= policy.min_retain_count {
                    protected_skipped_ids.insert(cand.snapshot_id);
                    continue;
                }
                if next_tier.is_none() && sim.len() <= self.state.config.global_min_retain_count {
                    protected_skipped_ids.insert(cand.snapshot_id);
                    continue;
                }
                apply_sim_action(
                    sim,
                    &cand.snapshot_id,
                    tier,
                    next_tier,
                    RetentionActionReason::TierAgeExceeded,
                    actions,
                    demoted_count,
                    evicted_count,
                    reclaimed_bytes,
                );
            }
        }

        // 2. 再处理层级数量与字节配额超限。
        let mut eligible = Vec::new();
        for meta in sim.values().filter(|m| m.tier == tier) {
            if !self.is_exempt_from_tier_action(meta, next_tier.is_none()) {
                eligible.push(CandidateKey::from_meta(meta));
            }
        }
        eligible.sort();

        for cand in eligible {
            let (tier_count, tier_bytes) = count_and_bytes_in_tier(sim, tier);
            let reason = if tier_count > policy.max_snapshots {
                Some(RetentionActionReason::TierCountExceeded)
            } else if tier_bytes > u128::from(policy.max_bytes) {
                Some(RetentionActionReason::TierBytesExceeded)
            } else {
                None
            };
            let Some(reason) = reason else {
                break;
            };

            if tier_count <= policy.min_retain_count {
                protected_skipped_ids.insert(cand.snapshot_id);
                break;
            }
            if next_tier.is_none() && sim.len() <= self.state.config.global_min_retain_count {
                protected_skipped_ids.insert(cand.snapshot_id);
                break;
            }

            apply_sim_action(
                sim,
                &cand.snapshot_id,
                tier,
                next_tier,
                reason,
                actions,
                demoted_count,
                evicted_count,
                reclaimed_bytes,
            );
        }

        let (final_count, final_bytes) = count_and_bytes_in_tier(sim, tier);
        let unresolved =
            final_count > policy.max_snapshots || final_bytes > u128::from(policy.max_bytes);
        if unresolved {
            for meta in sim.values().filter(|m| m.tier == tier) {
                if self.is_exempt_from_tier_action(meta, next_tier.is_none())
                    || final_count <= policy.min_retain_count
                    || (next_tier.is_none()
                        && sim.len() <= self.state.config.global_min_retain_count)
                {
                    protected_skipped_ids.insert(meta.snapshot_id.clone());
                }
            }
        }
        unresolved
    }

    fn plan_global_bytes(
        &self,
        sim: &mut BTreeMap<String, SnapshotRetentionMetadata>,
        actions: &mut Vec<RetentionPlanAction>,
        protected_skipped_ids: &mut BTreeSet<String>,
        evicted_count: &mut usize,
        reclaimed_bytes: &mut u128,
    ) -> bool {
        let Some(global_max) = self.state.config.global_max_bytes else {
            return false;
        };

        let mut total_bytes = compute_total_bytes_u128(sim);
        if total_bytes <= u128::from(global_max) {
            return false;
        }

        // 全局超限时优先从更低层级（Cold -> Warm -> Hot）按确定性优先级淘汰非保护快照。
        let mut candidates: Vec<(Reverse<u8>, CandidateKey, RetentionTier)> = sim
            .values()
            .filter(|meta| !meta.is_protected())
            .map(|meta| {
                (
                    Reverse(meta.tier.rank()),
                    CandidateKey::from_meta(meta),
                    meta.tier,
                )
            })
            .collect();
        candidates.sort();

        for (_, cand, tier) in candidates {
            if total_bytes <= u128::from(global_max) {
                break;
            }
            if sim.len() <= self.state.config.global_min_retain_count {
                protected_skipped_ids.insert(cand.snapshot_id);
                break;
            }
            let tier_policy = self.state.config.policy_for(tier);
            if count_in_tier(sim, tier) <= tier_policy.min_retain_count {
                protected_skipped_ids.insert(cand.snapshot_id);
                continue;
            }

            if let Some(removed) = sim.remove(&cand.snapshot_id) {
                let sz = u128::from(removed.size_bytes);
                total_bytes = total_bytes.saturating_sub(sz);
                *reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                *evicted_count = evicted_count.saturating_add(1);
                actions.push(RetentionPlanAction {
                    snapshot_id: removed.snapshot_id,
                    kind: RetentionActionKind::Evict { from: tier },
                    reason: RetentionActionReason::GlobalBytesExceeded,
                    size_bytes: removed.size_bytes,
                });
            }
        }

        let unresolved = total_bytes > u128::from(global_max);
        if unresolved {
            for meta in sim.values() {
                if meta.is_protected()
                    || sim.len() <= self.state.config.global_min_retain_count
                    || count_in_tier(sim, meta.tier)
                        <= self.state.config.policy_for(meta.tier).min_retain_count
                {
                    protected_skipped_ids.insert(meta.snapshot_id.clone());
                }
            }
        }
        unresolved
    }

    #[must_use]
    const fn is_exempt_from_tier_action(
        &self,
        meta: &SnapshotRetentionMetadata,
        is_eviction: bool,
    ) -> bool {
        if !meta.is_protected() {
            return false;
        }
        is_eviction || self.state.config.pin_exempts_from_demotion
    }
}

impl PieParticipant for SaveSnapshotRetentionTierPlanner {
    fn participant_name(&self) -> &'static str {
        "SaveSnapshotRetentionTierPlanner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateKey {
    priority_rank: u8,
    last_accessed_tick: u64,
    created_tick: u64,
    snapshot_id: String,
}

impl CandidateKey {
    fn from_meta(meta: &SnapshotRetentionMetadata) -> Self {
        Self {
            priority_rank: meta.priority.rank(),
            last_accessed_tick: meta.last_accessed_tick,
            created_tick: meta.created_tick,
            snapshot_id: meta.snapshot_id.clone(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_sim_action(
    sim: &mut BTreeMap<String, SnapshotRetentionMetadata>,
    snapshot_id: &str,
    from: RetentionTier,
    next_tier: Option<RetentionTier>,
    reason: RetentionActionReason,
    actions: &mut Vec<RetentionPlanAction>,
    demoted_count: &mut usize,
    evicted_count: &mut usize,
    reclaimed_bytes: &mut u128,
) {
    if let Some(to) = next_tier {
        if let Some(entry) = sim.get_mut(snapshot_id) {
            entry.tier = to;
            *demoted_count = demoted_count.saturating_add(1);
            actions.push(RetentionPlanAction {
                snapshot_id: entry.snapshot_id.clone(),
                kind: RetentionActionKind::Demote { from, to },
                reason,
                size_bytes: entry.size_bytes,
            });
        }
    } else if let Some(removed) = sim.remove(snapshot_id) {
        *evicted_count = evicted_count.saturating_add(1);
        *reclaimed_bytes = reclaimed_bytes.saturating_add(u128::from(removed.size_bytes));
        actions.push(RetentionPlanAction {
            snapshot_id: removed.snapshot_id,
            kind: RetentionActionKind::Evict { from },
            reason,
            size_bytes: removed.size_bytes,
        });
    }
}

fn count_in_tier(
    snapshots: &BTreeMap<String, SnapshotRetentionMetadata>,
    tier: RetentionTier,
) -> usize {
    snapshots.values().filter(|meta| meta.tier == tier).count()
}

fn count_and_bytes_in_tier(
    snapshots: &BTreeMap<String, SnapshotRetentionMetadata>,
    tier: RetentionTier,
) -> (usize, u128) {
    let mut count: usize = 0;
    let mut bytes: u128 = 0;
    for meta in snapshots.values().filter(|m| m.tier == tier) {
        count = count.saturating_add(1);
        bytes = bytes.saturating_add(u128::from(meta.size_bytes));
    }
    (count, bytes)
}

fn compute_tier_usage(
    snapshots: &BTreeMap<String, SnapshotRetentionMetadata>,
    tier: RetentionTier,
) -> TierUsageSummary {
    let mut snapshot_count: usize = 0;
    let mut protected_count: usize = 0;
    let mut total_bytes: u128 = 0;
    for meta in snapshots.values().filter(|m| m.tier == tier) {
        snapshot_count = snapshot_count.saturating_add(1);
        if meta.is_protected() {
            protected_count = protected_count.saturating_add(1);
        }
        total_bytes = total_bytes.saturating_add(u128::from(meta.size_bytes));
    }
    TierUsageSummary {
        snapshot_count,
        protected_count,
        total_bytes: u64::try_from(total_bytes).unwrap_or(u64::MAX),
    }
}

fn compute_total_bytes_u128(snapshots: &BTreeMap<String, SnapshotRetentionMetadata>) -> u128 {
    snapshots.values().fold(0_u128, |acc, meta| {
        acc.saturating_add(u128::from(meta.size_bytes))
    })
}

fn compute_total_bytes_saturated(snapshots: &BTreeMap<String, SnapshotRetentionMetadata>) -> u64 {
    u64::try_from(compute_total_bytes_u128(snapshots)).unwrap_or(u64::MAX)
}

fn hash_tier_policy(hasher: &mut blake3::Hasher, policy: &TierQuotaPolicy) {
    hasher.update(&(policy.max_snapshots as u64).to_le_bytes());
    hasher.update(&policy.max_bytes.to_le_bytes());
    hash_opt_u64(hasher, policy.max_age_ticks);
    hasher.update(&(policy.min_retain_count as u64).to_le_bytes());
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str(hasher: &mut blake3::Hasher, text: &str) {
    hasher.update(&(text.len() as u64).to_le_bytes());
    hasher.update(text.as_bytes());
}
