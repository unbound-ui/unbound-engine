//! 确定性存档存储配额硬上限与淘汰规划器（Save Storage Quota Eviction Planner）。
//!
//! 本模块以纯整数（字节数 `u64`/`u128`、逻辑时间戳 `u64` tick）与 `BTreeMap` / `BTreeSet`
//! 作为各存档槽位占用与保护状态的单一权威（SSOT）：
//! - 在写入前执行只读空间预检与确定性淘汰规划（`plan_write`）；
//! - 保护 `pinned == true`、`SystemConfig`、当前写入目标 `target_slot` 及最新的
//!   `min_autosave_keep_count` 个自动存档，其余候选严格按
//!   `(evict_priority_rank(category), last_written_tick, slot_id)` 升序淘汰；
//! - 全程采用 `u128` 核算净增量与总占用，杜绝 `u64` 溢出；
//! - `commit_plan` 提供事务原子性校验，任何非法淘汰或超配额状态均拒绝提交并保持原状态不变；
//! - 提供域隔离 BLAKE3 `state_hash()` 与 `PieParticipant` 零残留支持。

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// `SaveStorageQuotaEvictionPlanner::state_hash()` 使用的 BLAKE3 域隔离前缀。
pub const SAVE_STORAGE_QUOTA_EVICTION_PLANNER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_storage_quota_eviction_planner.v1";

/// 存档存储配额槽位唯一标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct QuotaSlotId(pub u64);

/// 存档槽位分类，决定配额淘汰优先级与硬保护语义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SaveSlotCategory {
    /// 自动存档（淘汰优先级最高，但受 `min_autosave_keep_count` 保留保护）。
    AutoSave,
    /// 快速存档（次优先淘汰）。
    QuickSave,
    /// 手工存档（再次优先淘汰）。
    ManualSave,
    /// 系统配置（永久受保护，绝不淘汰）。
    SystemConfig,
}

impl SaveSlotCategory {
    /// 返回分类的确定性淘汰优先级（数值越小越先被淘汰）。
    #[must_use]
    const fn evict_priority_rank(self) -> u8 {
        match self {
            Self::AutoSave => 0,
            Self::QuickSave => 1,
            Self::ManualSave => 2,
            Self::SystemConfig => 3,
        }
    }

    /// 返回用于哈希编码的稳定分类标签字节。
    #[must_use]
    const fn hash_tag(self) -> u8 {
        match self {
            Self::AutoSave => 0,
            Self::QuickSave => 1,
            Self::ManualSave => 2,
            Self::SystemConfig => 3,
        }
    }
}

/// 单个已登记存档槽位的占用、分类、写入时序与钉选保护信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSlotEntry {
    pub slot_id: QuotaSlotId,
    pub category: SaveSlotCategory,
    pub size_bytes: u64,
    pub last_written_tick: u64,
    pub pinned: bool,
}

/// 存档存储配额规划器的不可变配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveQuotaConfig {
    /// 存档总存储配额硬上限（字节，必须大于 0）。
    pub total_quota_bytes: u64,
    /// 自动存档淘汰时至少保留的最新自动存档数量。
    pub min_autosave_keep_count: usize,
    /// 账本允许跟踪的最大槽位数量（必须大于 0）。
    pub max_tracked_slots: usize,
}

/// 写入前只读规划生成的确定性淘汰方案。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionPlan {
    /// 待写入的目标槽位 ID。
    pub target_slot: QuotaSlotId,
    /// 本次写入的新数据大小（字节）。
    pub incoming_bytes: u64,
    /// 按确定性淘汰顺序排列的待删除槽位列表。
    pub evict_slots: Vec<QuotaSlotId>,
    /// 本次计划待回收的总字节数（饱和累加至 `u64::MAX`）。
    pub reclaimed_bytes: u64,
    /// 执行淘汰并写入目标槽位后的预计总占用字节数。
    pub projected_used_bytes: u64,
}

/// 存档存储配额规划与提交过程中的错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveQuotaError {
    /// 配额配置或提交计划参数非法。
    InvalidConfig(&'static str),
    /// 槽位数量已达到 `max_tracked_slots` 上限且无法回收足够槽位。
    CapacityExceeded,
    /// 单个写入包大小已超过总存储配额硬上限。
    EntryExceedsTotalQuota {
        incoming_bytes: u64,
        total_quota_bytes: u64,
    },
    /// 淘汰全部可回收槽位后仍缺少指定字节空间。
    InsufficientReclaimableSpace { deficit_bytes: u64 },
}

impl fmt::Display for SaveQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid save quota config or plan: {msg}"),
            Self::CapacityExceeded => write!(f, "tracked save slot capacity exceeded"),
            Self::EntryExceedsTotalQuota {
                incoming_bytes,
                total_quota_bytes,
            } => write!(
                f,
                "incoming save size ({incoming_bytes} bytes) exceeds total quota ({total_quota_bytes} bytes)"
            ),
            Self::InsufficientReclaimableSpace { deficit_bytes } => write!(
                f,
                "insufficient reclaimable save space (deficit: {deficit_bytes} bytes)"
            ),
        }
    }
}

impl std::error::Error for SaveQuotaError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveStorageQuotaEvictionPlannerState {
    slots: BTreeMap<QuotaSlotId, QuotaSlotEntry>,
}

impl SaveStorageQuotaEvictionPlannerState {
    const fn empty() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }
}

/// 确定性存档存储配额硬上限校验与优先级淘汰规划器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveStorageQuotaEvictionPlanner {
    config: SaveQuotaConfig,
    state: SaveStorageQuotaEvictionPlannerState,
    pie_snapshot: Option<SaveStorageQuotaEvictionPlannerState>,
}

impl SaveStorageQuotaEvictionPlanner {
    /// 使用指定不可变配置构造空的存储配额淘汰规划器。
    ///
    /// 若 `total_quota_bytes == 0` 或 `max_tracked_slots == 0`，返回
    /// `Err(SaveQuotaError::InvalidConfig(_))`。
    pub fn new(config: SaveQuotaConfig) -> Result<Self, SaveQuotaError> {
        if config.total_quota_bytes == 0 {
            return Err(SaveQuotaError::InvalidConfig(
                "total_quota_bytes must be greater than 0",
            ));
        }
        if config.max_tracked_slots == 0 {
            return Err(SaveQuotaError::InvalidConfig(
                "max_tracked_slots must be greater than 0",
            ));
        }

        Ok(Self {
            config,
            state: SaveStorageQuotaEvictionPlannerState::empty(),
            pie_snapshot: None,
        })
    }

    /// 登记或更新磁盘上已存在的存档槽位记录。
    ///
    /// 若登记新槽位会导致槽位数超过 `max_tracked_slots`，返回
    /// `Err(SaveQuotaError::CapacityExceeded)` 且不修改内部状态。
    pub fn register_existing_slot(&mut self, entry: QuotaSlotEntry) -> Result<(), SaveQuotaError> {
        let is_existing = self.state.slots.contains_key(&entry.slot_id);
        if !is_existing && self.state.slots.len() >= self.config.max_tracked_slots {
            return Err(SaveQuotaError::CapacityExceeded);
        }
        self.state.slots.insert(entry.slot_id, entry);
        Ok(())
    }

    /// 设置指定槽位的钉选（Pin）保护状态，返回该槽位是否存在。
    ///
    /// `pinned == true` 的槽位在淘汰规划中绝不会被选中。
    pub fn set_pinned(&mut self, slot_id: QuotaSlotId, pinned: bool) -> bool {
        if let Some(entry) = self.state.slots.get_mut(&slot_id) {
            entry.pinned = pinned;
            true
        } else {
            false
        }
    }

    /// 针对即将写入的 `target_slot` 与 `incoming_bytes` 执行纯只读空间预检与确定性淘汰规划。
    ///
    /// - 不修改内部账本状态；
    /// - 原地覆盖已有 `target_slot` 时先扣除其旧大小；
    /// - 全程使用 `u128` 核算字节占用与缺口，避免 `u64` 溢出。
    pub fn plan_write(
        &self,
        target_slot: QuotaSlotId,
        incoming_bytes: u64,
    ) -> Result<EvictionPlan, SaveQuotaError> {
        if incoming_bytes > self.config.total_quota_bytes {
            return Err(SaveQuotaError::EntryExceedsTotalQuota {
                incoming_bytes,
                total_quota_bytes: self.config.total_quota_bytes,
            });
        }

        let current_total = self.used_bytes_u128();
        let existing_target = self.state.slots.get(&target_slot);
        let is_overwrite = existing_target.is_some();
        let existing_target_bytes = existing_target.map_or(0u128, |e| u128::from(e.size_bytes));

        let base_used = current_total.saturating_sub(existing_target_bytes);
        let projected_before_eviction = base_used + u128::from(incoming_bytes);
        let quota = u128::from(self.config.total_quota_bytes);
        let required_slot_evictions = if is_overwrite {
            0usize
        } else {
            self.state
                .slots
                .len()
                .saturating_add(1)
                .saturating_sub(self.config.max_tracked_slots)
        };

        if projected_before_eviction <= quota && required_slot_evictions == 0 {
            let projected_used_bytes = u64::try_from(projected_before_eviction).unwrap_or(u64::MAX);
            return Ok(EvictionPlan {
                target_slot,
                incoming_bytes,
                evict_slots: Vec::new(),
                reclaimed_bytes: 0,
                projected_used_bytes,
            });
        }

        let protected_autosaves = self.protected_autosave_slots();
        let mut candidates: Vec<&QuotaSlotEntry> = self
            .state
            .slots
            .values()
            .filter(|entry| {
                entry.slot_id != target_slot
                    && !entry.pinned
                    && entry.category != SaveSlotCategory::SystemConfig
                    && !protected_autosaves.contains(&entry.slot_id)
            })
            .collect();

        candidates.sort_by_key(|entry| {
            (
                entry.category.evict_priority_rank(),
                entry.last_written_tick,
                entry.slot_id,
            )
        });

        let mut evict_slots = Vec::new();
        let mut reclaimed_u128 = 0u128;

        for candidate in candidates {
            let current_projected = projected_before_eviction.saturating_sub(reclaimed_u128);
            if current_projected <= quota && evict_slots.len() >= required_slot_evictions {
                break;
            }
            evict_slots.push(candidate.slot_id);
            reclaimed_u128 += u128::from(candidate.size_bytes);
        }

        let final_projected = projected_before_eviction.saturating_sub(reclaimed_u128);
        if final_projected > quota {
            let deficit_u128 = final_projected - quota;
            let deficit_bytes = u64::try_from(deficit_u128).unwrap_or(u64::MAX);
            return Err(SaveQuotaError::InsufficientReclaimableSpace { deficit_bytes });
        }

        if evict_slots.len() < required_slot_evictions {
            return Err(SaveQuotaError::CapacityExceeded);
        }

        let reclaimed_bytes = u64::try_from(reclaimed_u128).unwrap_or(u64::MAX);
        let projected_used_bytes = u64::try_from(final_projected).unwrap_or(u64::MAX);

        Ok(EvictionPlan {
            target_slot,
            incoming_bytes,
            evict_slots,
            reclaimed_bytes,
            projected_used_bytes,
        })
    }

    /// 原子提交一份淘汰与写入计划。
    ///
    /// 在修改任何内部状态前，完整校验：
    /// 1. `new_entry` 与 `plan` 的目标槽位及写入字节数一致，且未超过总配额；
    /// 2. `plan.evict_slots` 无重复、不包含目标槽位、全部存在于当前账本且未受保护；
    /// 3. 提交后的总占用字节数不超过 `total_quota_bytes`，总槽位数不超过 `max_tracked_slots`。
    ///
    /// 若任一校验失败，直接返回错误并保持原状态完全不变。
    pub fn commit_plan(
        &mut self,
        plan: &EvictionPlan,
        new_entry: QuotaSlotEntry,
    ) -> Result<(), SaveQuotaError> {
        if new_entry.slot_id != plan.target_slot {
            return Err(SaveQuotaError::InvalidConfig(
                "new_entry.slot_id does not match plan.target_slot",
            ));
        }
        if new_entry.size_bytes != plan.incoming_bytes {
            return Err(SaveQuotaError::InvalidConfig(
                "new_entry.size_bytes does not match plan.incoming_bytes",
            ));
        }
        if new_entry.size_bytes > self.config.total_quota_bytes {
            return Err(SaveQuotaError::EntryExceedsTotalQuota {
                incoming_bytes: new_entry.size_bytes,
                total_quota_bytes: self.config.total_quota_bytes,
            });
        }

        let protected_autosaves = self.protected_autosave_slots();
        let mut seen_evicts = BTreeSet::new();
        let mut reclaimed_u128 = 0u128;

        for &evict_id in &plan.evict_slots {
            if evict_id == plan.target_slot {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan cannot evict target_slot",
                ));
            }
            if !seen_evicts.insert(evict_id) {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan contains duplicate slot_id",
                ));
            }
            let Some(entry) = self.state.slots.get(&evict_id) else {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan references non-existent slot",
                ));
            };
            if entry.pinned {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan attempts to evict pinned slot",
                ));
            }
            if entry.category == SaveSlotCategory::SystemConfig {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan attempts to evict SystemConfig slot",
                ));
            }
            if protected_autosaves.contains(&evict_id) {
                return Err(SaveQuotaError::InvalidConfig(
                    "eviction plan violates min_autosave_keep_count protection",
                ));
            }
            reclaimed_u128 += u128::from(entry.size_bytes);
        }

        let current_total = self.used_bytes_u128();
        let existing_target = self.state.slots.get(&plan.target_slot);
        let is_overwrite = existing_target.is_some();
        let existing_target_bytes = existing_target.map_or(0u128, |e| u128::from(e.size_bytes));

        let projected_used = current_total
            .saturating_sub(existing_target_bytes)
            .saturating_sub(reclaimed_u128)
            + u128::from(new_entry.size_bytes);
        let quota = u128::from(self.config.total_quota_bytes);
        if projected_used > quota {
            let deficit_bytes = u64::try_from(projected_used - quota).unwrap_or(u64::MAX);
            return Err(SaveQuotaError::InsufficientReclaimableSpace { deficit_bytes });
        }

        let remaining_slots = self
            .state
            .slots
            .len()
            .saturating_sub(seen_evicts.len())
            .saturating_add(usize::from(!is_overwrite));
        if remaining_slots > self.config.max_tracked_slots {
            return Err(SaveQuotaError::CapacityExceeded);
        }

        // 所有校验均已通过，原子应用淘汰与写入变更。
        for &evict_id in &plan.evict_slots {
            self.state.slots.remove(&evict_id);
        }
        self.state.slots.insert(new_entry.slot_id, new_entry);

        Ok(())
    }

    /// 返回当前全部已登记槽位的总占用字节数（内部 `u128` 累加，超出 `u64::MAX` 时饱和返回）。
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        u64::try_from(self.used_bytes_u128()).unwrap_or(u64::MAX)
    }

    /// 返回规划器的不可变配额配置。
    #[must_use]
    pub const fn config(&self) -> &SaveQuotaConfig {
        &self.config
    }

    /// 按槽位 ID 查询当前已登记的槽位元数据。
    #[must_use]
    pub fn slot(&self, slot_id: QuotaSlotId) -> Option<&QuotaSlotEntry> {
        self.state.slots.get(&slot_id)
    }

    /// 返回当前已登记的槽位总数。
    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.state.slots.len()
    }

    /// 判断账本当前是否无任何已登记槽位。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.slots.is_empty()
    }

    /// 计算域隔离的确定性 BLAKE3 状态哈希（统一小端字节序，按 `BTreeMap` 键升序编码）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_STORAGE_QUOTA_EVICTION_PLANNER_STATE_DOMAIN);

        hasher.update(b"\0config\0");
        hasher.update(&self.config.total_quota_bytes.to_le_bytes());
        let min_keep = u64::try_from(self.config.min_autosave_keep_count).unwrap_or(u64::MAX);
        hasher.update(&min_keep.to_le_bytes());
        let max_slots = u64::try_from(self.config.max_tracked_slots).unwrap_or(u64::MAX);
        hasher.update(&max_slots.to_le_bytes());

        hasher.update(b"\0slots\0");
        let slot_count = u64::try_from(self.state.slots.len()).unwrap_or(u64::MAX);
        hasher.update(&slot_count.to_le_bytes());

        for (slot_id, entry) in &self.state.slots {
            hasher.update(&slot_id.0.to_le_bytes());
            hasher.update(&entry.slot_id.0.to_le_bytes());
            hasher.update(&[entry.category.hash_tag()]);
            hasher.update(&entry.size_bytes.to_le_bytes());
            hasher.update(&entry.last_written_tick.to_le_bytes());
            hasher.update(&[u8::from(entry.pinned)]);
        }

        *hasher.finalize().as_bytes()
    }

    /// 清空所有已登记存档槽位记录并保留不可变配额配置，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.state = SaveStorageQuotaEvictionPlannerState::empty();
    }

    #[must_use]
    fn used_bytes_u128(&self) -> u128 {
        self.state
            .slots
            .values()
            .fold(0u128, |acc, entry| acc + u128::from(entry.size_bytes))
    }

    #[must_use]
    fn protected_autosave_slots(&self) -> BTreeSet<QuotaSlotId> {
        if self.config.min_autosave_keep_count == 0 {
            return BTreeSet::new();
        }
        let mut autosaves: Vec<(Reverse<u64>, Reverse<QuotaSlotId>, QuotaSlotId)> = self
            .state
            .slots
            .values()
            .filter(|entry| entry.category == SaveSlotCategory::AutoSave)
            .map(|entry| {
                (
                    Reverse(entry.last_written_tick),
                    Reverse(entry.slot_id),
                    entry.slot_id,
                )
            })
            .collect();

        autosaves.sort_unstable();
        autosaves
            .into_iter()
            .take(self.config.min_autosave_keep_count)
            .map(|(_, _, slot_id)| slot_id)
            .collect()
    }
}

impl PieParticipant for SaveStorageQuotaEvictionPlanner {
    fn participant_name(&self) -> &'static str {
        "SaveStorageQuotaEvictionPlanner"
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
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(
        id: u64,
        category: SaveSlotCategory,
        size_bytes: u64,
        last_written_tick: u64,
        pinned: bool,
    ) -> QuotaSlotEntry {
        QuotaSlotEntry {
            slot_id: QuotaSlotId(id),
            category,
            size_bytes,
            last_written_tick,
            pinned,
        }
    }

    #[test]
    fn new_rejects_zero_quota_and_zero_capacity() {
        let zero_quota = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 0,
            min_autosave_keep_count: 1,
            max_tracked_slots: 8,
        });
        assert!(matches!(zero_quota, Err(SaveQuotaError::InvalidConfig(_))));

        let zero_slots = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 1024,
            min_autosave_keep_count: 0,
            max_tracked_slots: 0,
        });
        assert!(matches!(zero_slots, Err(SaveQuotaError::InvalidConfig(_))));
    }

    #[test]
    fn entry_exceeding_total_quota_returns_error() {
        let Ok(planner) = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 1000,
            min_autosave_keep_count: 0,
            max_tracked_slots: 4,
        }) else {
            panic!("valid config must succeed");
        };

        let err = planner.plan_write(QuotaSlotId(1), 1001);
        assert_eq!(
            err,
            Err(SaveQuotaError::EntryExceedsTotalQuota {
                incoming_bytes: 1001,
                total_quota_bytes: 1000,
            })
        );
    }

    #[test]
    fn u128_accounting_avoids_u64_overflow() {
        let Ok(mut planner) = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: u64::MAX,
            min_autosave_keep_count: 0,
            max_tracked_slots: 4,
        }) else {
            panic!("valid config must succeed");
        };

        assert!(
            planner
                .register_existing_slot(make_entry(
                    1,
                    SaveSlotCategory::AutoSave,
                    u64::MAX - 10,
                    1,
                    false,
                ))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(2, SaveSlotCategory::QuickSave, 100, 2, true,))
                .is_ok()
        );

        // 两槽位之和超出 u64::MAX，used_bytes 饱和而不 panic。
        assert_eq!(planner.used_bytes(), u64::MAX);

        // 写入新槽位 3（大小 50）时，淘汰槽位 1 后总占用为 100 + 50 = 150。
        let Ok(plan) = planner.plan_write(QuotaSlotId(3), 50) else {
            panic!("evicting slot 1 must free enough space");
        };
        assert_eq!(plan.evict_slots, vec![QuotaSlotId(1)]);
        assert_eq!(plan.reclaimed_bytes, u64::MAX - 10);
        assert_eq!(plan.projected_used_bytes, 150);
    }

    #[test]
    fn overwrite_target_slot_subtracts_old_size_and_never_evicts_target() {
        let Ok(mut planner) = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 1000,
            min_autosave_keep_count: 0,
            max_tracked_slots: 4,
        }) else {
            panic!("valid config must succeed");
        };

        assert!(
            planner
                .register_existing_slot(make_entry(1, SaveSlotCategory::AutoSave, 600, 10, false))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(2, SaveSlotCategory::QuickSave, 300, 20, false))
                .is_ok()
        );

        // 原地覆盖槽位 1 为 700 字节：300 + 700 == 1000，无需淘汰任何槽位。
        let Ok(plan) = planner.plan_write(QuotaSlotId(1), 700) else {
            panic!("in-place overwrite within quota must succeed");
        };
        assert!(plan.evict_slots.is_empty());
        assert_eq!(plan.reclaimed_bytes, 0);
        assert_eq!(plan.projected_used_bytes, 1000);

        // 原地覆盖槽位 1 为 800 字节：需淘汰槽位 2，绝不把槽位 1 自身列入淘汰列表。
        let Ok(plan2) = planner.plan_write(QuotaSlotId(1), 800) else {
            panic!("in-place overwrite with eviction must succeed");
        };
        assert_eq!(plan2.evict_slots, vec![QuotaSlotId(2)]);
        assert_eq!(plan2.reclaimed_bytes, 300);
        assert_eq!(plan2.projected_used_bytes, 800);
    }

    #[test]
    fn eviction_order_and_tie_break_are_strictly_deterministic() {
        let Ok(mut planner) = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 1000,
            min_autosave_keep_count: 1,
            max_tracked_slots: 10,
        }) else {
            panic!("valid config must succeed");
        };

        // 注册多分类、同 tick 平局及受保护槽位。
        assert!(
            planner
                .register_existing_slot(make_entry(10, SaveSlotCategory::AutoSave, 200, 100, false))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(5, SaveSlotCategory::AutoSave, 200, 100, false))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(20, SaveSlotCategory::AutoSave, 200, 200, false))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(3, SaveSlotCategory::QuickSave, 200, 50, false))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(2, SaveSlotCategory::ManualSave, 200, 10, false))
                .is_ok()
        );

        // 当前总占用 1000，最新 AutoSave 为 slot 20（受 min_autosave_keep_count=1 保护）。
        // 写入 750 字节需要回收至少 750 字节 -> 应依次淘汰 AutoSave(5) -> AutoSave(10) -> QuickSave(3) -> ManualSave(2)。
        let Ok(plan) = planner.plan_write(QuotaSlotId(99), 750) else {
            panic!("plan must succeed by evicting all non-protected slots");
        };
        assert_eq!(
            plan.evict_slots,
            vec![
                QuotaSlotId(5),
                QuotaSlotId(10),
                QuotaSlotId(3),
                QuotaSlotId(2),
            ]
        );
        assert_eq!(plan.reclaimed_bytes, 800);
        assert_eq!(plan.projected_used_bytes, 950);
    }

    #[test]
    fn register_and_plan_enforce_max_tracked_slots() {
        let Ok(mut planner) = SaveStorageQuotaEvictionPlanner::new(SaveQuotaConfig {
            total_quota_bytes: 10_000,
            min_autosave_keep_count: 0,
            max_tracked_slots: 2,
        }) else {
            panic!("valid config must succeed");
        };

        assert!(
            planner
                .register_existing_slot(make_entry(
                    1,
                    SaveSlotCategory::SystemConfig,
                    100,
                    1,
                    false
                ))
                .is_ok()
        );
        assert!(
            planner
                .register_existing_slot(make_entry(2, SaveSlotCategory::ManualSave, 100, 2, true))
                .is_ok()
        );
        assert_eq!(
            planner.register_existing_slot(make_entry(
                3,
                SaveSlotCategory::AutoSave,
                100,
                3,
                false
            )),
            Err(SaveQuotaError::CapacityExceeded)
        );
        assert_eq!(
            planner.plan_write(QuotaSlotId(3), 100),
            Err(SaveQuotaError::CapacityExceeded)
        );

        // 取消钉选槽位 2 后，新增槽位 3 即使字节配额充足也会淘汰槽位 2 以满足槽位上限。
        assert!(planner.set_pinned(QuotaSlotId(2), false));
        assert!(!planner.set_pinned(QuotaSlotId(999), true));
        let Ok(plan) = planner.plan_write(QuotaSlotId(3), 100) else {
            panic!("plan must evict slot 2 to free capacity");
        };
        assert_eq!(plan.evict_slots, vec![QuotaSlotId(2)]);
        assert_eq!(plan.projected_used_bytes, 200);
    }
}
