//! 确定性 AI 分帧降频调度原语。
//!
//! 遵循 M0 架构边界：不内置重型行为树（BT）或 GOAP 框架，
//! 仅提供 `(tick + entity_slot) % stride == 0` 确定性分帧降频、平票优先级兜底、
//! 轮转游标与 `PieParticipant` 零泄漏清理原语。

use std::cmp::Reverse;
use std::fmt;

use unbound_engine_core::PieParticipant;

/// 负载分布统计允许的最大步频桶数，防止超大 `stride` 触发异常内存分配。
const MAX_DISTRIBUTION_STRIDE: usize = 65_536;

/// 分帧调度配置错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerError {
    /// 步频 `stride` 不能为零。
    ZeroStride,
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ZeroStride => write!(f, "staggered scheduler stride must be greater than zero"),
        }
    }
}

impl std::error::Error for SchedulerError {}

/// 参与分帧调度的实体描述符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledEntity {
    /// 实体确定性槽位编号（通常源自 `Entity::to_bits().get()` 或稳定逻辑 ID）。
    pub entity_slot: u64,
    /// 同帧决策优先级，数值越大越优先执行；相同时按 `entity_slot` 升序兜底。
    pub priority: u32,
}

impl ScheduledEntity {
    /// 构造带优先级的调度实体描述。
    #[must_use]
    pub const fn new(entity_slot: u64, priority: u32) -> Self {
        Self {
            entity_slot,
            priority,
        }
    }

    /// 构造默认优先级（`0`）的调度实体描述。
    #[must_use]
    pub const fn with_default_priority(entity_slot: u64) -> Self {
        Self {
            entity_slot,
            priority: 0,
        }
    }
}

/// 核心分帧降频判定原语：`(tick + entity_slot) % stride == 0`。
///
/// 采用回绕加法避免极大 Tick 下的整数溢出；当 `stride == 0` 时安全返回 `false`。
#[must_use]
pub const fn is_due_on_tick(tick: u64, entity_slot: u64, stride: u64) -> bool {
    if stride == 0 {
        return false;
    }
    tick.wrapping_add(entity_slot).is_multiple_of(stride)
}

/// 进入 PIE 前保存的分帧调度器编辑态快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StaggeredSchedulerSnapshot {
    stride: u64,
    max_budget_per_tick: Option<usize>,
    rotation_cursor: u64,
}

/// 确定性分帧降频调度器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaggeredScheduler {
    stride: u64,
    max_budget_per_tick: Option<usize>,
    rotation_cursor: u64,
    pie_snapshot: Option<StaggeredSchedulerSnapshot>,
}

impl StaggeredScheduler {
    /// 创建无单帧上限的分帧调度器。
    pub fn new(stride: u64) -> Result<Self, SchedulerError> {
        if stride == 0 {
            return Err(SchedulerError::ZeroStride);
        }
        Ok(Self {
            stride,
            max_budget_per_tick: None,
            rotation_cursor: 0,
            pie_snapshot: None,
        })
    }

    /// 创建带单帧预算上限的分帧调度器。
    pub fn with_budget(stride: u64, max_budget_per_tick: usize) -> Result<Self, SchedulerError> {
        if stride == 0 {
            return Err(SchedulerError::ZeroStride);
        }
        Ok(Self {
            stride,
            max_budget_per_tick: Some(max_budget_per_tick),
            rotation_cursor: 0,
            pie_snapshot: None,
        })
    }

    /// 返回当前分帧步频 `stride`。
    #[must_use]
    pub const fn stride(&self) -> u64 {
        self.stride
    }

    /// 返回可选的单帧最大调度实体预算。
    #[must_use]
    pub const fn max_budget_per_tick(&self) -> Option<usize> {
        self.max_budget_per_tick
    }

    /// 返回当前内部轮转游标（每次调用 `select_next_due_*` 后单调递增）。
    #[must_use]
    pub const fn rotation_cursor(&self) -> u64 {
        self.rotation_cursor
    }

    /// 清零内部轮转游标。
    pub fn reset_cursor(&mut self) {
        self.rotation_cursor = 0;
    }

    /// 判断单个实体是否在指定 Tick 到期执行。
    #[must_use]
    pub const fn is_due(&self, tick: u64, entity_slot: u64) -> bool {
        is_due_on_tick(tick, entity_slot, self.stride)
    }

    /// 按内部轮转游标选出下一批到期实体并自动推进游标。
    #[must_use]
    pub fn select_next_due_entities(&mut self, candidates: &[ScheduledEntity]) -> Vec<u64> {
        let mut out = Vec::new();
        self.select_next_due_into(candidates, &mut out);
        out
    }

    /// 按内部轮转游标将到期实体写入可复用输出缓冲区，并推进游标。
    pub fn select_next_due_into(&mut self, candidates: &[ScheduledEntity], out: &mut Vec<u64>) {
        let tick = self.rotation_cursor;
        self.rotation_cursor = self.rotation_cursor.wrapping_add(1);
        self.select_due_into(tick, candidates, out);
    }

    /// 选出指定 Tick 需要执行的实体槽位列表，按 `(Reverse(priority), entity_slot)` 确定性排序。
    #[must_use]
    pub fn select_due_entities(&self, tick: u64, candidates: &[ScheduledEntity]) -> Vec<u64> {
        let mut out = Vec::new();
        self.select_due_into(tick, candidates, &mut out);
        out
    }

    /// 将指定 Tick 到期的实体按确定性顺序写入可复用输出缓冲区。
    pub fn select_due_into(&self, tick: u64, candidates: &[ScheduledEntity], out: &mut Vec<u64>) {
        out.clear();
        let mut due: Vec<ScheduledEntity> = candidates
            .iter()
            .copied()
            .filter(|entry| self.is_due(tick, entry.entity_slot))
            .collect();
        due.sort_unstable_by_key(|entry| (Reverse(entry.priority), entry.entity_slot));
        if let Some(limit) = self.max_budget_per_tick {
            due.truncate(limit);
        }
        out.extend(due.into_iter().map(|entry| entry.entity_slot));
    }

    /// 统计给定实体槽位集合在一个完整 `stride` 周期内各帧的负载分布。
    ///
    /// 当 `stride` 超过安全上限时返回空向量以避免异常内存分配。
    #[must_use]
    pub fn bucket_distribution(&self, entity_slots: &[u64]) -> Vec<usize> {
        let Ok(len) = usize::try_from(self.stride) else {
            return Vec::new();
        };
        if len == 0 || len > MAX_DISTRIBUTION_STRIDE {
            return Vec::new();
        }
        let mut counts = vec![0_usize; len];
        for &slot in entity_slots {
            // `(tick + slot) % stride == 0` 对应唯一周期相位 `tick = (stride - slot % stride) % stride`。
            let rem = slot % self.stride;
            let phase = if rem == 0 { 0 } else { self.stride - rem };
            if let Ok(bucket_idx) = usize::try_from(phase)
                && let Some(cell) = counts.get_mut(bucket_idx)
            {
                *cell += 1;
            }
        }
        counts
    }
}

impl PieParticipant for StaggeredScheduler {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StaggeredSchedulerSnapshot {
            stride: self.stride,
            max_budget_per_tick: self.max_budget_per_tick,
            rotation_cursor: self.rotation_cursor,
        });
    }

    fn reset_pie_state(&mut self) {
        self.rotation_cursor = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.stride = saved.stride;
            self.max_budget_per_tick = saved.max_budget_per_tick;
            self.rotation_cursor = saved.rotation_cursor;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.stride.to_le_bytes());
        match self.max_budget_per_tick {
            Some(limit) => {
                hasher.update(&[1]);
                hasher.update(&(limit as u64).to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.rotation_cursor.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_stride_is_rejected() {
        assert_eq!(StaggeredScheduler::new(0), Err(SchedulerError::ZeroStride));
        assert!(!is_due_on_tick(0, 0, 0));
    }

    #[test]
    fn tie_breaking_is_deterministic_by_priority_then_slot() {
        let Ok(scheduler) = StaggeredScheduler::new(4) else {
            return;
        };
        let candidates = [
            ScheduledEntity::new(12, 5),
            ScheduledEntity::new(4, 10),
            ScheduledEntity::new(8, 5),
            ScheduledEntity::new(0, 10),
        ];
        let due = scheduler.select_due_entities(0, &candidates);
        assert_eq!(due, vec![0, 4, 8, 12]);
    }
}
