//! 确定性存档分块压缩预算规划器。
//!
//! 在存档落盘前按脏分块的原始字节大小、基础优先级、截止 tick 与每帧字节/耗时预算，
//! 确定性分批分配本帧待压缩任务；超额分块自动延后并累计等待帧数，触发防饥饿优先级提升，
//! 并通过完成回执持续统计纯整数万分比（bps）压缩率与节省率。
//!
//! 全程仅使用纯整数运算与确定性有序容器（`BTreeMap` / `BTreeSet`），零浮点数与 `HashMap`。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// 规划器状态摘要的 BLAKE3 域分隔前缀。
pub const SAVE_CHUNK_COMPRESSION_BUDGET_PLANNER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_chunk_compression_budget_planner.v1";

/// 万分比（basis points）分母常量（100.00% = 10_000 bps）。
pub const COMPRESSION_RATIO_BPS_DENOMINATOR: u64 = 10_000;

/// 默认每帧最大压缩字节预算（256 KiB）。
pub const DEFAULT_FRAME_BYTE_BUDGET: u64 = 256 * 1024;

/// 默认每帧最大压缩时间预算（2000 微秒 = 2 ms）。
pub const DEFAULT_FRAME_TIME_BUDGET_US: u64 = 2_000;

/// 默认每帧最大调度分块数量。
pub const DEFAULT_MAX_CHUNKS_PER_FRAME: usize = 16;

/// 默认防饥饿等待阈值（等待达到该帧数即触发一次优先级提升）。
pub const DEFAULT_STARVATION_WAIT_THRESHOLD: u32 = 4;

/// 默认保留的最近完成回执历史上限。
pub const DEFAULT_MAX_RECEIPT_HISTORY: usize = 64;

/// 存档分块压缩基础优先级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChunkCompressionPriority {
    /// 后台低优先级脏分块（例如远景地形或非关键缓存）。
    Background = 0,
    /// 常规脏分块。
    Normal = 1,
    /// 高优先级脏分块（例如玩家当前所在区块或关键任务状态）。
    High = 2,
    /// 关键最高优先级脏分块（例如主档元数据或即将强制落盘的核心状态）。
    Critical = 3,
}

impl ChunkCompressionPriority {
    /// 返回用于整数评分与哈希编码的稳定优先级等级。
    #[must_use]
    pub const fn level(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    /// 按提升档位返回有效优先级（最高封顶至 `Critical`）。
    #[must_use]
    pub const fn boosted(self, boost_tiers: u32) -> Self {
        let boosted_level = (self.level() as u32).saturating_add(boost_tiers);
        match boosted_level {
            0 => Self::Background,
            1 => Self::Normal,
            2 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// 存档分块压缩预算规划器配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionBudgetConfig {
    /// 每帧允许分配的原始字节预算上限（至少为 1）。
    pub frame_byte_budget: u64,
    /// 每帧允许分配的预估压缩耗时上限（微秒，至少为 1）。
    pub frame_time_budget_us: u64,
    /// 每帧最多调度的分块数上限（至少为 1）。
    pub max_chunks_per_frame: usize,
    /// 防饥饿等待帧数阈值（至少为 1；每累计等待该帧数提升 1 档有效优先级）。
    pub starvation_wait_threshold: u32,
    /// 当本帧尚未分配任何分块且队首分块自身超过单帧字节/时间预算时，
    /// 是否允许单块破格调度以避免超大块永久饿死。
    pub allow_oversized_single_chunk: bool,
    /// 保留最近完成回执历史的最大条数（至少为 1）。
    pub max_receipt_history: usize,
}

impl Default for CompressionBudgetConfig {
    fn default() -> Self {
        Self {
            frame_byte_budget: DEFAULT_FRAME_BYTE_BUDGET,
            frame_time_budget_us: DEFAULT_FRAME_TIME_BUDGET_US,
            max_chunks_per_frame: DEFAULT_MAX_CHUNKS_PER_FRAME,
            starvation_wait_threshold: DEFAULT_STARVATION_WAIT_THRESHOLD,
            allow_oversized_single_chunk: true,
            max_receipt_history: DEFAULT_MAX_RECEIPT_HISTORY,
        }
    }
}

impl CompressionBudgetConfig {
    /// 构造并校验预算规划器配置。
    ///
    /// # Errors
    /// 当任一数值上限或阈值为 0 时返回 `CompressionBudgetPlannerError::InvalidConfig`。
    pub fn new(
        frame_byte_budget: u64,
        frame_time_budget_us: u64,
        max_chunks_per_frame: usize,
        starvation_wait_threshold: u32,
        allow_oversized_single_chunk: bool,
        max_receipt_history: usize,
    ) -> Result<Self, CompressionBudgetPlannerError> {
        let cfg = Self {
            frame_byte_budget,
            frame_time_budget_us,
            max_chunks_per_frame,
            starvation_wait_threshold,
            allow_oversized_single_chunk,
            max_receipt_history,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验配置不变量。
    ///
    /// # Errors
    /// 当任一数值上限或阈值为 0 时返回 `CompressionBudgetPlannerError::InvalidConfig`。
    pub fn validate(&self) -> Result<(), CompressionBudgetPlannerError> {
        if self.frame_byte_budget == 0 {
            return Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "frame_byte_budget must be at least 1",
            });
        }
        if self.frame_time_budget_us == 0 {
            return Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "frame_time_budget_us must be at least 1",
            });
        }
        if self.max_chunks_per_frame == 0 {
            return Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "max_chunks_per_frame must be at least 1",
            });
        }
        if self.starvation_wait_threshold == 0 {
            return Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "starvation_wait_threshold must be at least 1",
            });
        }
        if self.max_receipt_history == 0 {
            return Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "max_receipt_history must be at least 1",
            });
        }
        Ok(())
    }
}

/// 待提交的脏存档分块请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyChunkRequest {
    /// 分块唯一标识（非空且非纯空白）。
    pub chunk_id: String,
    /// 原始未压缩字节大小（必须大于 0）。
    pub raw_bytes: u64,
    /// 预估压缩耗时（微秒，必须大于 0）。
    pub estimated_cost_us: u64,
    /// 基础压缩优先级。
    pub priority: ChunkCompressionPriority,
    /// 可选截止逻辑 tick（到期或已过期时优先调度）。
    pub deadline_tick: Option<u64>,
}

/// 规划器内部维护的待调度脏分块状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChunkEntry {
    /// 分块唯一标识。
    pub chunk_id: String,
    /// 原始未压缩字节大小。
    pub raw_bytes: u64,
    /// 预估压缩耗时（微秒）。
    pub estimated_cost_us: u64,
    /// 基础优先级。
    pub base_priority: ChunkCompressionPriority,
    /// 可选截止 tick。
    pub deadline_tick: Option<u64>,
    /// 首次提交时的逻辑 tick。
    pub submitted_tick: u64,
    /// 提交时的单调序号（用于确定性平局裁决）。
    pub submit_seq: u64,
    /// 累计被延后的帧数。
    pub wait_frames: u32,
    /// 该分块已触发防饥饿提升的次数。
    pub starvation_boost_events: u32,
}

impl PendingChunkEntry {
    /// 根据当前配置计算该分块的有效优先级与是否触发防饥饿提升。
    #[must_use]
    pub const fn effective_priority(
        &self,
        starvation_wait_threshold: u32,
    ) -> (ChunkCompressionPriority, bool) {
        if starvation_wait_threshold == 0 {
            return (self.base_priority, false);
        }
        let tiers = self.wait_frames / starvation_wait_threshold;
        if tiers == 0 {
            return (self.base_priority, false);
        }
        let effective = self.base_priority.boosted(tiers);
        let boosted = effective.level() > self.base_priority.level()
            || self.wait_frames >= starvation_wait_threshold;
        (effective, boosted)
    }
}

/// 已分配至本帧执行压缩的分块任务。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledChunkTask {
    /// 分块唯一标识。
    pub chunk_id: String,
    /// 原始字节大小。
    pub raw_bytes: u64,
    /// 预估压缩耗时（微秒）。
    pub estimated_cost_us: u64,
    /// 基础优先级。
    pub base_priority: ChunkCompressionPriority,
    /// 调度时刻的有效优先级（含防饥饿提升）。
    pub effective_priority: ChunkCompressionPriority,
    /// 可选截止 tick。
    pub deadline_tick: Option<u64>,
    /// 调度时的逻辑 tick。
    pub dispatched_tick: u64,
    /// 调度前累计等待的帧数。
    pub waited_frames: u32,
    /// 是否受到防饥饿优先级提升保护。
    pub starvation_boosted: bool,
    /// 是否因截止 tick 到期或过期触发紧急优先。
    pub deadline_urgent: bool,
    /// 是否因单块超出单帧预算且本帧为空而破格放行。
    pub oversized_override: bool,
}

/// 单帧预算规划批次结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameCompressionBatch {
    /// 执行规划的逻辑 tick。
    pub tick: u64,
    /// 本帧确定性分配的压缩任务列表（按调度顺序排列）。
    pub scheduled: Vec<ScheduledChunkTask>,
    /// 本帧因预算不足而自动延后的分块标识集合（按字典序）。
    pub deferred_chunk_ids: BTreeSet<String>,
    /// 本帧已消耗的原始字节预算。
    pub allocated_raw_bytes: u64,
    /// 本帧已消耗的预估耗时预算（微秒）。
    pub allocated_time_us: u64,
    /// 本帧剩余字节预算。
    pub remaining_byte_budget: u64,
    /// 本帧剩余时间预算（微秒）。
    pub remaining_time_budget_us: u64,
    /// 本帧触发防饥饿状态更新的分块数。
    pub starvation_boosted_count: usize,
}

/// 提交脏分块的操作结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubmitChunkOutcome {
    /// 新分块已入队等待压缩。
    Enqueued {
        /// 分配的单调提交序号。
        submit_seq: u64,
    },
    /// 已在待调度队列中的分块发生合并更新（保留既有等待计数与提交序号）。
    CoalescedPending {
        /// 既有的提交序号。
        submit_seq: u64,
    },
}

/// 压缩完成回执输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionCompletionReceipt {
    /// 完成压缩的分块标识。
    pub chunk_id: String,
    /// 压缩后的字节大小。
    pub compressed_bytes: u64,
    /// 实际压缩耗时（微秒）。
    pub actual_time_us: u64,
    /// 完成时的逻辑 tick。
    pub completed_tick: u64,
}

/// 压缩完成回执记录（含纯整数万分比压缩率与节省率）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedChunkRecord {
    /// 全局单调递增的完成序号。
    pub completion_seq: u64,
    /// 分块唯一标识。
    pub chunk_id: String,
    /// 原始字节大小。
    pub raw_bytes: u64,
    /// 压缩后字节大小。
    pub compressed_bytes: u64,
    /// 实际压缩耗时（微秒）。
    pub actual_time_us: u64,
    /// 完成时的逻辑 tick。
    pub completed_tick: u64,
    /// 调度前累计等待帧数。
    pub waited_frames: u32,
    /// 压缩后体积占比万分比（`compressed_bytes * 10_000 / raw_bytes`）。
    pub compression_ratio_bps: u32,
    /// 压缩节省比例万分比（若压缩后不大于原始字节则为 `(raw - compressed) * 10_000 / raw`，否则为 0）。
    pub savings_bps: u32,
}

/// 规划器全局统计视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionPlannerStats {
    /// 当前待调度分块数。
    pub pending_count: usize,
    /// 当前执行中（已派发未回执）分块数。
    pub in_flight_count: usize,
    /// 当前待调度分块原始总字节。
    pub pending_raw_bytes: u64,
    /// 当前执行中分块原始总字节。
    pub in_flight_raw_bytes: u64,
    /// 累计执行的规划帧数。
    pub total_frames_planned: u64,
    /// 累计提交的脏分块次数（含合并更新）。
    pub total_submissions: u64,
    /// 累计派发的压缩任务数。
    pub total_dispatched: u64,
    /// 累计回执完成的压缩任务数。
    pub total_completed: u64,
    /// 累计取消或重排的任务数。
    pub total_cancelled: u64,
    /// 累计因预算超额触发的延后次数。
    pub total_deferrals: u64,
    /// 累计防饥饿保护生效次数。
    pub total_starvation_boosts: u64,
    /// 累计已完成分块的原始总字节。
    pub total_raw_bytes_completed: u64,
    /// 累计已完成分块的压缩后总字节。
    pub total_compressed_bytes_completed: u64,
    /// 累计已完成分块的实际总耗时（微秒）。
    pub total_actual_time_us: u64,
    /// 全局总压缩率万分比（`total_compressed * 10_000 / total_raw`，无已完成字节时为 0）。
    pub overall_compression_ratio_bps: u32,
    /// 全局总压缩节省率万分比（`max(0, total_raw - total_compressed) * 10_000 / total_raw`）。
    pub overall_savings_bps: u32,
}

/// 规划器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressionBudgetPlannerError {
    /// 配置不合法。
    InvalidConfig {
        /// 错误说明。
        reason: &'static str,
    },
    /// 分块标识为空或仅包含空白字符。
    InvalidChunkId,
    /// 分块原始字节数为 0。
    ZeroRawBytes,
    /// 分块预估耗时为 0。
    ZeroEstimatedCostUs,
    /// 分块已在执行中（`in_flight`），不允许重复提交。
    ChunkAlreadyInFlight {
        /// 分块标识。
        chunk_id: String,
    },
    /// 回执或取消的目标分块未处于执行中状态。
    ChunkNotInFlight {
        /// 分块标识。
        chunk_id: String,
    },
    /// 目标分块未处于待调度队列。
    ChunkNotPending {
        /// 分块标识。
        chunk_id: String,
    },
}

impl fmt::Display for CompressionBudgetPlannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => {
                write!(f, "invalid compression budget config: {reason}")
            }
            Self::InvalidChunkId => write!(f, "chunk_id must not be empty"),
            Self::ZeroRawBytes => write!(f, "raw_bytes must be at least 1"),
            Self::ZeroEstimatedCostUs => write!(f, "estimated_cost_us must be at least 1"),
            Self::ChunkAlreadyInFlight { chunk_id } => {
                write!(f, "chunk '{chunk_id}' is already in flight")
            }
            Self::ChunkNotInFlight { chunk_id } => {
                write!(f, "chunk '{chunk_id}' is not in flight")
            }
            Self::ChunkNotPending { chunk_id } => {
                write!(f, "chunk '{chunk_id}' is not pending")
            }
        }
    }
}

impl std::error::Error for CompressionBudgetPlannerError {}

/// 纯整数计算压缩率万分比（`compressed * 10_000 / raw`），使用 `u128` 防止溢出。
#[must_use]
pub fn compute_compression_ratio_bps(raw_bytes: u64, compressed_bytes: u64) -> u32 {
    if raw_bytes == 0 {
        return 0;
    }
    let numerator =
        u128::from(compressed_bytes).saturating_mul(u128::from(COMPRESSION_RATIO_BPS_DENOMINATOR));
    let ratio = numerator / u128::from(raw_bytes);
    u32::try_from(ratio).unwrap_or(u32::MAX)
}

/// 纯整数计算压缩节省率万分比（`max(0, raw - compressed) * 10_000 / raw`）。
#[must_use]
pub fn compute_compression_savings_bps(raw_bytes: u64, compressed_bytes: u64) -> u32 {
    if raw_bytes == 0 || compressed_bytes >= raw_bytes {
        return 0;
    }
    let saved = raw_bytes - compressed_bytes;
    let numerator = u128::from(saved).saturating_mul(u128::from(COMPRESSION_RATIO_BPS_DENOMINATOR));
    let ratio = numerator / u128::from(raw_bytes);
    u32::try_from(ratio).unwrap_or(u32::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PlannerState {
    config: CompressionBudgetConfig,
    next_submit_seq: u64,
    next_completion_seq: u64,
    last_planned_tick: Option<u64>,
    pending: BTreeMap<String, PendingChunkEntry>,
    in_flight: BTreeMap<String, ScheduledChunkTask>,
    receipt_history: BTreeMap<u64, CompletedChunkRecord>,
    total_frames_planned: u64,
    total_submissions: u64,
    total_dispatched: u64,
    total_completed: u64,
    total_cancelled: u64,
    total_deferrals: u64,
    total_starvation_boosts: u64,
    total_raw_bytes_completed: u64,
    total_compressed_bytes_completed: u64,
    total_actual_time_us: u64,
}

impl PlannerState {
    fn new(config: CompressionBudgetConfig) -> Self {
        Self {
            config,
            next_submit_seq: 1,
            next_completion_seq: 1,
            last_planned_tick: None,
            pending: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            receipt_history: BTreeMap::new(),
            total_frames_planned: 0,
            total_submissions: 0,
            total_dispatched: 0,
            total_completed: 0,
            total_cancelled: 0,
            total_deferrals: 0,
            total_starvation_boosts: 0,
            total_raw_bytes_completed: 0,
            total_compressed_bytes_completed: 0,
            total_actual_time_us: 0,
        }
    }

    fn reset_runtime_keeping_config(&mut self) {
        self.next_submit_seq = 1;
        self.next_completion_seq = 1;
        self.last_planned_tick = None;
        self.pending.clear();
        self.in_flight.clear();
        self.receipt_history.clear();
        self.total_frames_planned = 0;
        self.total_submissions = 0;
        self.total_dispatched = 0;
        self.total_completed = 0;
        self.total_cancelled = 0;
        self.total_deferrals = 0;
        self.total_starvation_boosts = 0;
        self.total_raw_bytes_completed = 0;
        self.total_compressed_bytes_completed = 0;
        self.total_actual_time_us = 0;
    }
}

/// 确定性存档分块压缩预算规划器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveChunkCompressionBudgetPlanner {
    state: PlannerState,
    pie_snapshot: Option<PlannerState>,
}

impl Default for SaveChunkCompressionBudgetPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveChunkCompressionBudgetPlanner {
    /// 使用默认配置创建预算规划器实例。
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: PlannerState::new(CompressionBudgetConfig::default()),
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建预算规划器实例。
    ///
    /// # Errors
    /// 当配置不满足最小上限/阈值约束时返回 `CompressionBudgetPlannerError::InvalidConfig`。
    pub fn with_config(
        config: CompressionBudgetConfig,
    ) -> Result<Self, CompressionBudgetPlannerError> {
        config.validate()?;
        Ok(Self {
            state: PlannerState::new(config),
            pie_snapshot: None,
        })
    }

    /// 获取当前生效的配置。
    #[must_use]
    pub const fn config(&self) -> CompressionBudgetConfig {
        self.state.config
    }

    /// 动态更新预算规划配置，并按新历史上限裁剪既有完成回执。
    ///
    /// # Errors
    /// 当配置不合法时返回 `CompressionBudgetPlannerError::InvalidConfig`。
    pub fn update_config(
        &mut self,
        config: CompressionBudgetConfig,
    ) -> Result<(), CompressionBudgetPlannerError> {
        config.validate()?;
        self.state.config = config;
        while self.state.receipt_history.len() > config.max_receipt_history {
            let Some((&oldest_seq, _)) = self.state.receipt_history.iter().next() else {
                break;
            };
            let _ = self.state.receipt_history.remove(&oldest_seq);
        }
        Ok(())
    }

    /// 提交待压缩的脏存档分块。
    ///
    /// 若相同 `chunk_id` 已在待调度队列中，则合并更新其大小、预估耗时，
    /// 并保留更高的基础优先级、更早的截止 tick 以及已累计的等待帧数（避免频繁脏写导致饥饿）。
    ///
    /// # Errors
    /// 当 `chunk_id` 为空、`raw_bytes == 0`、`estimated_cost_us == 0` 或分块已在执行中时返回错误。
    pub fn submit_dirty_chunk(
        &mut self,
        request: DirtyChunkRequest,
        current_tick: u64,
    ) -> Result<SubmitChunkOutcome, CompressionBudgetPlannerError> {
        validate_chunk_id(&request.chunk_id)?;
        if request.raw_bytes == 0 {
            return Err(CompressionBudgetPlannerError::ZeroRawBytes);
        }
        if request.estimated_cost_us == 0 {
            return Err(CompressionBudgetPlannerError::ZeroEstimatedCostUs);
        }
        if self.state.in_flight.contains_key(&request.chunk_id) {
            return Err(CompressionBudgetPlannerError::ChunkAlreadyInFlight {
                chunk_id: request.chunk_id,
            });
        }

        self.state.total_submissions = self.state.total_submissions.saturating_add(1);

        if let Some(existing) = self.state.pending.get_mut(&request.chunk_id) {
            existing.raw_bytes = request.raw_bytes;
            existing.estimated_cost_us = request.estimated_cost_us;
            if request.priority > existing.base_priority {
                existing.base_priority = request.priority;
            }
            existing.deadline_tick = match (existing.deadline_tick, request.deadline_tick) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            return Ok(SubmitChunkOutcome::CoalescedPending {
                submit_seq: existing.submit_seq,
            });
        }

        let submit_seq = self.state.next_submit_seq;
        self.state.next_submit_seq = self.state.next_submit_seq.saturating_add(1);
        let entry = PendingChunkEntry {
            chunk_id: request.chunk_id.clone(),
            raw_bytes: request.raw_bytes,
            estimated_cost_us: request.estimated_cost_us,
            base_priority: request.priority,
            deadline_tick: request.deadline_tick,
            submitted_tick: current_tick,
            submit_seq,
            wait_frames: 0,
            starvation_boost_events: 0,
        };
        let _ = self.state.pending.insert(request.chunk_id, entry);
        Ok(SubmitChunkOutcome::Enqueued { submit_seq })
    }

    /// 取消尚在待调度队列中的分块。
    ///
    /// # Errors
    /// 当 `chunk_id` 为空或不在待调度队列中时返回错误。
    pub fn cancel_pending_chunk(
        &mut self,
        chunk_id: &str,
    ) -> Result<PendingChunkEntry, CompressionBudgetPlannerError> {
        validate_chunk_id(chunk_id)?;
        let Some(removed) = self.state.pending.remove(chunk_id) else {
            return Err(CompressionBudgetPlannerError::ChunkNotPending {
                chunk_id: chunk_id.to_owned(),
            });
        };
        self.state.total_cancelled = self.state.total_cancelled.saturating_add(1);
        Ok(removed)
    }

    /// 执行单帧确定性压缩预算调度。
    ///
    /// 排序优先级（从高到低）：
    /// 1. 是否触发截止 tick 到期/过期紧急态（`deadline_tick <= current_tick`）；
    /// 2. 有效优先级（基础优先级叠加防饥饿等待提升）；
    /// 3. 截止 tick 越早越优先（有截止 tick 优先于无截止 tick）；
    /// 4. 累计等待帧数越多越优先；
    /// 5. 提交序号越早越优先；
    /// 6. `chunk_id` 字典序。
    ///
    /// 超出本帧字节或耗时预算的分块自动延后并递增 `wait_frames`。
    pub fn plan_frame_batch(&mut self, current_tick: u64) -> FrameCompressionBatch {
        let cfg = self.state.config;
        self.state.total_frames_planned = self.state.total_frames_planned.saturating_add(1);
        self.state.last_planned_tick = Some(current_tick);

        let mut candidates: Vec<(CandidateSortKey, String)> = self
            .state
            .pending
            .values()
            .map(|entry| {
                let (effective_priority, starvation_boosted) =
                    entry.effective_priority(cfg.starvation_wait_threshold);
                let deadline_urgent = entry
                    .deadline_tick
                    .is_some_and(|deadline| deadline <= current_tick);
                let key = CandidateSortKey {
                    not_deadline_urgent: !deadline_urgent,
                    inv_effective_priority: u8::MAX - effective_priority.level(),
                    has_no_deadline: entry.deadline_tick.is_none(),
                    deadline_tick: entry.deadline_tick.unwrap_or(u64::MAX),
                    inv_wait_frames: u32::MAX - entry.wait_frames,
                    submit_seq: entry.submit_seq,
                    chunk_id: entry.chunk_id.clone(),
                    effective_priority,
                    starvation_boosted,
                    deadline_urgent,
                };
                (key, entry.chunk_id.clone())
            })
            .collect();

        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut scheduled = Vec::new();
        let mut deferred_chunk_ids = BTreeSet::new();
        let mut allocated_raw_bytes = 0_u64;
        let mut allocated_time_us = 0_u64;
        let mut starvation_boosted_count = 0_usize;

        for (key, chunk_id) in candidates {
            let Some(entry) = self.state.pending.get(&chunk_id) else {
                continue;
            };

            let count_ok = scheduled.len() < cfg.max_chunks_per_frame;
            let bytes_fit =
                allocated_raw_bytes.saturating_add(entry.raw_bytes) <= cfg.frame_byte_budget;
            let time_fit = allocated_time_us.saturating_add(entry.estimated_cost_us)
                <= cfg.frame_time_budget_us;

            let single_chunk_oversized = entry.raw_bytes > cfg.frame_byte_budget
                || entry.estimated_cost_us > cfg.frame_time_budget_us;
            let oversized_override = count_ok
                && scheduled.is_empty()
                && cfg.allow_oversized_single_chunk
                && single_chunk_oversized;

            if (count_ok && bytes_fit && time_fit) || oversized_override {
                let Some(removed) = self.state.pending.remove(&chunk_id) else {
                    continue;
                };
                allocated_raw_bytes = allocated_raw_bytes.saturating_add(removed.raw_bytes);
                allocated_time_us = allocated_time_us.saturating_add(removed.estimated_cost_us);

                if key.starvation_boosted {
                    starvation_boosted_count = starvation_boosted_count.saturating_add(1);
                }

                let task = ScheduledChunkTask {
                    chunk_id: removed.chunk_id.clone(),
                    raw_bytes: removed.raw_bytes,
                    estimated_cost_us: removed.estimated_cost_us,
                    base_priority: removed.base_priority,
                    effective_priority: key.effective_priority,
                    deadline_tick: removed.deadline_tick,
                    dispatched_tick: current_tick,
                    waited_frames: removed.wait_frames,
                    starvation_boosted: key.starvation_boosted,
                    deadline_urgent: key.deadline_urgent,
                    oversized_override,
                };
                let _ = self.state.in_flight.insert(removed.chunk_id, task.clone());
                self.state.total_dispatched = self.state.total_dispatched.saturating_add(1);
                scheduled.push(task);
            } else {
                let _ = deferred_chunk_ids.insert(chunk_id.clone());
                self.state.total_deferrals = self.state.total_deferrals.saturating_add(1);
                if let Some(pending_mut) = self.state.pending.get_mut(&chunk_id) {
                    let prev_tiers = pending_mut.wait_frames / cfg.starvation_wait_threshold;
                    pending_mut.wait_frames = pending_mut.wait_frames.saturating_add(1);
                    let next_tiers = pending_mut.wait_frames / cfg.starvation_wait_threshold;
                    if next_tiers > prev_tiers {
                        pending_mut.starvation_boost_events =
                            pending_mut.starvation_boost_events.saturating_add(1);
                        self.state.total_starvation_boosts =
                            self.state.total_starvation_boosts.saturating_add(1);
                    }
                }
            }
        }

        FrameCompressionBatch {
            tick: current_tick,
            scheduled,
            deferred_chunk_ids,
            allocated_raw_bytes,
            allocated_time_us,
            remaining_byte_budget: cfg.frame_byte_budget.saturating_sub(allocated_raw_bytes),
            remaining_time_budget_us: cfg.frame_time_budget_us.saturating_sub(allocated_time_us),
            starvation_boosted_count,
        }
    }

    /// 记录已派发分块的压缩完成回执，并更新纯整数万分比压缩率统计。
    ///
    /// # Errors
    /// 当 `chunk_id` 为空或不在执行中队列时返回错误。
    pub fn record_completion(
        &mut self,
        receipt: CompressionCompletionReceipt,
    ) -> Result<CompletedChunkRecord, CompressionBudgetPlannerError> {
        validate_chunk_id(&receipt.chunk_id)?;
        let Some(task) = self.state.in_flight.remove(&receipt.chunk_id) else {
            return Err(CompressionBudgetPlannerError::ChunkNotInFlight {
                chunk_id: receipt.chunk_id,
            });
        };

        let completion_seq = self.state.next_completion_seq;
        self.state.next_completion_seq = self.state.next_completion_seq.saturating_add(1);

        let compression_ratio_bps =
            compute_compression_ratio_bps(task.raw_bytes, receipt.compressed_bytes);
        let savings_bps = compute_compression_savings_bps(task.raw_bytes, receipt.compressed_bytes);

        self.state.total_completed = self.state.total_completed.saturating_add(1);
        self.state.total_raw_bytes_completed = self
            .state
            .total_raw_bytes_completed
            .saturating_add(task.raw_bytes);
        self.state.total_compressed_bytes_completed = self
            .state
            .total_compressed_bytes_completed
            .saturating_add(receipt.compressed_bytes);
        self.state.total_actual_time_us = self
            .state
            .total_actual_time_us
            .saturating_add(receipt.actual_time_us);

        let record = CompletedChunkRecord {
            completion_seq,
            chunk_id: task.chunk_id,
            raw_bytes: task.raw_bytes,
            compressed_bytes: receipt.compressed_bytes,
            actual_time_us: receipt.actual_time_us,
            completed_tick: receipt.completed_tick,
            waited_frames: task.waited_frames,
            compression_ratio_bps,
            savings_bps,
        };

        let _ = self
            .state
            .receipt_history
            .insert(completion_seq, record.clone());
        while self.state.receipt_history.len() > self.state.config.max_receipt_history {
            let Some((&oldest_seq, _)) = self.state.receipt_history.iter().next() else {
                break;
            };
            let _ = self.state.receipt_history.remove(&oldest_seq);
        }

        Ok(record)
    }

    /// 当执行中任务失败或被中止时，将其确定性退回待调度队列并递增等待计数。
    ///
    /// # Errors
    /// 当 `chunk_id` 为空或不在执行中队列时返回错误。
    pub fn requeue_in_flight_chunk(
        &mut self,
        chunk_id: &str,
        current_tick: u64,
    ) -> Result<(), CompressionBudgetPlannerError> {
        validate_chunk_id(chunk_id)?;
        let Some(task) = self.state.in_flight.remove(chunk_id) else {
            return Err(CompressionBudgetPlannerError::ChunkNotInFlight {
                chunk_id: chunk_id.to_owned(),
            });
        };

        let submit_seq = self.state.next_submit_seq;
        self.state.next_submit_seq = self.state.next_submit_seq.saturating_add(1);
        self.state.total_cancelled = self.state.total_cancelled.saturating_add(1);

        let entry = PendingChunkEntry {
            chunk_id: task.chunk_id.clone(),
            raw_bytes: task.raw_bytes,
            estimated_cost_us: task.estimated_cost_us,
            base_priority: task.base_priority,
            deadline_tick: task.deadline_tick,
            submitted_tick: current_tick,
            submit_seq,
            wait_frames: task.waited_frames.saturating_add(1),
            starvation_boost_events: u32::from(task.starvation_boosted),
        };
        let _ = self.state.pending.insert(task.chunk_id, entry);
        Ok(())
    }

    /// 查询待调度队列（按 `chunk_id` 字典序）。
    #[must_use]
    pub const fn pending_chunks(&self) -> &BTreeMap<String, PendingChunkEntry> {
        &self.state.pending
    }

    /// 查询当前执行中任务队列（按 `chunk_id` 字典序）。
    #[must_use]
    pub const fn in_flight_chunks(&self) -> &BTreeMap<String, ScheduledChunkTask> {
        &self.state.in_flight
    }

    /// 查询最近完成回执历史（按 `completion_seq` 升序）。
    #[must_use]
    pub const fn receipt_history(&self) -> &BTreeMap<u64, CompletedChunkRecord> {
        &self.state.receipt_history
    }

    /// 查询规划器全局统计视图。
    #[must_use]
    pub fn stats(&self) -> CompressionPlannerStats {
        let pending_raw_bytes = self
            .state
            .pending
            .values()
            .fold(0_u64, |acc, item| acc.saturating_add(item.raw_bytes));
        let in_flight_raw_bytes = self
            .state
            .in_flight
            .values()
            .fold(0_u64, |acc, item| acc.saturating_add(item.raw_bytes));

        CompressionPlannerStats {
            pending_count: self.state.pending.len(),
            in_flight_count: self.state.in_flight.len(),
            pending_raw_bytes,
            in_flight_raw_bytes,
            total_frames_planned: self.state.total_frames_planned,
            total_submissions: self.state.total_submissions,
            total_dispatched: self.state.total_dispatched,
            total_completed: self.state.total_completed,
            total_cancelled: self.state.total_cancelled,
            total_deferrals: self.state.total_deferrals,
            total_starvation_boosts: self.state.total_starvation_boosts,
            total_raw_bytes_completed: self.state.total_raw_bytes_completed,
            total_compressed_bytes_completed: self.state.total_compressed_bytes_completed,
            total_actual_time_us: self.state.total_actual_time_us,
            overall_compression_ratio_bps: compute_compression_ratio_bps(
                self.state.total_raw_bytes_completed,
                self.state.total_compressed_bytes_completed,
            ),
            overall_savings_bps: compute_compression_savings_bps(
                self.state.total_raw_bytes_completed,
                self.state.total_compressed_bytes_completed,
            ),
        }
    }

    /// 清空运行时队列与统计（保留当前配置），供 PIE 重置调用。
    pub fn reset_for_pie(&mut self) {
        self.state.reset_runtime_keeping_config();
    }

    /// 计算当前规划器完整状态的确定性 BLAKE3 摘要。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_CHUNK_COMPRESSION_BUDGET_PLANNER_STATE_DOMAIN);

        let cfg = &self.state.config;
        hasher.update(&cfg.frame_byte_budget.to_le_bytes());
        hasher.update(&cfg.frame_time_budget_us.to_le_bytes());
        hasher.update(
            &u64::try_from(cfg.max_chunks_per_frame)
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(&cfg.starvation_wait_threshold.to_le_bytes());
        hasher.update(&[u8::from(cfg.allow_oversized_single_chunk)]);
        hasher.update(
            &u64::try_from(cfg.max_receipt_history)
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );

        hasher.update(&self.state.next_submit_seq.to_le_bytes());
        hasher.update(&self.state.next_completion_seq.to_le_bytes());
        feed_opt_u64(&mut hasher, self.state.last_planned_tick);

        hasher.update(&self.state.total_frames_planned.to_le_bytes());
        hasher.update(&self.state.total_submissions.to_le_bytes());
        hasher.update(&self.state.total_dispatched.to_le_bytes());
        hasher.update(&self.state.total_completed.to_le_bytes());
        hasher.update(&self.state.total_cancelled.to_le_bytes());
        hasher.update(&self.state.total_deferrals.to_le_bytes());
        hasher.update(&self.state.total_starvation_boosts.to_le_bytes());
        hasher.update(&self.state.total_raw_bytes_completed.to_le_bytes());
        hasher.update(&self.state.total_compressed_bytes_completed.to_le_bytes());
        hasher.update(&self.state.total_actual_time_us.to_le_bytes());

        hasher.update(
            &u64::try_from(self.state.pending.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for entry in self.state.pending.values() {
            feed_str(&mut hasher, &entry.chunk_id);
            hasher.update(&entry.raw_bytes.to_le_bytes());
            hasher.update(&entry.estimated_cost_us.to_le_bytes());
            hasher.update(&[entry.base_priority.level()]);
            feed_opt_u64(&mut hasher, entry.deadline_tick);
            hasher.update(&entry.submitted_tick.to_le_bytes());
            hasher.update(&entry.submit_seq.to_le_bytes());
            hasher.update(&entry.wait_frames.to_le_bytes());
            hasher.update(&entry.starvation_boost_events.to_le_bytes());
        }

        hasher.update(
            &u64::try_from(self.state.in_flight.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for task in self.state.in_flight.values() {
            feed_str(&mut hasher, &task.chunk_id);
            hasher.update(&task.raw_bytes.to_le_bytes());
            hasher.update(&task.estimated_cost_us.to_le_bytes());
            hasher.update(&[task.base_priority.level()]);
            hasher.update(&[task.effective_priority.level()]);
            feed_opt_u64(&mut hasher, task.deadline_tick);
            hasher.update(&task.dispatched_tick.to_le_bytes());
            hasher.update(&task.waited_frames.to_le_bytes());
            hasher.update(&[u8::from(task.starvation_boosted)]);
            hasher.update(&[u8::from(task.deadline_urgent)]);
            hasher.update(&[u8::from(task.oversized_override)]);
        }

        hasher.update(
            &u64::try_from(self.state.receipt_history.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for record in self.state.receipt_history.values() {
            hasher.update(&record.completion_seq.to_le_bytes());
            feed_str(&mut hasher, &record.chunk_id);
            hasher.update(&record.raw_bytes.to_le_bytes());
            hasher.update(&record.compressed_bytes.to_le_bytes());
            hasher.update(&record.actual_time_us.to_le_bytes());
            hasher.update(&record.completed_tick.to_le_bytes());
            hasher.update(&record.waited_frames.to_le_bytes());
            hasher.update(&record.compression_ratio_bps.to_le_bytes());
            hasher.update(&record.savings_bps.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for SaveChunkCompressionBudgetPlanner {
    fn participant_name(&self) -> &'static str {
        "SaveChunkCompressionBudgetPlanner"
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateSortKey {
    not_deadline_urgent: bool,
    inv_effective_priority: u8,
    has_no_deadline: bool,
    deadline_tick: u64,
    inv_wait_frames: u32,
    submit_seq: u64,
    chunk_id: String,
    effective_priority: ChunkCompressionPriority,
    starvation_boosted: bool,
    deadline_urgent: bool,
}

impl Ord for CandidateSortKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (
            self.not_deadline_urgent,
            self.inv_effective_priority,
            self.has_no_deadline,
            self.deadline_tick,
            self.inv_wait_frames,
            self.submit_seq,
            &self.chunk_id,
        )
            .cmp(&(
                other.not_deadline_urgent,
                other.inv_effective_priority,
                other.has_no_deadline,
                other.deadline_tick,
                other.inv_wait_frames,
                other.submit_seq,
                &other.chunk_id,
            ))
    }
}

impl PartialOrd for CandidateSortKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn validate_chunk_id(chunk_id: &str) -> Result<(), CompressionBudgetPlannerError> {
    if chunk_id.trim().is_empty() {
        return Err(CompressionBudgetPlannerError::InvalidChunkId);
    }
    Ok(())
}

fn feed_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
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

fn feed_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::{
        ChunkCompressionPriority, CompressionBudgetConfig, CompressionBudgetPlannerError,
        CompressionCompletionReceipt, DirtyChunkRequest, SaveChunkCompressionBudgetPlanner,
        SubmitChunkOutcome, compute_compression_ratio_bps, compute_compression_savings_bps,
    };
    use unbound_engine_core::pie::PieParticipant;

    #[test]
    fn rejects_invalid_config_and_invalid_chunk_inputs() {
        assert_eq!(
            CompressionBudgetConfig::new(0, 1000, 4, 2, true, 16),
            Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "frame_byte_budget must be at least 1"
            })
        );
        assert_eq!(
            CompressionBudgetConfig::new(1024, 0, 4, 2, true, 16),
            Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "frame_time_budget_us must be at least 1"
            })
        );
        assert_eq!(
            CompressionBudgetConfig::new(1024, 1000, 0, 2, true, 16),
            Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "max_chunks_per_frame must be at least 1"
            })
        );
        assert_eq!(
            CompressionBudgetConfig::new(1024, 1000, 4, 0, true, 16),
            Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "starvation_wait_threshold must be at least 1"
            })
        );
        assert_eq!(
            CompressionBudgetConfig::new(1024, 1000, 4, 2, true, 0),
            Err(CompressionBudgetPlannerError::InvalidConfig {
                reason: "max_receipt_history must be at least 1"
            })
        );

        let mut planner = SaveChunkCompressionBudgetPlanner::new();
        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("   "),
                    raw_bytes: 128,
                    estimated_cost_us: 10,
                    priority: ChunkCompressionPriority::Normal,
                    deadline_tick: None,
                },
                1
            ),
            Err(CompressionBudgetPlannerError::InvalidChunkId)
        );
        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("c0"),
                    raw_bytes: 0,
                    estimated_cost_us: 10,
                    priority: ChunkCompressionPriority::Normal,
                    deadline_tick: None,
                },
                1
            ),
            Err(CompressionBudgetPlannerError::ZeroRawBytes)
        );
        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("c0"),
                    raw_bytes: 128,
                    estimated_cost_us: 0,
                    priority: ChunkCompressionPriority::Normal,
                    deadline_tick: None,
                },
                1
            ),
            Err(CompressionBudgetPlannerError::ZeroEstimatedCostUs)
        );
    }

    #[test]
    fn deterministic_budget_allocation_and_deferral_accumulation() {
        let Ok(cfg) = CompressionBudgetConfig::new(1000, 500, 4, 3, true, 16) else {
            panic!("valid config expected");
        };
        let Ok(mut planner) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
            panic!("planner creation failed");
        };

        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("bg_small"),
                    raw_bytes: 300,
                    estimated_cost_us: 100,
                    priority: ChunkCompressionPriority::Background,
                    deadline_tick: None,
                },
                10
            ),
            Ok(SubmitChunkOutcome::Enqueued { submit_seq: 1 })
        );
        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("high_main"),
                    raw_bytes: 700,
                    estimated_cost_us: 300,
                    priority: ChunkCompressionPriority::High,
                    deadline_tick: Some(20),
                },
                10
            ),
            Ok(SubmitChunkOutcome::Enqueued { submit_seq: 2 })
        );
        assert_eq!(
            planner.submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("normal_heavy"),
                    raw_bytes: 600,
                    estimated_cost_us: 250,
                    priority: ChunkCompressionPriority::Normal,
                    deadline_tick: None,
                },
                10
            ),
            Ok(SubmitChunkOutcome::Enqueued { submit_seq: 3 })
        );

        let batch = planner.plan_frame_batch(10);
        let scheduled_ids: Vec<&str> = batch
            .scheduled
            .iter()
            .map(|task| task.chunk_id.as_str())
            .collect();
        assert_eq!(scheduled_ids, vec!["high_main", "bg_small"]);
        assert_eq!(batch.allocated_raw_bytes, 1000);
        assert_eq!(batch.allocated_time_us, 400);
        assert_eq!(batch.remaining_byte_budget, 0);
        assert_eq!(batch.remaining_time_budget_us, 100);
        assert!(batch.deferred_chunk_ids.contains("normal_heavy"));
        assert_eq!(
            planner
                .pending_chunks()
                .get("normal_heavy")
                .map(|e| e.wait_frames),
            Some(1)
        );
    }

    #[test]
    fn starvation_protection_boosts_long_waiting_background_chunk() {
        let Ok(cfg) = CompressionBudgetConfig::new(500, 500, 1, 2, true, 16) else {
            panic!("valid config expected");
        };
        let Ok(mut planner) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
            panic!("planner creation failed");
        };

        assert!(
            planner
                .submit_dirty_chunk(
                    DirtyChunkRequest {
                        chunk_id: String::from("bg_starving"),
                        raw_bytes: 500,
                        estimated_cost_us: 200,
                        priority: ChunkCompressionPriority::Background,
                        deadline_tick: None,
                    },
                    1
                )
                .is_ok()
        );

        for frame in 1_u64..=4 {
            assert!(
                planner
                    .submit_dirty_chunk(
                        DirtyChunkRequest {
                            chunk_id: format!("high_{frame}"),
                            raw_bytes: 500,
                            estimated_cost_us: 200,
                            priority: ChunkCompressionPriority::High,
                            deadline_tick: None,
                        },
                        frame
                    )
                    .is_ok()
            );
            let batch = planner.plan_frame_batch(frame);
            assert_eq!(batch.scheduled.len(), 1);
            assert_eq!(batch.scheduled[0].chunk_id, format!("high_{frame}"));
        }

        // After 4 deferred frames with threshold=2, Background (+2 tiers) reaches High
        // and wins over a newly arrived High chunk due to higher wait_frames.
        assert!(
            planner
                .submit_dirty_chunk(
                    DirtyChunkRequest {
                        chunk_id: String::from("high_5"),
                        raw_bytes: 500,
                        estimated_cost_us: 200,
                        priority: ChunkCompressionPriority::High,
                        deadline_tick: None,
                    },
                    5
                )
                .is_ok()
        );

        let batch_5 = planner.plan_frame_batch(5);
        assert_eq!(batch_5.scheduled.len(), 1);
        assert_eq!(batch_5.scheduled[0].chunk_id, "bg_starving");
        assert!(batch_5.scheduled[0].starvation_boosted);
        assert_eq!(
            batch_5.scheduled[0].effective_priority,
            ChunkCompressionPriority::High
        );
        assert_eq!(batch_5.scheduled[0].waited_frames, 4);
        assert_eq!(batch_5.starvation_boosted_count, 1);
    }

    #[test]
    fn completion_receipt_tracks_exact_integer_bps_statistics() {
        assert_eq!(compute_compression_ratio_bps(0, 0), 0);
        assert_eq!(compute_compression_ratio_bps(1000, 250), 2500);
        assert_eq!(compute_compression_savings_bps(1000, 250), 7500);
        assert_eq!(compute_compression_savings_bps(1000, 1200), 0);

        let mut planner = SaveChunkCompressionBudgetPlanner::new();
        assert!(
            planner
                .submit_dirty_chunk(
                    DirtyChunkRequest {
                        chunk_id: String::from("chunk_a"),
                        raw_bytes: 2000,
                        estimated_cost_us: 400,
                        priority: ChunkCompressionPriority::Normal,
                        deadline_tick: None,
                    },
                    10
                )
                .is_ok()
        );
        let batch = planner.plan_frame_batch(10);
        assert_eq!(batch.scheduled.len(), 1);

        let Ok(record) = planner.record_completion(CompressionCompletionReceipt {
            chunk_id: String::from("chunk_a"),
            compressed_bytes: 500,
            actual_time_us: 320,
            completed_tick: 11,
        }) else {
            panic!("completion receipt should succeed");
        };
        assert_eq!(record.compression_ratio_bps, 2500);
        assert_eq!(record.savings_bps, 7500);

        let stats = planner.stats();
        assert_eq!(stats.total_completed, 1);
        assert_eq!(stats.total_raw_bytes_completed, 2000);
        assert_eq!(stats.total_compressed_bytes_completed, 500);
        assert_eq!(stats.overall_compression_ratio_bps, 2500);
        assert_eq!(stats.overall_savings_bps, 7500);
    }

    #[test]
    fn pie_participant_snapshot_restore_and_reset_are_exact() {
        let mut planner = SaveChunkCompressionBudgetPlanner::new();
        assert_eq!(
            planner.participant_name(),
            "SaveChunkCompressionBudgetPlanner"
        );

        assert!(
            planner
                .submit_dirty_chunk(
                    DirtyChunkRequest {
                        chunk_id: String::from("baseline"),
                        raw_bytes: 1024,
                        estimated_cost_us: 200,
                        priority: ChunkCompressionPriority::Normal,
                        deadline_tick: Some(50),
                    },
                    1
                )
                .is_ok()
        );

        let digest_before = planner.state_digest();
        assert_eq!(PieParticipant::state_hash(&planner), digest_before);
        planner.capture_pie_snapshot();

        let _ = planner.plan_frame_batch(2);
        assert_ne!(planner.state_digest(), digest_before);

        planner.restore_pie_snapshot();
        assert_eq!(planner.state_digest(), digest_before);
        assert_eq!(planner.stats().pending_count, 1);
        assert_eq!(planner.stats().in_flight_count, 0);

        planner.reset_pie_state();
        assert_eq!(planner.stats().pending_count, 0);
        assert_eq!(
            planner.state_digest(),
            SaveChunkCompressionBudgetPlanner::new().state_digest()
        );
    }
}
