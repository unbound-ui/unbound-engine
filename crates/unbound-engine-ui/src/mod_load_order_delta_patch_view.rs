//! Mod 加载顺序增量补丁审阅与变更批准无头视图模型（Spec #293 / PR #539 UI 轨道）。
//!
//! 职责边界：
//! - 面向 `crates/unbound-engine-assets/src/mod_load_order_delta_patch.rs` 与
//!   `crates/unbound-engine-persist/src/mod_load_order_delta_patch_store.rs` 提供纯数据、无头、
//!   确定性的 UI 审阅视图模型与动作状态机；
//! - 零浮点、零墙钟（仅使用逻辑单调序号/步进）、零非确定性集合迭代（全量 `BTreeMap`/`BTreeSet`）；
//! - 自动执行循环依赖、基底摘要漂移、重复/孤立 Mod 锚点、优先级槽位冲突、核心/受保护 Mod 降权禁用、
//!   覆盖域冲突与缺失回滚计划等风险检测，并输出前后位次变化与差异摘要；
//! - 支持多维筛选、稳定排序、确定性分页、审阅批注 CRUD，以及单条目/批量两阶段 BLAKE3 令牌审批闸门；
//! - 提供规范 LF JSON / RON / 文本摘要缓冲复用导出（`*_into(&mut String)`）与严格反序列化校验
//!   （拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照架构版本号。
pub const MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页条目数。
pub const MOD_LOAD_ORDER_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许的最大每页条目数。
pub const MOD_LOAD_ORDER_DELTA_MAX_PAGE_SIZE: usize = 200;

/// 视图模型状态摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-state/v1";
/// 视图快照整体摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-view/v1";
/// 单条目摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-item/v1";
/// 批次聚合摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-batch/v1";
/// 差异聚合摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-diff/v1";
/// 单条目两阶段决策确认令牌域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-token/v1";
/// 批量两阶段决策确认令牌域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-load-order-delta-patch-batch-token/v1";

/// Mod 加载顺序增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaOpKind {
    Insert,
    Remove,
    Reorder,
    Pin,
    Disable,
    ConflictOverride,
}

impl ModLoadOrderDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "Insert",
            Self::Remove => "Remove",
            Self::Reorder => "Reorder",
            Self::Pin => "Pin",
            Self::Disable => "Disable",
            Self::ConflictOverride => "ConflictOverride",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Insert" => Some(Self::Insert),
            "Remove" => Some(Self::Remove),
            "Reorder" => Some(Self::Reorder),
            "Pin" => Some(Self::Pin),
            "Disable" => Some(Self::Disable),
            "ConflictOverride" => Some(Self::ConflictOverride),
            _ => None,
        }
    }
}

/// Mod 加载顺序固定与保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderPinPolicy {
    Unpinned,
    PinnedOrder,
    CoreBaseLocked,
}

impl ModLoadOrderPinPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpinned => "Unpinned",
            Self::PinnedOrder => "PinnedOrder",
            Self::CoreBaseLocked => "CoreBaseLocked",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Unpinned" => Some(Self::Unpinned),
            "PinnedOrder" => Some(Self::PinnedOrder),
            "CoreBaseLocked" => Some(Self::CoreBaseLocked),
            _ => None,
        }
    }
}

/// Mod 资源覆写冲突解决策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderOverridePolicy {
    LastWins,
    FirstWins,
    MergePreferHigher,
    StrictFail,
}

impl ModLoadOrderOverridePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LastWins => "LastWins",
            Self::FirstWins => "FirstWins",
            Self::MergePreferHigher => "MergePreferHigher",
            Self::StrictFail => "StrictFail",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "LastWins" => Some(Self::LastWins),
            "FirstWins" => Some(Self::FirstWins),
            "MergePreferHigher" => Some(Self::MergePreferHigher),
            "StrictFail" => Some(Self::StrictFail),
            _ => None,
        }
    }
}

/// 风险严重度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaRiskSeverity {
    Info,
    Warning,
    Blocking,
}

impl ModLoadOrderDeltaRiskSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 自动/外部检测风险类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaRiskKind {
    CircularDependency,
    BaseDigestMismatch,
    DuplicateOrOrphanAnchor,
    PrioritySlotConflict,
    CoreModProtectionViolation,
    PinnedModMoved,
    OverrideDomainConflict,
    DependencyOrderInversion,
    MissingRollbackPlan,
    Custom,
}

impl ModLoadOrderDeltaRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CircularDependency => "CircularDependency",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::DuplicateOrOrphanAnchor => "DuplicateOrOrphanAnchor",
            Self::PrioritySlotConflict => "PrioritySlotConflict",
            Self::CoreModProtectionViolation => "CoreModProtectionViolation",
            Self::PinnedModMoved => "PinnedModMoved",
            Self::OverrideDomainConflict => "OverrideDomainConflict",
            Self::DependencyOrderInversion => "DependencyOrderInversion",
            Self::MissingRollbackPlan => "MissingRollbackPlan",
            Self::Custom => "Custom",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "CircularDependency" => Some(Self::CircularDependency),
            "BaseDigestMismatch" => Some(Self::BaseDigestMismatch),
            "DuplicateOrOrphanAnchor" => Some(Self::DuplicateOrOrphanAnchor),
            "PrioritySlotConflict" => Some(Self::PrioritySlotConflict),
            "CoreModProtectionViolation" => Some(Self::CoreModProtectionViolation),
            "PinnedModMoved" => Some(Self::PinnedModMoved),
            "OverrideDomainConflict" => Some(Self::OverrideDomainConflict),
            "DependencyOrderInversion" => Some(Self::DependencyOrderInversion),
            "MissingRollbackPlan" => Some(Self::MissingRollbackPlan),
            "Custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 审阅条目当前状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaReviewStatus {
    Pending,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl ModLoadOrderDeltaReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Pending" => Some(Self::Pending),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 审阅就绪结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaReviewVerdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

impl ModLoadOrderDeltaReviewVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::ReadyWithWarnings => "ReadyWithWarnings",
            Self::Blocked => "Blocked",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Ready" => Some(Self::Ready),
            "ReadyWithWarnings" => Some(Self::ReadyWithWarnings),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 两阶段决策目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaDecisionTarget {
    Approve,
    Reject,
    Defer,
    Rollback,
}

impl ModLoadOrderDeltaDecisionTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Defer => "Defer",
            Self::Rollback => "Rollback",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Defer" => Some(Self::Defer),
            "Rollback" => Some(Self::Rollback),
            _ => None,
        }
    }

    #[must_use]
    const fn to_review_status(self) -> ModLoadOrderDeltaReviewStatus {
        match self {
            Self::Approve => ModLoadOrderDeltaReviewStatus::Approved,
            Self::Reject => ModLoadOrderDeltaReviewStatus::Rejected,
            Self::Defer => ModLoadOrderDeltaReviewStatus::Deferred,
            Self::Rollback => ModLoadOrderDeltaReviewStatus::RolledBack,
        }
    }

    #[must_use]
    const fn to_completed_phase(self) -> ModLoadOrderDeltaReviewPhase {
        match self {
            Self::Approve => ModLoadOrderDeltaReviewPhase::Approved,
            Self::Reject => ModLoadOrderDeltaReviewPhase::Rejected,
            Self::Defer => ModLoadOrderDeltaReviewPhase::Deferred,
            Self::Rollback => ModLoadOrderDeltaReviewPhase::RolledBack,
        }
    }
}

/// 两阶段决策状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaReviewPhase {
    Idle,
    Previewed,
    AwaitingConfirmation,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl ModLoadOrderDeltaReviewPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Previewed => "Previewed",
            Self::AwaitingConfirmation => "AwaitingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Idle" => Some(Self::Idle),
            "Previewed" => Some(Self::Previewed),
            "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 稳定排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModLoadOrderDeltaSortOrder {
    #[default]
    RiskDescThenSlotDeltaDescThenIdAsc,
    IdAsc,
    ModIdAscThenIdAsc,
    SlotDeltaAbsDescThenIdAsc,
    NextPrioritySlotAscThenIdAsc,
    BatchSeqAscThenIdAsc,
}

impl ModLoadOrderDeltaSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenSlotDeltaDescThenIdAsc => "RiskDescThenSlotDeltaDescThenIdAsc",
            Self::IdAsc => "IdAsc",
            Self::ModIdAscThenIdAsc => "ModIdAscThenIdAsc",
            Self::SlotDeltaAbsDescThenIdAsc => "SlotDeltaAbsDescThenIdAsc",
            Self::NextPrioritySlotAscThenIdAsc => "NextPrioritySlotAscThenIdAsc",
            Self::BatchSeqAscThenIdAsc => "BatchSeqAscThenIdAsc",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "RiskDescThenSlotDeltaDescThenIdAsc" => Some(Self::RiskDescThenSlotDeltaDescThenIdAsc),
            "IdAsc" => Some(Self::IdAsc),
            "ModIdAscThenIdAsc" => Some(Self::ModIdAscThenIdAsc),
            "SlotDeltaAbsDescThenIdAsc" => Some(Self::SlotDeltaAbsDescThenIdAsc),
            "NextPrioritySlotAscThenIdAsc" => Some(Self::NextPrioritySlotAscThenIdAsc),
            "BatchSeqAscThenIdAsc" => Some(Self::BatchSeqAscThenIdAsc),
            _ => None,
        }
    }
}

/// 补丁批次输入模型（与持久化存储层 `ModLoadOrderDeltaPatchSnapshot` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaBatchInput {
    pub batch_id: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_order_digest_blake3: String,
    pub expected_base_order_digest_blake3: Option<String>,
    pub target_order_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub known_baseline_mod_ids: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub notes: String,
}

/// 外部/自定义风险输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaRiskInput {
    pub risk_id: String,
    pub kind: ModLoadOrderDeltaRiskKind,
    pub severity: ModLoadOrderDeltaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
}

/// 审阅批注输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaAnnotationInput {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 单条加载顺序增量补丁条目输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaEntryInput {
    pub entry_id: String,
    pub batch_id: String,
    pub mod_id: String,
    pub op_kind: ModLoadOrderDeltaOpKind,
    pub pin_policy: ModLoadOrderPinPolicy,
    pub override_policy: ModLoadOrderOverridePolicy,
    pub previous_priority_slot: Option<u32>,
    pub next_priority_slot: Option<u32>,
    pub previous_enabled: bool,
    pub next_enabled: bool,
    pub core_protected: bool,
    pub load_before: BTreeSet<String>,
    pub load_after: BTreeSet<String>,
    pub override_domains: BTreeSet<String>,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub initial_review_status: ModLoadOrderDeltaReviewStatus,
    pub extra_risks: Vec<ModLoadOrderDeltaRiskInput>,
    pub initial_annotations: Vec<ModLoadOrderDeltaAnnotationInput>,
}

/// 多维筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModLoadOrderDeltaFilter {
    pub batch_id: Option<String>,
    pub mod_id: Option<String>,
    pub op_kind: Option<ModLoadOrderDeltaOpKind>,
    pub pin_policy: Option<ModLoadOrderPinPolicy>,
    pub review_status: Option<ModLoadOrderDeltaReviewStatus>,
    pub min_risk_severity: Option<ModLoadOrderDeltaRiskSeverity>,
    pub conflicts_only: bool,
    pub rollback_capable_only: bool,
    pub keyword: String,
}

/// 确定性分页元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPagination {
    pub page_index: usize,
    pub page_size: usize,
    pub total_matching_items: usize,
    pub total_pages: usize,
    pub has_prev_page: bool,
    pub has_next_page: bool,
}

/// 风险标记视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaRiskFlagView {
    pub risk_id: String,
    pub kind: ModLoadOrderDeltaRiskKind,
    pub severity: ModLoadOrderDeltaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
    pub auto_detected: bool,
}

/// 审阅批注视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaAnnotationView {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 单条加载顺序补丁条目视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchItemView {
    pub entry_id: String,
    pub batch_id: String,
    pub batch_snapshot_seq: u64,
    pub mod_id: String,
    pub op_kind: ModLoadOrderDeltaOpKind,
    pub pin_policy: ModLoadOrderPinPolicy,
    pub override_policy: ModLoadOrderOverridePolicy,
    pub previous_priority_slot: Option<u32>,
    pub next_priority_slot: Option<u32>,
    pub slot_delta: i64,
    pub rank_change_summary: String,
    pub previous_enabled: bool,
    pub next_enabled: bool,
    pub core_protected: bool,
    pub load_before: Vec<String>,
    pub load_after: Vec<String>,
    pub override_domains: Vec<String>,
    pub dependency_impact_count: usize,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub review_status: ModLoadOrderDeltaReviewStatus,
    pub verdict: ModLoadOrderDeltaReviewVerdict,
    pub approve_allowed: bool,
    pub rollback_allowed: bool,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub unresolved_info_count: usize,
    pub risk_flags: Vec<ModLoadOrderDeltaRiskFlagView>,
    pub annotations: Vec<ModLoadOrderDeltaAnnotationView>,
    pub item_digest_blake3: String,
}

/// 批次聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaBatchSummaryView {
    pub batch_id: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_order_digest_blake3: String,
    pub expected_base_order_digest_blake3: Option<String>,
    pub base_digest_matched: bool,
    pub target_order_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub total_entries: usize,
    pub insert_count: usize,
    pub remove_count: usize,
    pub reorder_count: usize,
    pub pin_count: usize,
    pub disable_count: usize,
    pub conflict_override_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub deferred_count: usize,
    pub rolled_back_count: usize,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub affected_mod_ids: Vec<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub verdict: ModLoadOrderDeltaReviewVerdict,
    pub batch_digest_blake3: String,
}

/// 差异聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaDiffSummaryView {
    pub insert_count: usize,
    pub remove_count: usize,
    pub reorder_count: usize,
    pub pin_count: usize,
    pub disable_count: usize,
    pub conflict_override_count: usize,
    pub slot_moved_count: usize,
    pub net_slot_shift: i64,
    pub total_dependency_links: usize,
    pub override_domain_count: usize,
    pub core_protected_touched_count: usize,
    pub rollback_ready_count: usize,
    pub diff_digest_blake3: String,
}

/// 单条目两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaDecisionStateView {
    pub phase: ModLoadOrderDeltaReviewPhase,
    pub entry_id: Option<String>,
    pub target: Option<ModLoadOrderDeltaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_entry_id: Option<String>,
    pub last_completed_target: Option<ModLoadOrderDeltaDecisionTarget>,
}

/// 批量两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaBatchDecisionStateView {
    pub phase: ModLoadOrderDeltaReviewPhase,
    pub entry_ids: Vec<String>,
    pub target: Option<ModLoadOrderDeltaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_count: usize,
    pub last_completed_target: Option<ModLoadOrderDeltaDecisionTarget>,
}

/// 顶层全局汇总统计。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSummary {
    pub total_batches: usize,
    pub total_entries: usize,
    pub matching_entries: usize,
    pub overall_verdict: ModLoadOrderDeltaReviewVerdict,
    pub verdict_ready_count: usize,
    pub verdict_warning_count: usize,
    pub verdict_blocked_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub deferred_count: usize,
    pub rolled_back_count: usize,
    pub unresolved_blocking_total: usize,
    pub unresolved_warning_total: usize,
    pub unresolved_info_total: usize,
    pub annotation_total: usize,
}

/// 完整不可变视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchView {
    pub schema_version: u32,
    pub view_revision: u64,
    pub state_digest_blake3: String,
    pub filter: ModLoadOrderDeltaFilter,
    pub sort_order: ModLoadOrderDeltaSortOrder,
    pub pagination: ModLoadOrderDeltaPagination,
    pub summary: ModLoadOrderDeltaPatchSummary,
    pub diff_summary: ModLoadOrderDeltaDiffSummaryView,
    pub batches: Vec<ModLoadOrderDeltaBatchSummaryView>,
    pub items: Vec<ModLoadOrderDeltaPatchItemView>,
    pub selected_entry_id: Option<String>,
    pub selected_detail: Option<ModLoadOrderDeltaPatchItemView>,
    pub decision_state: ModLoadOrderDeltaDecisionStateView,
    pub batch_decision_state: ModLoadOrderDeltaBatchDecisionStateView,
    pub view_digest_blake3: String,
}

/// UI 派发动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchAction {
    SetFilter {
        filter: ModLoadOrderDeltaFilter,
    },
    ResetFilter,
    SetSortOrder {
        sort_order: ModLoadOrderDeltaSortOrder,
    },
    SetPagination {
        page_index: usize,
        page_size: usize,
    },
    SelectEntry {
        entry_id: Option<String>,
    },
    UpsertAnnotation {
        entry_id: String,
        annotation: ModLoadOrderDeltaAnnotationInput,
    },
    RemoveAnnotation {
        entry_id: String,
        annotation_id: String,
    },
    SetRiskResolved {
        entry_id: String,
        risk_id: String,
        resolved: bool,
    },
    PreviewDecision {
        entry_id: String,
        target: ModLoadOrderDeltaDecisionTarget,
        reason: Option<String>,
    },
    RequestConfirmation,
    ConfirmDecision {
        confirmation_token: String,
    },
    CancelDecision,
    PreviewBatchDecision {
        entry_ids: Vec<String>,
        target: ModLoadOrderDeltaDecisionTarget,
        reason: Option<String>,
    },
    RequestBatchConfirmation,
    ConfirmBatchDecision {
        confirmation_token: String,
    },
    CancelBatchDecision,
}

/// 向宿主/持久化层发出的确定性副作用意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchIntent {
    CommitDecision {
        entry_id: String,
        batch_id: String,
        mod_id: String,
        decision: ModLoadOrderDeltaDecisionTarget,
        reason: Option<String>,
        item_digest_blake3: String,
        confirmation_token: String,
        view_revision: u64,
    },
    CommitBatchDecision {
        entry_ids: Vec<String>,
        decision: ModLoadOrderDeltaDecisionTarget,
        reason: Option<String>,
        confirmation_token: String,
        view_revision: u64,
    },
}

/// 动作执行回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchActionOutcome {
    pub view_revision: u64,
    pub phase: ModLoadOrderDeltaReviewPhase,
    pub batch_phase: ModLoadOrderDeltaReviewPhase,
    pub confirmation_token: Option<String>,
    pub batch_confirmation_token: Option<String>,
    pub emitted_intent: Option<ModLoadOrderDeltaPatchIntent>,
}

/// 视图模型错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchError {
    EntryNotFound {
        entry_id: String,
    },
    RiskNotFound {
        entry_id: String,
        risk_id: String,
    },
    AnnotationNotFound {
        entry_id: String,
        annotation_id: String,
    },
    InvalidAnnotation {
        reason: String,
    },
    InvalidPagination {
        page_size: usize,
    },
    EmptyBatchSelection,
    ApproveBlocked {
        entry_id: String,
        unresolved_blocking_count: usize,
    },
    RollbackNotAvailable {
        entry_id: String,
    },
    InvalidPhaseTransition {
        expected: &'static str,
        actual: ModLoadOrderDeltaReviewPhase,
    },
    InvalidConfirmationToken {
        expected: String,
        provided: String,
    },
}

impl fmt::Display for ModLoadOrderDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryNotFound { entry_id } => write!(f, "entry not found: {entry_id}"),
            Self::RiskNotFound { entry_id, risk_id } => {
                write!(f, "risk not found: {risk_id} on entry {entry_id}")
            }
            Self::AnnotationNotFound {
                entry_id,
                annotation_id,
            } => write!(
                f,
                "annotation not found: {annotation_id} on entry {entry_id}"
            ),
            Self::InvalidAnnotation { reason } => write!(f, "invalid annotation: {reason}"),
            Self::InvalidPagination { page_size } => {
                write!(
                    f,
                    "invalid pagination page_size={page_size} (expected 1..={MOD_LOAD_ORDER_DELTA_MAX_PAGE_SIZE})"
                )
            }
            Self::EmptyBatchSelection => write!(f, "batch decision requires at least one entry"),
            Self::ApproveBlocked {
                entry_id,
                unresolved_blocking_count,
            } => write!(
                f,
                "approve blocked for {entry_id}: {unresolved_blocking_count} unresolved blocking risk(s)"
            ),
            Self::RollbackNotAvailable { entry_id } => {
                write!(f, "rollback is not available for entry {entry_id}")
            }
            Self::InvalidPhaseTransition { expected, actual } => {
                write!(
                    f,
                    "invalid phase transition: expected {expected}, actual {}",
                    actual.as_str()
                )
            }
            Self::InvalidConfirmationToken { expected, provided } => {
                write!(
                    f,
                    "confirmation token mismatch: expected {expected}, provided {provided}"
                )
            }
        }
    }
}

impl std::error::Error for ModLoadOrderDeltaPatchError {}

/// 严格 JSON/RON 编解码与防篡改校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchCodecError {
    Syntax {
        offset: usize,
        message: String,
    },
    FloatForbidden {
        offset: usize,
    },
    UnknownField {
        struct_name: &'static str,
        field: String,
    },
    DuplicateField {
        struct_name: &'static str,
        field: String,
    },
    MissingField {
        struct_name: &'static str,
        field: &'static str,
    },
    InvalidValue {
        field: String,
        message: String,
    },
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    DigestMismatch {
        expected: String,
        found: String,
    },
}

impl fmt::Display for ModLoadOrderDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "syntax error at byte {offset}: {message}")
            }
            Self::FloatForbidden { offset } => {
                write!(f, "floating-point literal forbidden at byte {offset}")
            }
            Self::UnknownField { struct_name, field } => {
                write!(f, "unknown field `{field}` in {struct_name}")
            }
            Self::DuplicateField { struct_name, field } => {
                write!(f, "duplicate field `{field}` in {struct_name}")
            }
            Self::MissingField { struct_name, field } => {
                write!(f, "missing required field `{field}` in {struct_name}")
            }
            Self::InvalidValue { field, message } => {
                write!(f, "invalid value for `{field}`: {message}")
            }
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema version {found} (expected {expected})"
                )
            }
            Self::DigestMismatch { expected, found } => {
                write!(
                    f,
                    "view digest mismatch: expected {expected}, found {found}"
                )
            }
        }
    }
}

impl std::error::Error for ModLoadOrderDeltaPatchCodecError {}

#[derive(Debug, Clone)]
struct BatchRecord {
    batch_id: String,
    logical_patch_version: u64,
    snapshot_seq: u64,
    base_order_digest_blake3: String,
    expected_base_order_digest_blake3: Option<String>,
    target_order_digest_blake3: String,
    patch_digest_blake3: String,
    rollback_plan_available: bool,
    rollback_digest_blake3: Option<String>,
    applied_to_active: bool,
    known_baseline_mod_ids: BTreeSet<String>,
    tags: BTreeSet<String>,
    notes: String,
}

#[derive(Debug, Clone)]
struct EntryRecord {
    entry_id: String,
    batch_id: String,
    mod_id: String,
    op_kind: ModLoadOrderDeltaOpKind,
    pin_policy: ModLoadOrderPinPolicy,
    override_policy: ModLoadOrderOverridePolicy,
    previous_priority_slot: Option<u32>,
    next_priority_slot: Option<u32>,
    previous_enabled: bool,
    next_enabled: bool,
    core_protected: bool,
    load_before: BTreeSet<String>,
    load_after: BTreeSet<String>,
    override_domains: BTreeSet<String>,
    precondition_matched: bool,
    rollback_supported: bool,
    applied_to_active: bool,
    review_status: ModLoadOrderDeltaReviewStatus,
    risk_flags: BTreeMap<String, ModLoadOrderDeltaRiskFlagView>,
    annotations: BTreeMap<String, ModLoadOrderDeltaAnnotationView>,
}

/// Mod 加载顺序增量补丁审阅与变更批准无头视图模型。
#[derive(Debug, Clone)]
pub struct ModLoadOrderDeltaPatchViewModel {
    batches: BTreeMap<String, BatchRecord>,
    entries: BTreeMap<String, EntryRecord>,
    filter: ModLoadOrderDeltaFilter,
    sort_order: ModLoadOrderDeltaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_entry_id: Option<String>,
    decision_state: ModLoadOrderDeltaDecisionStateView,
    batch_decision_state: ModLoadOrderDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<ModLoadOrderDeltaPatchIntent>,
}

impl ModLoadOrderDeltaPatchViewModel {
    /// 构造确定性无头视图模型并自动运行批次/条目级风险与冲突检测。
    #[must_use]
    pub fn new(
        batches: Vec<ModLoadOrderDeltaBatchInput>,
        entries: Vec<ModLoadOrderDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for b in batches {
            let batch_id = b.batch_id.trim().to_owned();
            if batch_id.is_empty() {
                continue;
            }
            let normalized_baseline: BTreeSet<String> = b
                .known_baseline_mod_ids
                .into_iter()
                .map(|m| canonical_mod_id(&m))
                .filter(|m| !m.is_empty())
                .collect();
            let normalized_tags: BTreeSet<String> = b
                .tags
                .into_iter()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
            batch_map.insert(
                batch_id.clone(),
                BatchRecord {
                    batch_id,
                    logical_patch_version: b.logical_patch_version,
                    snapshot_seq: b.snapshot_seq,
                    base_order_digest_blake3: b.base_order_digest_blake3.trim().to_owned(),
                    expected_base_order_digest_blake3: b
                        .expected_base_order_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    target_order_digest_blake3: b.target_order_digest_blake3.trim().to_owned(),
                    patch_digest_blake3: b.patch_digest_blake3.trim().to_owned(),
                    rollback_plan_available: b.rollback_plan_available,
                    rollback_digest_blake3: b
                        .rollback_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    applied_to_active: b.applied_to_active,
                    known_baseline_mod_ids: normalized_baseline,
                    tags: normalized_tags,
                    notes: b.notes.trim().to_owned(),
                },
            );
        }

        let mut entry_map = BTreeMap::new();
        for e in entries {
            let entry_id = e.entry_id.trim().to_owned();
            if entry_id.is_empty() {
                continue;
            }
            let batch_id = e.batch_id.trim().to_owned();
            let mod_id = canonical_mod_id(&e.mod_id);
            let load_before: BTreeSet<String> = e
                .load_before
                .into_iter()
                .map(|m| canonical_mod_id(&m))
                .filter(|m| !m.is_empty())
                .collect();
            let load_after: BTreeSet<String> = e
                .load_after
                .into_iter()
                .map(|m| canonical_mod_id(&m))
                .filter(|m| !m.is_empty())
                .collect();
            let override_domains: BTreeSet<String> = e
                .override_domains
                .into_iter()
                .map(|d| canonical_domain(&d))
                .filter(|d| !d.is_empty())
                .collect();

            let mut risk_flags = BTreeMap::new();
            for r in e.extra_risks {
                let risk_id = r.risk_id.trim().to_owned();
                if risk_id.is_empty() {
                    continue;
                }
                risk_flags.insert(
                    risk_id.clone(),
                    ModLoadOrderDeltaRiskFlagView {
                        risk_id,
                        kind: r.kind,
                        severity: r.severity,
                        code: r.code.trim().to_owned(),
                        detail: r.detail.trim().to_owned(),
                        resolved: r.resolved,
                        auto_detected: false,
                    },
                );
            }

            let mut annotations = BTreeMap::new();
            for a in e.initial_annotations {
                let ann_id = a.annotation_id.trim().to_owned();
                let author = a.author.trim().to_owned();
                let body = a.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    continue;
                }
                annotations.insert(
                    ann_id.clone(),
                    ModLoadOrderDeltaAnnotationView {
                        annotation_id: ann_id,
                        author,
                        logical_tick: a.logical_tick,
                        body,
                        linked_risk_code: a
                            .linked_risk_code
                            .map(|c| c.trim().to_owned())
                            .filter(|c| !c.is_empty()),
                    },
                );
            }

            entry_map.insert(
                entry_id.clone(),
                EntryRecord {
                    entry_id,
                    batch_id,
                    mod_id,
                    op_kind: e.op_kind,
                    pin_policy: e.pin_policy,
                    override_policy: e.override_policy,
                    previous_priority_slot: e.previous_priority_slot,
                    next_priority_slot: e.next_priority_slot,
                    previous_enabled: e.previous_enabled,
                    next_enabled: e.next_enabled,
                    core_protected: e.core_protected,
                    load_before,
                    load_after,
                    override_domains,
                    precondition_matched: e.precondition_matched,
                    rollback_supported: e.rollback_supported,
                    applied_to_active: e.applied_to_active,
                    review_status: e.initial_review_status,
                    risk_flags,
                    annotations,
                },
            );
        }

        detect_and_attach_auto_risks(&batch_map, &mut entry_map);

        let selected_entry_id = entry_map.keys().next().cloned();
        Self {
            batches: batch_map,
            entries: entry_map,
            filter: ModLoadOrderDeltaFilter::default(),
            sort_order: ModLoadOrderDeltaSortOrder::default(),
            page_index: 0,
            page_size: MOD_LOAD_ORDER_DELTA_DEFAULT_PAGE_SIZE,
            selected_entry_id,
            decision_state: ModLoadOrderDeltaDecisionStateView {
                phase: ModLoadOrderDeltaReviewPhase::Idle,
                entry_id: None,
                target: None,
                reason: None,
                confirmation_token: None,
                last_completed_entry_id: None,
                last_completed_target: None,
            },
            batch_decision_state: ModLoadOrderDeltaBatchDecisionStateView {
                phase: ModLoadOrderDeltaReviewPhase::Idle,
                entry_ids: Vec::new(),
                target: None,
                reason: None,
                confirmation_token: None,
                last_completed_count: 0,
                last_completed_target: None,
            },
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 当前单调递增的逻辑视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 尚未消费的待提交意图列表。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModLoadOrderDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空待提交意图列表。
    pub fn drain_pending_intents(&mut self) -> Vec<ModLoadOrderDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前状态的确定性 BLAKE3 摘要（输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_LOAD_ORDER_DELTA_STATE_DIGEST_DOMAIN);
        h.write_u32(MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);

        h.write_u64(self.batches.len() as u64);
        for b in self.batches.values() {
            hash_str(&mut h, &b.batch_id);
            h.write_u64(b.logical_patch_version);
            h.write_u64(b.snapshot_seq);
            hash_str(&mut h, &b.base_order_digest_blake3);
            hash_opt_str(&mut h, b.expected_base_order_digest_blake3.as_deref());
            hash_str(&mut h, &b.target_order_digest_blake3);
            hash_str(&mut h, &b.patch_digest_blake3);
            h.write_bool(b.rollback_plan_available);
            hash_opt_str(&mut h, b.rollback_digest_blake3.as_deref());
            h.write_bool(b.applied_to_active);
            h.write_u64(b.known_baseline_mod_ids.len() as u64);
            for m in &b.known_baseline_mod_ids {
                hash_str(&mut h, m);
            }
            h.write_u64(b.tags.len() as u64);
            for t in &b.tags {
                hash_str(&mut h, t);
            }
            hash_str(&mut h, &b.notes);
        }

        h.write_u64(self.entries.len() as u64);
        for e in self.entries.values() {
            hash_str(&mut h, &e.entry_id);
            hash_str(&mut h, &e.batch_id);
            hash_str(&mut h, &e.mod_id);
            hash_str(&mut h, e.op_kind.as_str());
            hash_str(&mut h, e.pin_policy.as_str());
            hash_str(&mut h, e.override_policy.as_str());
            hash_opt_u32(&mut h, e.previous_priority_slot);
            hash_opt_u32(&mut h, e.next_priority_slot);
            h.write_bool(e.previous_enabled);
            h.write_bool(e.next_enabled);
            h.write_bool(e.core_protected);
            h.write_u64(e.load_before.len() as u64);
            for m in &e.load_before {
                hash_str(&mut h, m);
            }
            h.write_u64(e.load_after.len() as u64);
            for m in &e.load_after {
                hash_str(&mut h, m);
            }
            h.write_u64(e.override_domains.len() as u64);
            for d in &e.override_domains {
                hash_str(&mut h, d);
            }
            h.write_bool(e.precondition_matched);
            h.write_bool(e.rollback_supported);
            h.write_bool(e.applied_to_active);
            hash_str(&mut h, e.review_status.as_str());

            h.write_u64(e.risk_flags.len() as u64);
            for r in e.risk_flags.values() {
                hash_str(&mut h, &r.risk_id);
                hash_str(&mut h, r.kind.as_str());
                hash_str(&mut h, r.severity.as_str());
                hash_str(&mut h, &r.code);
                hash_str(&mut h, &r.detail);
                h.write_bool(r.resolved);
                h.write_bool(r.auto_detected);
            }

            h.write_u64(e.annotations.len() as u64);
            for a in e.annotations.values() {
                hash_str(&mut h, &a.annotation_id);
                hash_str(&mut h, &a.author);
                h.write_u64(a.logical_tick);
                hash_str(&mut h, &a.body);
                hash_opt_str(&mut h, a.linked_risk_code.as_deref());
            }
        }

        hash_filter(&mut h, &self.filter);
        hash_str(&mut h, self.sort_order.as_str());
        h.write_u64(self.page_index as u64);
        h.write_u64(self.page_size as u64);
        hash_opt_str(&mut h, self.selected_entry_id.as_deref());
        hash_decision_state(&mut h, &self.decision_state);
        hash_batch_decision_state(&mut h, &self.batch_decision_state);

        hash_to_hex(&h.finalize())
    }

    /// 链式派发动作的便捷构造器。
    pub fn with_action(
        mut self,
        action: ModLoadOrderDeltaPatchAction,
    ) -> Result<Self, ModLoadOrderDeltaPatchError> {
        let _ = self.dispatch(action)?;
        Ok(self)
    }

    /// 派发 UI 审阅或审批动作并推进状态机。
    pub fn dispatch(
        &mut self,
        action: ModLoadOrderDeltaPatchAction,
    ) -> Result<ModLoadOrderDeltaPatchActionOutcome, ModLoadOrderDeltaPatchError> {
        let mut emitted_intent = None;

        match action {
            ModLoadOrderDeltaPatchAction::SetFilter { filter } => {
                self.filter = ModLoadOrderDeltaFilter {
                    batch_id: filter
                        .batch_id
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    mod_id: filter
                        .mod_id
                        .map(|s| canonical_mod_id(&s))
                        .filter(|s| !s.is_empty()),
                    op_kind: filter.op_kind,
                    pin_policy: filter.pin_policy,
                    review_status: filter.review_status,
                    min_risk_severity: filter.min_risk_severity,
                    conflicts_only: filter.conflicts_only,
                    rollback_capable_only: filter.rollback_capable_only,
                    keyword: filter.keyword.trim().to_owned(),
                };
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::ResetFilter => {
                self.filter = ModLoadOrderDeltaFilter::default();
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::SetSortOrder { sort_order } => {
                self.sort_order = sort_order;
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::SetPagination {
                page_index,
                page_size,
            } => {
                if page_size == 0 || page_size > MOD_LOAD_ORDER_DELTA_MAX_PAGE_SIZE {
                    return Err(ModLoadOrderDeltaPatchError::InvalidPagination { page_size });
                }
                self.page_index = page_index;
                self.page_size = page_size;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::SelectEntry { entry_id } => {
                if let Some(ref id) = entry_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: id.clone(),
                    });
                }
                self.selected_entry_id = entry_id;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::UpsertAnnotation {
                entry_id,
                annotation,
            } => {
                let ann_id = annotation.annotation_id.trim().to_owned();
                let author = annotation.author.trim().to_owned();
                let body = annotation.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    return Err(ModLoadOrderDeltaPatchError::InvalidAnnotation {
                        reason: "annotation_id, author and body must be non-empty".to_owned(),
                    });
                }
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                entry.annotations.insert(
                    ann_id.clone(),
                    ModLoadOrderDeltaAnnotationView {
                        annotation_id: ann_id,
                        author,
                        logical_tick: annotation.logical_tick,
                        body,
                        linked_risk_code: annotation
                            .linked_risk_code
                            .map(|c| c.trim().to_owned())
                            .filter(|c| !c.is_empty()),
                    },
                );
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                if entry.annotations.remove(&annotation_id).is_none() {
                    return Err(ModLoadOrderDeltaPatchError::AnnotationNotFound {
                        entry_id,
                        annotation_id,
                    });
                }
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::SetRiskResolved {
                entry_id,
                risk_id,
                resolved,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                let flag = entry.risk_flags.get_mut(&risk_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::RiskNotFound {
                        entry_id: entry_id.clone(),
                        risk_id: risk_id.clone(),
                    }
                })?;
                flag.resolved = resolved;
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::PreviewDecision {
                entry_id,
                target,
                reason,
            } => {
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                self.selected_entry_id = Some(entry_id.clone());
                self.decision_state.phase = ModLoadOrderDeltaReviewPhase::Previewed;
                self.decision_state.entry_id = Some(entry_id);
                self.decision_state.target = Some(target);
                self.decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::RequestConfirmation => {
                if self.decision_state.phase != ModLoadOrderDeltaReviewPhase::Previewed {
                    return Err(ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.decision_state.phase,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    ModLoadOrderDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                let item_view = self.build_item_view(entry);
                let next_rev = self.view_revision.saturating_add(1);
                self.view_revision = next_rev;
                self.decision_state.phase = ModLoadOrderDeltaReviewPhase::AwaitingConfirmation;
                self.decision_state.confirmation_token = None;

                // 先在无令牌状态下计算稳定状态摘要，再生成绑定该状态摘要的 BLAKE3 令牌
                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_mod_load_order_delta_decision_token(
                    &entry_id,
                    &item_view.item_digest_blake3,
                    target,
                    &state_digest_without_tok,
                );
                self.decision_state.confirmation_token = Some(token);
            }
            ModLoadOrderDeltaPatchAction::ConfirmDecision { confirmation_token } => {
                if self.decision_state.phase != ModLoadOrderDeltaReviewPhase::AwaitingConfirmation {
                    return Err(ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.decision_state.phase,
                    });
                }
                let expected = self.decision_state.confirmation_token.clone().ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(ModLoadOrderDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;

                let (batch_id, mod_id, item_digest) = {
                    let entry = self.entries.get(&entry_id).ok_or_else(|| {
                        ModLoadOrderDeltaPatchError::EntryNotFound {
                            entry_id: entry_id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                    let view = self.build_item_view(entry);
                    (
                        entry.batch_id.clone(),
                        entry.mod_id.clone(),
                        view.item_digest_blake3,
                    )
                };

                if let Some(entry) = self.entries.get_mut(&entry_id) {
                    entry.review_status = target.to_review_status();
                    if target == ModLoadOrderDeltaDecisionTarget::Rollback {
                        entry.applied_to_active = false;
                    }
                }

                let reason = self.decision_state.reason.clone();
                self.view_revision = self.view_revision.saturating_add(1);
                self.decision_state.phase = target.to_completed_phase();
                self.decision_state.last_completed_entry_id = Some(entry_id.clone());
                self.decision_state.last_completed_target = Some(target);
                self.decision_state.entry_id = None;
                self.decision_state.target = None;
                self.decision_state.reason = None;
                self.decision_state.confirmation_token = None;

                let intent = ModLoadOrderDeltaPatchIntent::CommitDecision {
                    entry_id,
                    batch_id,
                    mod_id,
                    decision: target,
                    reason,
                    item_digest_blake3: item_digest,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            ModLoadOrderDeltaPatchAction::CancelDecision => {
                self.decision_state.phase = ModLoadOrderDeltaReviewPhase::Idle;
                self.decision_state.entry_id = None;
                self.decision_state.target = None;
                self.decision_state.reason = None;
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::PreviewBatchDecision {
                entry_ids,
                target,
                reason,
            } => {
                let unique_ids: BTreeSet<String> = entry_ids
                    .into_iter()
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty())
                    .collect();
                if unique_ids.is_empty() {
                    return Err(ModLoadOrderDeltaPatchError::EmptyBatchSelection);
                }
                for id in &unique_ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModLoadOrderDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.batch_decision_state.phase = ModLoadOrderDeltaReviewPhase::Previewed;
                self.batch_decision_state.entry_ids = unique_ids.into_iter().collect();
                self.batch_decision_state.target = Some(target);
                self.batch_decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModLoadOrderDeltaPatchAction::RequestBatchConfirmation => {
                if self.batch_decision_state.phase != ModLoadOrderDeltaReviewPhase::Previewed {
                    return Err(ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(ModLoadOrderDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModLoadOrderDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.view_revision = self.view_revision.saturating_add(1);
                self.batch_decision_state.phase =
                    ModLoadOrderDeltaReviewPhase::AwaitingConfirmation;
                self.batch_decision_state.confirmation_token = None;

                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_mod_load_order_delta_batch_token(
                    &ids,
                    target,
                    &state_digest_without_tok,
                );
                self.batch_decision_state.confirmation_token = Some(token);
            }
            ModLoadOrderDeltaPatchAction::ConfirmBatchDecision { confirmation_token } => {
                if self.batch_decision_state.phase
                    != ModLoadOrderDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let expected = self.batch_decision_state.confirmation_token.clone().ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(ModLoadOrderDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    ModLoadOrderDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(ModLoadOrderDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModLoadOrderDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                for id in &ids {
                    if let Some(entry) = self.entries.get_mut(id) {
                        entry.review_status = target.to_review_status();
                        if target == ModLoadOrderDeltaDecisionTarget::Rollback {
                            entry.applied_to_active = false;
                        }
                    }
                }

                let reason = self.batch_decision_state.reason.clone();
                self.view_revision = self.view_revision.saturating_add(1);
                self.batch_decision_state.phase = target.to_completed_phase();
                self.batch_decision_state.last_completed_count = ids.len();
                self.batch_decision_state.last_completed_target = Some(target);
                self.batch_decision_state.entry_ids.clear();
                self.batch_decision_state.target = None;
                self.batch_decision_state.reason = None;
                self.batch_decision_state.confirmation_token = None;

                let intent = ModLoadOrderDeltaPatchIntent::CommitBatchDecision {
                    entry_ids: ids,
                    decision: target,
                    reason,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            ModLoadOrderDeltaPatchAction::CancelBatchDecision => {
                self.batch_decision_state.phase = ModLoadOrderDeltaReviewPhase::Idle;
                self.batch_decision_state.entry_ids.clear();
                self.batch_decision_state.target = None;
                self.batch_decision_state.reason = None;
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
        }

        Ok(ModLoadOrderDeltaPatchActionOutcome {
            view_revision: self.view_revision,
            phase: self.decision_state.phase,
            batch_phase: self.batch_decision_state.phase,
            confirmation_token: self.decision_state.confirmation_token.clone(),
            batch_confirmation_token: self.batch_decision_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    /// 生成完整的确定性不可变视图快照。
    #[must_use]
    pub fn snapshot(&self) -> ModLoadOrderDeltaPatchView {
        let state_digest_blake3 = self.state_digest_blake3();

        let all_items: Vec<ModLoadOrderDeltaPatchItemView> = self
            .entries
            .values()
            .map(|e| self.build_item_view(e))
            .collect();

        // 按 snapshot_seq 升序、batch_id 升序输出批次摘要
        let mut batches_sorted: Vec<&BatchRecord> = self.batches.values().collect();
        batches_sorted.sort_by(|a, b| {
            a.snapshot_seq
                .cmp(&b.snapshot_seq)
                .then_with(|| a.batch_id.cmp(&b.batch_id))
        });

        let batches: Vec<ModLoadOrderDeltaBatchSummaryView> = batches_sorted
            .into_iter()
            .map(|b| build_batch_summary_view(b, &all_items))
            .collect();

        let diff_summary = build_diff_summary_view(&all_items, &self.batches);

        let mut filtered: Vec<ModLoadOrderDeltaPatchItemView> = all_items
            .iter()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();

        filtered.sort_by(|a, b| compare_items(a, b, self.sort_order));

        let total_matching_items = filtered.len();
        let total_pages = if total_matching_items == 0 {
            1
        } else {
            total_matching_items.div_ceil(self.page_size)
        };
        let clamped_page_index = self.page_index.min(total_pages.saturating_sub(1));
        let start = clamped_page_index.saturating_mul(self.page_size);
        let end = start
            .saturating_add(self.page_size)
            .min(total_matching_items);
        let page_items = if start < end {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };

        let pagination = ModLoadOrderDeltaPagination {
            page_index: clamped_page_index,
            page_size: self.page_size,
            total_matching_items,
            total_pages,
            has_prev_page: clamped_page_index > 0,
            has_next_page: clamped_page_index + 1 < total_pages,
        };

        let summary = build_global_summary(&self.batches, &all_items, total_matching_items);

        let selected_detail = self
            .selected_entry_id
            .as_ref()
            .and_then(|id| all_items.iter().find(|i| &i.entry_id == id).cloned());

        let mut view = ModLoadOrderDeltaPatchView {
            schema_version: MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination,
            summary,
            diff_summary,
            batches,
            items: page_items,
            selected_entry_id: self.selected_entry_id.clone(),
            selected_detail,
            decision_state: self.decision_state.clone(),
            batch_decision_state: self.batch_decision_state.clone(),
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    fn invalidate_pending_confirmations(&mut self) {
        if self.decision_state.phase == ModLoadOrderDeltaReviewPhase::AwaitingConfirmation {
            self.decision_state.phase = ModLoadOrderDeltaReviewPhase::Previewed;
            self.decision_state.confirmation_token = None;
        }
        if self.batch_decision_state.phase == ModLoadOrderDeltaReviewPhase::AwaitingConfirmation {
            self.batch_decision_state.phase = ModLoadOrderDeltaReviewPhase::Previewed;
            self.batch_decision_state.confirmation_token = None;
        }
    }

    fn validate_entry_decision(
        &self,
        entry: &EntryRecord,
        target: ModLoadOrderDeltaDecisionTarget,
    ) -> Result<(), ModLoadOrderDeltaPatchError> {
        match target {
            ModLoadOrderDeltaDecisionTarget::Approve => {
                let blocking = count_unresolved_by_severity(
                    entry.risk_flags.values(),
                    ModLoadOrderDeltaRiskSeverity::Blocking,
                );
                if blocking > 0 {
                    return Err(ModLoadOrderDeltaPatchError::ApproveBlocked {
                        entry_id: entry.entry_id.clone(),
                        unresolved_blocking_count: blocking,
                    });
                }
            }
            ModLoadOrderDeltaDecisionTarget::Rollback => {
                if !self.is_rollback_allowed(entry) {
                    return Err(ModLoadOrderDeltaPatchError::RollbackNotAvailable {
                        entry_id: entry.entry_id.clone(),
                    });
                }
            }
            ModLoadOrderDeltaDecisionTarget::Reject | ModLoadOrderDeltaDecisionTarget::Defer => {}
        }
        Ok(())
    }

    fn is_rollback_allowed(&self, entry: &EntryRecord) -> bool {
        let batch_ready = self
            .batches
            .get(&entry.batch_id)
            .is_some_and(|b| b.rollback_plan_available);
        entry.applied_to_active && entry.rollback_supported && batch_ready
    }

    fn build_item_view(&self, entry: &EntryRecord) -> ModLoadOrderDeltaPatchItemView {
        let batch_snapshot_seq = self
            .batches
            .get(&entry.batch_id)
            .map_or(0, |b| b.snapshot_seq);

        let slot_delta = match (entry.previous_priority_slot, entry.next_priority_slot) {
            (Some(prev), Some(next)) => i64::from(next) - i64::from(prev),
            _ => 0,
        };
        let rank_change_summary = format_rank_change_summary(
            entry.op_kind,
            entry.previous_priority_slot,
            entry.next_priority_slot,
            entry.previous_enabled,
            entry.next_enabled,
        );

        let mut risk_flags: Vec<ModLoadOrderDeltaRiskFlagView> =
            entry.risk_flags.values().cloned().collect();
        risk_flags.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.resolved.cmp(&b.resolved))
                .then_with(|| a.risk_id.cmp(&b.risk_id))
        });

        let mut annotations: Vec<ModLoadOrderDeltaAnnotationView> =
            entry.annotations.values().cloned().collect();
        annotations.sort_by(|a, b| {
            a.logical_tick
                .cmp(&b.logical_tick)
                .then_with(|| a.annotation_id.cmp(&b.annotation_id))
        });

        let unresolved_blocking_count = count_unresolved_by_severity(
            risk_flags.iter(),
            ModLoadOrderDeltaRiskSeverity::Blocking,
        );
        let unresolved_warning_count =
            count_unresolved_by_severity(risk_flags.iter(), ModLoadOrderDeltaRiskSeverity::Warning);
        let unresolved_info_count =
            count_unresolved_by_severity(risk_flags.iter(), ModLoadOrderDeltaRiskSeverity::Info);

        let verdict = if unresolved_blocking_count > 0 {
            ModLoadOrderDeltaReviewVerdict::Blocked
        } else if unresolved_warning_count > 0 {
            ModLoadOrderDeltaReviewVerdict::ReadyWithWarnings
        } else {
            ModLoadOrderDeltaReviewVerdict::Ready
        };

        let approve_allowed = unresolved_blocking_count == 0;
        let rollback_allowed = self.is_rollback_allowed(entry);
        let load_before: Vec<String> = entry.load_before.iter().cloned().collect();
        let load_after: Vec<String> = entry.load_after.iter().cloned().collect();
        let override_domains: Vec<String> = entry.override_domains.iter().cloned().collect();
        let dependency_impact_count = load_before.len().saturating_add(load_after.len());

        let mut item = ModLoadOrderDeltaPatchItemView {
            entry_id: entry.entry_id.clone(),
            batch_id: entry.batch_id.clone(),
            batch_snapshot_seq,
            mod_id: entry.mod_id.clone(),
            op_kind: entry.op_kind,
            pin_policy: entry.pin_policy,
            override_policy: entry.override_policy,
            previous_priority_slot: entry.previous_priority_slot,
            next_priority_slot: entry.next_priority_slot,
            slot_delta,
            rank_change_summary,
            previous_enabled: entry.previous_enabled,
            next_enabled: entry.next_enabled,
            core_protected: entry.core_protected,
            load_before,
            load_after,
            override_domains,
            dependency_impact_count,
            precondition_matched: entry.precondition_matched,
            rollback_supported: entry.rollback_supported,
            applied_to_active: entry.applied_to_active,
            review_status: entry.review_status,
            verdict,
            approve_allowed,
            rollback_allowed,
            unresolved_blocking_count,
            unresolved_warning_count,
            unresolved_info_count,
            risk_flags,
            annotations,
            item_digest_blake3: String::new(),
        };
        item.item_digest_blake3 = compute_item_digest(&item);
        item
    }
}

/// 计算单条目两阶段确认令牌（确定性 BLAKE3 64 字符十六进制）。
#[must_use]
pub fn compute_mod_load_order_delta_decision_token(
    entry_id: &str,
    item_digest_blake3: &str,
    target: ModLoadOrderDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_TOKEN_DOMAIN);
    hash_str(&mut h, entry_id);
    hash_str(&mut h, item_digest_blake3);
    hash_str(&mut h, target.as_str());
    hash_str(&mut h, state_digest_blake3);
    hash_to_hex(&h.finalize())
}

/// 计算批量两阶段确认令牌（按条目 ID 去重升序规范化，输入顺序无关）。
#[must_use]
pub fn compute_mod_load_order_delta_batch_token(
    entry_ids: &[String],
    target: ModLoadOrderDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let canonical_ids: BTreeSet<&str> = entry_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_BATCH_TOKEN_DOMAIN);
    h.write_u64(canonical_ids.len() as u64);
    for id in canonical_ids {
        hash_str(&mut h, id);
    }
    hash_str(&mut h, target.as_str());
    hash_str(&mut h, state_digest_blake3);
    hash_to_hex(&h.finalize())
}

/// 导出人类可读规范 LF 文本摘要。
#[must_use]
pub fn format_mod_load_order_delta_patch_summary(view: &ModLoadOrderDeltaPatchView) -> String {
    let mut out = String::new();
    format_mod_load_order_delta_patch_summary_into(view, &mut out);
    out
}

/// 复用缓冲区导出人类可读规范 LF 文本摘要。
pub fn format_mod_load_order_delta_patch_summary_into(
    view: &ModLoadOrderDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ModLoadOrderDeltaPatchView v{} rev={} verdict={} batches={} entries={}/{}",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str(),
        view.summary.total_batches,
        view.summary.matching_entries,
        view.summary.total_entries
    );
    let _ = writeln!(
        out,
        "  status: pending={} approved={} rejected={} deferred={} rolled_back={}",
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count
    );
    let _ = writeln!(
        out,
        "  risks: blocking={} warning={} info={} annotations={}",
        view.summary.unresolved_blocking_total,
        view.summary.unresolved_warning_total,
        view.summary.unresolved_info_total,
        view.summary.annotation_total
    );
    let _ = writeln!(
        out,
        "  diff: insert={} remove={} reorder={} pin={} disable={} override={} slot_moved={} net_shift={}",
        view.diff_summary.insert_count,
        view.diff_summary.remove_count,
        view.diff_summary.reorder_count,
        view.diff_summary.pin_count,
        view.diff_summary.disable_count,
        view.diff_summary.conflict_override_count,
        view.diff_summary.slot_moved_count,
        view.diff_summary.net_slot_shift
    );
    let _ = writeln!(out, "  digest: {}", view.view_digest_blake3);
}

/// 导出规范 LF JSON 字符串。
#[must_use]
pub fn format_mod_load_order_delta_patch_view_json(view: &ModLoadOrderDeltaPatchView) -> String {
    let mut out = String::new();
    format_mod_load_order_delta_patch_view_json_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF JSON 字符串。
pub fn format_mod_load_order_delta_patch_view_json_into(
    view: &ModLoadOrderDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_json(view, out);
    out.push('\n');
}

/// 导出规范 LF RON 字符串。
#[must_use]
pub fn format_mod_load_order_delta_patch_view_ron(view: &ModLoadOrderDeltaPatchView) -> String {
    let mut out = String::new();
    format_mod_load_order_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF RON 字符串。
pub fn format_mod_load_order_delta_patch_view_ron_into(
    view: &ModLoadOrderDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_ron(view, out);
    out.push('\n');
}

/// 严格反序列化 JSON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_mod_load_order_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModLoadOrderDeltaPatchView, ModLoadOrderDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Json);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

/// 严格反序列化 RON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_mod_load_order_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModLoadOrderDeltaPatchView, ModLoadOrderDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Ron);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

// ---------------------------------------------------------------------------
// 自动风险检测引擎
// ---------------------------------------------------------------------------

fn canonical_mod_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn canonical_domain(raw: &str) -> String {
    raw.trim().trim_matches('/').to_ascii_lowercase()
}

fn is_valid_mod_id(id: &str) -> bool {
    let len = id.len();
    if !(2..=64).contains(&len) {
        return false;
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_reserved_or_invalid_domain(domain: &str) -> bool {
    domain.is_empty()
        || domain.contains('*')
        || domain.contains("..")
        || domain.starts_with("engine/internal")
        || domain == "engine"
}

fn detect_and_attach_auto_risks(
    batches: &BTreeMap<String, BatchRecord>,
    entries: &mut BTreeMap<String, EntryRecord>,
) {
    // 按批次分组收集条目 ID，确保跨条目分析顺序严格确定
    let mut by_batch: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (entry_id, entry) in entries.iter() {
        by_batch
            .entry(entry.batch_id.clone())
            .or_default()
            .push(entry_id.clone());
    }

    // 1. 单条目自身规则检测
    for entry in entries.values_mut() {
        let batch = batches.get(&entry.batch_id);

        // 1a. 基底摘要不匹配或前置条件漂移
        let batch_base_mismatch = batch.is_some_and(|b| {
            b.expected_base_order_digest_blake3
                .as_ref()
                .is_some_and(|exp| exp != &b.base_order_digest_blake3)
        });
        if !entry.precondition_matched || batch_base_mismatch {
            insert_auto_risk(
                entry,
                "auto:base_digest_mismatch",
                ModLoadOrderDeltaRiskKind::BaseDigestMismatch,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_BASE_DRIFT",
                if batch_base_mismatch {
                    "批次基底加载顺序摘要与期望基线不匹配，存在前置状态漂移"
                } else {
                    "条目前置条件摘要校验失败，当前活动加载顺序已偏离补丁基线"
                },
            );
        }

        // 1b. 非法 Mod 标识或孤立批次锚点
        if !is_valid_mod_id(&entry.mod_id) {
            insert_auto_risk(
                entry,
                "auto:invalid_mod_id",
                ModLoadOrderDeltaRiskKind::DuplicateOrOrphanAnchor,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_INVALID_MOD_ID",
                "目标 Mod ID 不符合规范（需 2..=64 位小写字母、数字或 ._-）",
            );
        }
        if batch.is_none() {
            insert_auto_risk(
                entry,
                "auto:orphan_batch_anchor",
                ModLoadOrderDeltaRiskKind::DuplicateOrOrphanAnchor,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_ORPHAN_BATCH",
                "条目引用的补丁批次不存在，属于孤立补丁锚点",
            );
        }

        // 1c. 核心/受保护 Mod 降权、重排、禁用或移除
        let is_core =
            entry.core_protected || entry.pin_policy == ModLoadOrderPinPolicy::CoreBaseLocked;
        let demoted = match (entry.previous_priority_slot, entry.next_priority_slot) {
            (Some(prev), Some(next)) => next > prev,
            _ => false,
        };
        let moved = match (entry.previous_priority_slot, entry.next_priority_slot) {
            (Some(prev), Some(next)) => next != prev,
            _ => false,
        };
        let disabled_or_removed = matches!(
            entry.op_kind,
            ModLoadOrderDeltaOpKind::Disable | ModLoadOrderDeltaOpKind::Remove
        ) || (entry.previous_enabled && !entry.next_enabled);

        if is_core
            && (disabled_or_removed || demoted || entry.op_kind == ModLoadOrderDeltaOpKind::Reorder)
        {
            insert_auto_risk(
                entry,
                "auto:core_mod_protection",
                ModLoadOrderDeltaRiskKind::CoreModProtectionViolation,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_CORE_PROTECTED",
                "核心/受保护基底 Mod 被降权、重排、禁用或移除，已触发阻塞级保护闸门",
            );
        } else if entry.pin_policy == ModLoadOrderPinPolicy::PinnedOrder
            && (moved || entry.op_kind == ModLoadOrderDeltaOpKind::Reorder)
        {
            insert_auto_risk(
                entry,
                "auto:pinned_mod_moved",
                ModLoadOrderDeltaRiskKind::PinnedModMoved,
                ModLoadOrderDeltaRiskSeverity::Warning,
                "W_LOAD_ORDER_PINNED_MOVED",
                "已固定顺序的 Mod 发生位次移动，请确认不会破坏下游覆写预期",
            );
        }

        // 1d. 保留覆盖域校验
        if entry
            .override_domains
            .iter()
            .any(|d| is_reserved_or_invalid_domain(d))
        {
            insert_auto_risk(
                entry,
                "auto:reserved_override_domain",
                ModLoadOrderDeltaRiskKind::OverrideDomainConflict,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_RESERVED_DOMAIN",
                "覆盖域包含引擎保留前缀（engine/internal）或非法通配/路径穿越片段",
            );
        }

        // 1e. 缺失回滚计划
        let batch_has_rollback = batch.is_some_and(|b| b.rollback_plan_available);
        if !entry.rollback_supported || !batch_has_rollback {
            insert_auto_risk(
                entry,
                "auto:missing_rollback_plan",
                ModLoadOrderDeltaRiskKind::MissingRollbackPlan,
                ModLoadOrderDeltaRiskSeverity::Warning,
                "W_LOAD_ORDER_NO_ROLLBACK",
                "当前批次或条目未附带可用回滚计划，应用后将无法一键回滚",
            );
        }

        // 1f. 自依赖检测
        if entry.load_before.contains(&entry.mod_id) || entry.load_after.contains(&entry.mod_id) {
            insert_auto_risk(
                entry,
                "auto:circular_dependency",
                ModLoadOrderDeltaRiskKind::CircularDependency,
                ModLoadOrderDeltaRiskSeverity::Blocking,
                "E_LOAD_ORDER_SELF_CYCLE",
                "Mod 在 load_before / load_after 约束中声明了自身循环依赖",
            );
        }
    }

    // 2. 同批次跨条目冲突与依赖图检测
    for (batch_id, entry_ids) in &by_batch {
        let mut mod_to_entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut slot_to_entries: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut domain_to_entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut mod_next_slot: BTreeMap<String, u32> = BTreeMap::new();
        let mut batch_known_mods: BTreeSet<String> = batches
            .get(batch_id)
            .map(|b| b.known_baseline_mod_ids.clone())
            .unwrap_or_default();

        // 构建有向依赖图：u -> v 表示 u 必须在 v 之前加载
        let mut dep_graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for eid in entry_ids {
            if let Some(e) = entries.get(eid) {
                batch_known_mods.insert(e.mod_id.clone());
                mod_to_entries
                    .entry(e.mod_id.clone())
                    .or_default()
                    .push(eid.clone());
                if e.next_enabled
                    && e.op_kind != ModLoadOrderDeltaOpKind::Remove
                    && let Some(slot) = e.next_priority_slot
                {
                    slot_to_entries.entry(slot).or_default().push(eid.clone());
                    mod_next_slot.insert(e.mod_id.clone(), slot);
                }
                for dom in &e.override_domains {
                    domain_to_entries
                        .entry(dom.clone())
                        .or_default()
                        .push(eid.clone());
                }
                for target in &e.load_before {
                    dep_graph
                        .entry(e.mod_id.clone())
                        .or_default()
                        .insert(target.clone());
                }
                for prereq in &e.load_after {
                    dep_graph
                        .entry(prereq.clone())
                        .or_default()
                        .insert(e.mod_id.clone());
                }
            }
        }

        // 2a. 重复 Mod 锚点检测
        for (mod_id, eids) in &mod_to_entries {
            if eids.len() > 1 {
                for eid in eids {
                    if let Some(entry) = entries.get_mut(eid) {
                        insert_auto_risk(
                            entry,
                            "auto:duplicate_mod_anchor",
                            ModLoadOrderDeltaRiskKind::DuplicateOrOrphanAnchor,
                            ModLoadOrderDeltaRiskSeverity::Blocking,
                            "E_LOAD_ORDER_DUPLICATE_MOD",
                            &format!("同批次中存在重复的 Mod 补丁锚点: {mod_id}"),
                        );
                    }
                }
            }
        }

        // 2b. 孤立依赖锚点检测（仅当批次提供了已知基线集合时判定缺失锚点）
        let has_baseline_catalog = batches
            .get(batch_id)
            .is_some_and(|b| !b.known_baseline_mod_ids.is_empty());
        if has_baseline_catalog {
            for eid in entry_ids {
                let missing_targets: Vec<String> = entries
                    .get(eid)
                    .map(|e| {
                        e.load_before
                            .iter()
                            .chain(e.load_after.iter())
                            .filter(|t| !batch_known_mods.contains(*t))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                if !missing_targets.is_empty()
                    && let Some(entry) = entries.get_mut(eid)
                {
                    insert_auto_risk(
                        entry,
                        "auto:orphan_dependency_anchor",
                        ModLoadOrderDeltaRiskKind::DuplicateOrOrphanAnchor,
                        ModLoadOrderDeltaRiskSeverity::Blocking,
                        "E_LOAD_ORDER_ORPHAN_ANCHOR",
                        &format!("依赖锚点引用了不存在的 Mod: {}", missing_targets.join(", ")),
                    );
                }
            }
        }

        // 2c. 优先级槽位冲突检测
        for (slot, eids) in &slot_to_entries {
            if eids.len() > 1 {
                for eid in eids {
                    if let Some(entry) = entries.get_mut(eid) {
                        let severity =
                            if entry.override_policy == ModLoadOrderOverridePolicy::StrictFail {
                                ModLoadOrderDeltaRiskSeverity::Blocking
                            } else {
                                ModLoadOrderDeltaRiskSeverity::Warning
                            };
                        let code = if severity == ModLoadOrderDeltaRiskSeverity::Blocking {
                            "E_LOAD_ORDER_SLOT_CONFLICT"
                        } else {
                            "W_LOAD_ORDER_SLOT_CONFLICT"
                        };
                        insert_auto_risk(
                            entry,
                            "auto:priority_slot_conflict",
                            ModLoadOrderDeltaRiskKind::PrioritySlotConflict,
                            severity,
                            code,
                            &format!("目标优先级槽位 #{slot} 与同批次其他启用 Mod 发生冲突"),
                        );
                    }
                }
            }
        }

        // 2d. 覆盖域重叠冲突检测
        for (domain, eids) in &domain_to_entries {
            if eids.len() > 1 {
                for eid in eids {
                    if let Some(entry) = entries.get_mut(eid) {
                        let severity =
                            if entry.override_policy == ModLoadOrderOverridePolicy::StrictFail {
                                ModLoadOrderDeltaRiskSeverity::Blocking
                            } else {
                                ModLoadOrderDeltaRiskSeverity::Warning
                            };
                        let code = if severity == ModLoadOrderDeltaRiskSeverity::Blocking {
                            "E_LOAD_ORDER_DOMAIN_CONFLICT"
                        } else {
                            "W_LOAD_ORDER_DOMAIN_CONFLICT"
                        };
                        insert_auto_risk(
                            entry,
                            "auto:override_domain_conflict",
                            ModLoadOrderDeltaRiskKind::OverrideDomainConflict,
                            severity,
                            code,
                            &format!("资源覆盖域 `{domain}` 在同批次中存在多 Mod 竞争覆写"),
                        );
                    }
                }
            }
        }

        // 2e. 依赖顺序倒置检测（load_after 目标槽位 >= 当前槽位，或 load_before 目标槽位 <= 当前槽位）
        for eid in entry_ids {
            let mut inverted = Vec::new();
            if let Some(e) = entries.get(eid)
                && e.next_enabled
                && let Some(my_slot) = e.next_priority_slot
            {
                for prereq in &e.load_after {
                    if let Some(&prereq_slot) = mod_next_slot.get(prereq)
                        && prereq_slot >= my_slot
                    {
                        inverted.push(format!("after:{prereq}(#{prereq_slot}>=#{my_slot})"));
                    }
                }
                for succ in &e.load_before {
                    if let Some(&succ_slot) = mod_next_slot.get(succ)
                        && succ_slot <= my_slot
                    {
                        inverted.push(format!("before:{succ}(#{succ_slot}<=#{my_slot})"));
                    }
                }
            }
            if !inverted.is_empty()
                && let Some(entry) = entries.get_mut(eid)
            {
                insert_auto_risk(
                    entry,
                    "auto:dependency_order_inversion",
                    ModLoadOrderDeltaRiskKind::DependencyOrderInversion,
                    ModLoadOrderDeltaRiskSeverity::Warning,
                    "W_LOAD_ORDER_DEP_INVERSION",
                    &format!("目标槽位与依赖顺序约束倒置: {}", inverted.join("; ")),
                );
            }
        }

        // 2f. 有向依赖图循环依赖检测（Kahn 拓扑剥离，完全确定性）
        let cycle_nodes = detect_cycle_nodes(&dep_graph);
        if !cycle_nodes.is_empty() {
            for eid in entry_ids {
                if let Some(entry) = entries.get_mut(eid)
                    && cycle_nodes.contains(&entry.mod_id)
                {
                    insert_auto_risk(
                        entry,
                        "auto:circular_dependency",
                        ModLoadOrderDeltaRiskKind::CircularDependency,
                        ModLoadOrderDeltaRiskSeverity::Blocking,
                        "E_LOAD_ORDER_CIRCULAR_DEP",
                        &format!(
                            "检测到 Mod 加载顺序循环依赖环（涉及节点: {}）",
                            cycle_nodes.iter().cloned().collect::<Vec<_>>().join(" -> ")
                        ),
                    );
                }
            }
        }
    }
}

fn detect_cycle_nodes(graph: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for (u, neighbors) in graph {
        nodes.insert(u.clone());
        indegree.entry(u.clone()).or_insert(0);
        for v in neighbors {
            nodes.insert(v.clone());
            *indegree.entry(v.clone()).or_insert(0) += 1;
        }
    }

    let mut queue: BTreeSet<String> = indegree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(n, _)| n.clone())
        .collect();

    let mut visited = 0usize;
    while let Some(u) = queue.pop_first() {
        visited += 1;
        if let Some(neighbors) = graph.get(&u) {
            for v in neighbors {
                if let Some(deg) = indegree.get_mut(v) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.insert(v.clone());
                    }
                }
            }
        }
    }

    if visited == nodes.len() {
        return BTreeSet::new();
    }

    // 所有剩余入度 > 0 的节点均位于环上或被环阻断
    indegree
        .into_iter()
        .filter(|&(_, deg)| deg > 0)
        .map(|(n, _)| n)
        .collect()
}

fn insert_auto_risk(
    entry: &mut EntryRecord,
    risk_id: &str,
    kind: ModLoadOrderDeltaRiskKind,
    severity: ModLoadOrderDeltaRiskSeverity,
    code: &str,
    detail: &str,
) {
    entry
        .risk_flags
        .entry(risk_id.to_owned())
        .or_insert_with(|| ModLoadOrderDeltaRiskFlagView {
            risk_id: risk_id.to_owned(),
            kind,
            severity,
            code: code.to_owned(),
            detail: detail.to_owned(),
            resolved: false,
            auto_detected: true,
        });
}

fn format_rank_change_summary(
    op_kind: ModLoadOrderDeltaOpKind,
    prev_slot: Option<u32>,
    next_slot: Option<u32>,
    prev_enabled: bool,
    next_enabled: bool,
) -> String {
    let slot_part = match (prev_slot, next_slot) {
        (None, Some(n)) => format!("none->#{n}"),
        (Some(p), None) => format!("#{p}->removed"),
        (Some(p), Some(n)) if p == n => format!("#{p}(unchanged)"),
        (Some(p), Some(n)) => {
            let delta = i64::from(n) - i64::from(p);
            if delta > 0 {
                format!("#{p}->#{n}(+{delta})")
            } else {
                format!("#{p}->#{n}({delta})")
            }
        }
        (None, None) => "none".to_owned(),
    };
    let enable_part = match (prev_enabled, next_enabled) {
        (true, false) => ",enabled->disabled",
        (false, true) => ",disabled->enabled",
        _ => "",
    };
    format!("{}:{slot_part}{enable_part}", op_kind.as_str())
}

fn count_unresolved_by_severity<'a>(
    flags: impl Iterator<Item = &'a ModLoadOrderDeltaRiskFlagView>,
    severity: ModLoadOrderDeltaRiskSeverity,
) -> usize {
    flags
        .filter(|f| !f.resolved && f.severity == severity)
        .count()
}

// ---------------------------------------------------------------------------
// 聚合、筛选、排序与摘要哈希
// ---------------------------------------------------------------------------

fn build_batch_summary_view(
    batch: &BatchRecord,
    all_items: &[ModLoadOrderDeltaPatchItemView],
) -> ModLoadOrderDeltaBatchSummaryView {
    let mut total_entries = 0usize;
    let mut insert_count = 0usize;
    let mut remove_count = 0usize;
    let mut reorder_count = 0usize;
    let mut pin_count = 0usize;
    let mut disable_count = 0usize;
    let mut conflict_override_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut deferred_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut unresolved_blocking_count = 0usize;
    let mut unresolved_warning_count = 0usize;
    let mut affected_mods = BTreeSet::new();

    for item in all_items.iter().filter(|i| i.batch_id == batch.batch_id) {
        total_entries += 1;
        affected_mods.insert(item.mod_id.clone());
        match item.op_kind {
            ModLoadOrderDeltaOpKind::Insert => insert_count += 1,
            ModLoadOrderDeltaOpKind::Remove => remove_count += 1,
            ModLoadOrderDeltaOpKind::Reorder => reorder_count += 1,
            ModLoadOrderDeltaOpKind::Pin => pin_count += 1,
            ModLoadOrderDeltaOpKind::Disable => disable_count += 1,
            ModLoadOrderDeltaOpKind::ConflictOverride => conflict_override_count += 1,
        }
        match item.review_status {
            ModLoadOrderDeltaReviewStatus::Pending => pending_count += 1,
            ModLoadOrderDeltaReviewStatus::Approved => approved_count += 1,
            ModLoadOrderDeltaReviewStatus::Rejected => rejected_count += 1,
            ModLoadOrderDeltaReviewStatus::Deferred => deferred_count += 1,
            ModLoadOrderDeltaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        unresolved_blocking_count += item.unresolved_blocking_count;
        unresolved_warning_count += item.unresolved_warning_count;
    }

    let base_digest_matched = batch
        .expected_base_order_digest_blake3
        .as_ref()
        .is_none_or(|exp| exp == &batch.base_order_digest_blake3);

    let verdict = if unresolved_blocking_count > 0 || !base_digest_matched {
        ModLoadOrderDeltaReviewVerdict::Blocked
    } else if unresolved_warning_count > 0 {
        ModLoadOrderDeltaReviewVerdict::ReadyWithWarnings
    } else {
        ModLoadOrderDeltaReviewVerdict::Ready
    };

    let mut view = ModLoadOrderDeltaBatchSummaryView {
        batch_id: batch.batch_id.clone(),
        logical_patch_version: batch.logical_patch_version,
        snapshot_seq: batch.snapshot_seq,
        base_order_digest_blake3: batch.base_order_digest_blake3.clone(),
        expected_base_order_digest_blake3: batch.expected_base_order_digest_blake3.clone(),
        base_digest_matched,
        target_order_digest_blake3: batch.target_order_digest_blake3.clone(),
        patch_digest_blake3: batch.patch_digest_blake3.clone(),
        rollback_plan_available: batch.rollback_plan_available,
        rollback_digest_blake3: batch.rollback_digest_blake3.clone(),
        applied_to_active: batch.applied_to_active,
        total_entries,
        insert_count,
        remove_count,
        reorder_count,
        pin_count,
        disable_count,
        conflict_override_count,
        pending_count,
        approved_count,
        rejected_count,
        deferred_count,
        rolled_back_count,
        unresolved_blocking_count,
        unresolved_warning_count,
        affected_mod_ids: affected_mods.into_iter().collect(),
        tags: batch.tags.iter().cloned().collect(),
        notes: batch.notes.clone(),
        verdict,
        batch_digest_blake3: String::new(),
    };
    view.batch_digest_blake3 = compute_batch_digest(&view);
    view
}

fn build_diff_summary_view(
    all_items: &[ModLoadOrderDeltaPatchItemView],
    batches: &BTreeMap<String, BatchRecord>,
) -> ModLoadOrderDeltaDiffSummaryView {
    let mut insert_count = 0usize;
    let mut remove_count = 0usize;
    let mut reorder_count = 0usize;
    let mut pin_count = 0usize;
    let mut disable_count = 0usize;
    let mut conflict_override_count = 0usize;
    let mut slot_moved_count = 0usize;
    let mut net_slot_shift = 0i64;
    let mut total_dependency_links = 0usize;
    let mut unique_domains = BTreeSet::new();
    let mut core_protected_touched_count = 0usize;
    let mut rollback_ready_count = 0usize;

    for item in all_items {
        match item.op_kind {
            ModLoadOrderDeltaOpKind::Insert => insert_count += 1,
            ModLoadOrderDeltaOpKind::Remove => remove_count += 1,
            ModLoadOrderDeltaOpKind::Reorder => reorder_count += 1,
            ModLoadOrderDeltaOpKind::Pin => pin_count += 1,
            ModLoadOrderDeltaOpKind::Disable => disable_count += 1,
            ModLoadOrderDeltaOpKind::ConflictOverride => conflict_override_count += 1,
        }
        if item.slot_delta != 0 {
            slot_moved_count += 1;
            net_slot_shift = net_slot_shift.saturating_add(item.slot_delta);
        }
        total_dependency_links =
            total_dependency_links.saturating_add(item.dependency_impact_count);
        for d in &item.override_domains {
            unique_domains.insert(d.clone());
        }
        if item.core_protected || item.pin_policy == ModLoadOrderPinPolicy::CoreBaseLocked {
            core_protected_touched_count += 1;
        }
        let batch_ready = batches
            .get(&item.batch_id)
            .is_some_and(|b| b.rollback_plan_available);
        if item.applied_to_active && item.rollback_supported && batch_ready {
            rollback_ready_count += 1;
        }
    }

    let mut diff = ModLoadOrderDeltaDiffSummaryView {
        insert_count,
        remove_count,
        reorder_count,
        pin_count,
        disable_count,
        conflict_override_count,
        slot_moved_count,
        net_slot_shift,
        total_dependency_links,
        override_domain_count: unique_domains.len(),
        core_protected_touched_count,
        rollback_ready_count,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
    diff
}

fn build_global_summary(
    batches: &BTreeMap<String, BatchRecord>,
    all_items: &[ModLoadOrderDeltaPatchItemView],
    matching_entries: usize,
) -> ModLoadOrderDeltaPatchSummary {
    let mut verdict_ready_count = 0usize;
    let mut verdict_warning_count = 0usize;
    let mut verdict_blocked_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut deferred_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut unresolved_blocking_total = 0usize;
    let mut unresolved_warning_total = 0usize;
    let mut unresolved_info_total = 0usize;
    let mut annotation_total = 0usize;

    for item in all_items {
        match item.verdict {
            ModLoadOrderDeltaReviewVerdict::Ready => verdict_ready_count += 1,
            ModLoadOrderDeltaReviewVerdict::ReadyWithWarnings => verdict_warning_count += 1,
            ModLoadOrderDeltaReviewVerdict::Blocked => verdict_blocked_count += 1,
        }
        match item.review_status {
            ModLoadOrderDeltaReviewStatus::Pending => pending_count += 1,
            ModLoadOrderDeltaReviewStatus::Approved => approved_count += 1,
            ModLoadOrderDeltaReviewStatus::Rejected => rejected_count += 1,
            ModLoadOrderDeltaReviewStatus::Deferred => deferred_count += 1,
            ModLoadOrderDeltaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        unresolved_blocking_total += item.unresolved_blocking_count;
        unresolved_warning_total += item.unresolved_warning_count;
        unresolved_info_total += item.unresolved_info_count;
        annotation_total += item.annotations.len();
    }

    let any_batch_base_mismatch = batches.values().any(|b| {
        b.expected_base_order_digest_blake3
            .as_ref()
            .is_some_and(|exp| exp != &b.base_order_digest_blake3)
    });

    let overall_verdict = if unresolved_blocking_total > 0 || any_batch_base_mismatch {
        ModLoadOrderDeltaReviewVerdict::Blocked
    } else if unresolved_warning_total > 0 {
        ModLoadOrderDeltaReviewVerdict::ReadyWithWarnings
    } else {
        ModLoadOrderDeltaReviewVerdict::Ready
    };

    ModLoadOrderDeltaPatchSummary {
        total_batches: batches.len(),
        total_entries: all_items.len(),
        matching_entries,
        overall_verdict,
        verdict_ready_count,
        verdict_warning_count,
        verdict_blocked_count,
        pending_count,
        approved_count,
        rejected_count,
        deferred_count,
        rolled_back_count,
        unresolved_blocking_total,
        unresolved_warning_total,
        unresolved_info_total,
        annotation_total,
    }
}

fn matches_filter(item: &ModLoadOrderDeltaPatchItemView, filter: &ModLoadOrderDeltaFilter) -> bool {
    if let Some(ref b) = filter.batch_id
        && &item.batch_id != b
    {
        return false;
    }
    if let Some(ref m) = filter.mod_id
        && &item.mod_id != m
    {
        return false;
    }
    if let Some(op) = filter.op_kind
        && item.op_kind != op
    {
        return false;
    }
    if let Some(pin) = filter.pin_policy
        && item.pin_policy != pin
    {
        return false;
    }
    if let Some(st) = filter.review_status
        && item.review_status != st
    {
        return false;
    }
    if let Some(min_sev) = filter.min_risk_severity {
        let max_unresolved = item
            .risk_flags
            .iter()
            .filter(|r| !r.resolved)
            .map(|r| r.severity.rank())
            .max()
            .unwrap_or(0);
        if max_unresolved < min_sev.rank() {
            return false;
        }
    }
    if filter.conflicts_only
        && item.unresolved_blocking_count == 0
        && item.unresolved_warning_count == 0
    {
        return false;
    }
    if filter.rollback_capable_only && !item.rollback_allowed {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let in_basic = item.entry_id.to_ascii_lowercase().contains(&needle)
            || item.batch_id.to_ascii_lowercase().contains(&needle)
            || item.mod_id.to_ascii_lowercase().contains(&needle)
            || item
                .rank_change_summary
                .to_ascii_lowercase()
                .contains(&needle);
        let in_domains = item
            .override_domains
            .iter()
            .any(|d| d.to_ascii_lowercase().contains(&needle));
        let in_risks = item.risk_flags.iter().any(|r| {
            r.code.to_ascii_lowercase().contains(&needle)
                || r.detail.to_ascii_lowercase().contains(&needle)
        });
        let in_annotations = item.annotations.iter().any(|a| {
            a.author.to_ascii_lowercase().contains(&needle)
                || a.body.to_ascii_lowercase().contains(&needle)
        });
        if !(in_basic || in_domains || in_risks || in_annotations) {
            return false;
        }
    }
    true
}

fn compare_items(
    a: &ModLoadOrderDeltaPatchItemView,
    b: &ModLoadOrderDeltaPatchItemView,
    order: ModLoadOrderDeltaSortOrder,
) -> Ordering {
    match order {
        ModLoadOrderDeltaSortOrder::RiskDescThenSlotDeltaDescThenIdAsc => b
            .unresolved_blocking_count
            .cmp(&a.unresolved_blocking_count)
            .then_with(|| b.unresolved_warning_count.cmp(&a.unresolved_warning_count))
            .then_with(|| {
                b.slot_delta
                    .unsigned_abs()
                    .cmp(&a.slot_delta.unsigned_abs())
            })
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModLoadOrderDeltaSortOrder::IdAsc => a.entry_id.cmp(&b.entry_id),
        ModLoadOrderDeltaSortOrder::ModIdAscThenIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModLoadOrderDeltaSortOrder::SlotDeltaAbsDescThenIdAsc => b
            .slot_delta
            .unsigned_abs()
            .cmp(&a.slot_delta.unsigned_abs())
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModLoadOrderDeltaSortOrder::NextPrioritySlotAscThenIdAsc => a
            .next_priority_slot
            .unwrap_or(u32::MAX)
            .cmp(&b.next_priority_slot.unwrap_or(u32::MAX))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModLoadOrderDeltaSortOrder::BatchSeqAscThenIdAsc => a
            .batch_snapshot_seq
            .cmp(&b.batch_snapshot_seq)
            .then_with(|| a.batch_id.cmp(&b.batch_id))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
    }
}

fn compute_item_digest(item: &ModLoadOrderDeltaPatchItemView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_ITEM_DIGEST_DOMAIN);
    hash_str(&mut h, &item.entry_id);
    hash_str(&mut h, &item.batch_id);
    h.write_u64(item.batch_snapshot_seq);
    hash_str(&mut h, &item.mod_id);
    hash_str(&mut h, item.op_kind.as_str());
    hash_str(&mut h, item.pin_policy.as_str());
    hash_str(&mut h, item.override_policy.as_str());
    hash_opt_u32(&mut h, item.previous_priority_slot);
    hash_opt_u32(&mut h, item.next_priority_slot);
    h.write_i64(item.slot_delta);
    hash_str(&mut h, &item.rank_change_summary);
    h.write_bool(item.previous_enabled);
    h.write_bool(item.next_enabled);
    h.write_bool(item.core_protected);
    hash_str_slice(&mut h, &item.load_before);
    hash_str_slice(&mut h, &item.load_after);
    hash_str_slice(&mut h, &item.override_domains);
    h.write_u64(item.dependency_impact_count as u64);
    h.write_bool(item.precondition_matched);
    h.write_bool(item.rollback_supported);
    h.write_bool(item.applied_to_active);
    hash_str(&mut h, item.review_status.as_str());
    hash_str(&mut h, item.verdict.as_str());
    h.write_bool(item.approve_allowed);
    h.write_bool(item.rollback_allowed);
    h.write_u64(item.unresolved_blocking_count as u64);
    h.write_u64(item.unresolved_warning_count as u64);
    h.write_u64(item.unresolved_info_count as u64);
    h.write_u64(item.risk_flags.len() as u64);
    for r in &item.risk_flags {
        hash_str(&mut h, &r.risk_id);
        hash_str(&mut h, r.kind.as_str());
        hash_str(&mut h, r.severity.as_str());
        hash_str(&mut h, &r.code);
        hash_str(&mut h, &r.detail);
        h.write_bool(r.resolved);
        h.write_bool(r.auto_detected);
    }
    h.write_u64(item.annotations.len() as u64);
    for a in &item.annotations {
        hash_str(&mut h, &a.annotation_id);
        hash_str(&mut h, &a.author);
        h.write_u64(a.logical_tick);
        hash_str(&mut h, &a.body);
        hash_opt_str(&mut h, a.linked_risk_code.as_deref());
    }
    hash_to_hex(&h.finalize())
}

fn compute_batch_digest(batch: &ModLoadOrderDeltaBatchSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_BATCH_DIGEST_DOMAIN);
    hash_str(&mut h, &batch.batch_id);
    h.write_u64(batch.logical_patch_version);
    h.write_u64(batch.snapshot_seq);
    hash_str(&mut h, &batch.base_order_digest_blake3);
    hash_opt_str(&mut h, batch.expected_base_order_digest_blake3.as_deref());
    h.write_bool(batch.base_digest_matched);
    hash_str(&mut h, &batch.target_order_digest_blake3);
    hash_str(&mut h, &batch.patch_digest_blake3);
    h.write_bool(batch.rollback_plan_available);
    hash_opt_str(&mut h, batch.rollback_digest_blake3.as_deref());
    h.write_bool(batch.applied_to_active);
    h.write_u64(batch.total_entries as u64);
    h.write_u64(batch.insert_count as u64);
    h.write_u64(batch.remove_count as u64);
    h.write_u64(batch.reorder_count as u64);
    h.write_u64(batch.pin_count as u64);
    h.write_u64(batch.disable_count as u64);
    h.write_u64(batch.conflict_override_count as u64);
    h.write_u64(batch.pending_count as u64);
    h.write_u64(batch.approved_count as u64);
    h.write_u64(batch.rejected_count as u64);
    h.write_u64(batch.deferred_count as u64);
    h.write_u64(batch.rolled_back_count as u64);
    h.write_u64(batch.unresolved_blocking_count as u64);
    h.write_u64(batch.unresolved_warning_count as u64);
    hash_str_slice(&mut h, &batch.affected_mod_ids);
    hash_str_slice(&mut h, &batch.tags);
    hash_str(&mut h, &batch.notes);
    hash_str(&mut h, batch.verdict.as_str());
    hash_to_hex(&h.finalize())
}

fn compute_diff_digest(diff: &ModLoadOrderDeltaDiffSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_DIFF_DIGEST_DOMAIN);
    h.write_u64(diff.insert_count as u64);
    h.write_u64(diff.remove_count as u64);
    h.write_u64(diff.reorder_count as u64);
    h.write_u64(diff.pin_count as u64);
    h.write_u64(diff.disable_count as u64);
    h.write_u64(diff.conflict_override_count as u64);
    h.write_u64(diff.slot_moved_count as u64);
    h.write_i64(diff.net_slot_shift);
    h.write_u64(diff.total_dependency_links as u64);
    h.write_u64(diff.override_domain_count as u64);
    h.write_u64(diff.core_protected_touched_count as u64);
    h.write_u64(diff.rollback_ready_count as u64);
    hash_to_hex(&h.finalize())
}

fn compute_view_digest(view: &ModLoadOrderDeltaPatchView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_LOAD_ORDER_DELTA_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    hash_str(&mut h, &view.state_digest_blake3);
    hash_filter(&mut h, &view.filter);
    hash_str(&mut h, view.sort_order.as_str());
    h.write_u64(view.pagination.page_index as u64);
    h.write_u64(view.pagination.page_size as u64);
    h.write_u64(view.pagination.total_matching_items as u64);
    h.write_u64(view.pagination.total_pages as u64);
    h.write_bool(view.pagination.has_prev_page);
    h.write_bool(view.pagination.has_next_page);
    h.write_u64(view.summary.total_batches as u64);
    h.write_u64(view.summary.total_entries as u64);
    h.write_u64(view.summary.matching_entries as u64);
    hash_str(&mut h, view.summary.overall_verdict.as_str());
    h.write_u64(view.summary.verdict_ready_count as u64);
    h.write_u64(view.summary.verdict_warning_count as u64);
    h.write_u64(view.summary.verdict_blocked_count as u64);
    h.write_u64(view.summary.pending_count as u64);
    h.write_u64(view.summary.approved_count as u64);
    h.write_u64(view.summary.rejected_count as u64);
    h.write_u64(view.summary.deferred_count as u64);
    h.write_u64(view.summary.rolled_back_count as u64);
    h.write_u64(view.summary.unresolved_blocking_total as u64);
    h.write_u64(view.summary.unresolved_warning_total as u64);
    h.write_u64(view.summary.unresolved_info_total as u64);
    h.write_u64(view.summary.annotation_total as u64);
    hash_str(&mut h, &view.diff_summary.diff_digest_blake3);
    h.write_u64(view.batches.len() as u64);
    for b in &view.batches {
        hash_str(&mut h, &b.batch_digest_blake3);
    }
    h.write_u64(view.items.len() as u64);
    for i in &view.items {
        hash_str(&mut h, &i.item_digest_blake3);
    }
    hash_opt_str(&mut h, view.selected_entry_id.as_deref());
    hash_opt_str(
        &mut h,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );
    hash_decision_state(&mut h, &view.decision_state);
    hash_batch_decision_state(&mut h, &view.batch_decision_state);
    hash_to_hex(&h.finalize())
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.write_u64(s.len() as u64);
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.write_bool(true);
            hash_str(h, v);
        }
        None => h.write_bool(false),
    }
}

fn hash_opt_u32(h: &mut Blake3Hasher, v: Option<u32>) {
    match v {
        Some(n) => {
            h.write_bool(true);
            h.write_u32(n);
        }
        None => h.write_bool(false),
    }
}

fn hash_str_slice(h: &mut Blake3Hasher, list: &[String]) {
    h.write_u64(list.len() as u64);
    for s in list {
        hash_str(h, s);
    }
}

fn hash_filter(h: &mut Blake3Hasher, f: &ModLoadOrderDeltaFilter) {
    hash_opt_str(h, f.batch_id.as_deref());
    hash_opt_str(h, f.mod_id.as_deref());
    hash_opt_str(h, f.op_kind.map(ModLoadOrderDeltaOpKind::as_str));
    hash_opt_str(h, f.pin_policy.map(ModLoadOrderPinPolicy::as_str));
    hash_opt_str(
        h,
        f.review_status.map(ModLoadOrderDeltaReviewStatus::as_str),
    );
    hash_opt_str(
        h,
        f.min_risk_severity
            .map(ModLoadOrderDeltaRiskSeverity::as_str),
    );
    h.write_bool(f.conflicts_only);
    h.write_bool(f.rollback_capable_only);
    hash_str(h, &f.keyword);
}

fn hash_decision_state(h: &mut Blake3Hasher, d: &ModLoadOrderDeltaDecisionStateView) {
    hash_str(h, d.phase.as_str());
    hash_opt_str(h, d.entry_id.as_deref());
    hash_opt_str(h, d.target.map(ModLoadOrderDeltaDecisionTarget::as_str));
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    hash_opt_str(h, d.last_completed_entry_id.as_deref());
    hash_opt_str(
        h,
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
    );
}

fn hash_batch_decision_state(h: &mut Blake3Hasher, d: &ModLoadOrderDeltaBatchDecisionStateView) {
    hash_str(h, d.phase.as_str());
    hash_str_slice(h, &d.entry_ids);
    hash_opt_str(h, d.target.map(ModLoadOrderDeltaDecisionTarget::as_str));
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    h.write_u64(d.last_completed_count as u64);
    hash_opt_str(
        h,
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
    );
}

// ---------------------------------------------------------------------------
// 规范 JSON 编码器
// ---------------------------------------------------------------------------

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_opt_str(v: Option<&str>, out: &mut String) {
    match v {
        Some(s) => write_json_str(s, out),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u32(v: Option<u32>, out: &mut String) {
    match v {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_slice(list: &[String], out: &mut String) {
    out.push('[');
    for (idx, s) in list.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(s, out);
    }
    out.push(']');
}

fn write_filter_json(f: &ModLoadOrderDeltaFilter, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",\"mod_id\":");
    write_json_opt_str(f.mod_id.as_deref(), out);
    out.push_str(",\"op_kind\":");
    write_json_opt_str(f.op_kind.map(ModLoadOrderDeltaOpKind::as_str), out);
    out.push_str(",\"pin_policy\":");
    write_json_opt_str(f.pin_policy.map(ModLoadOrderPinPolicy::as_str), out);
    out.push_str(",\"review_status\":");
    write_json_opt_str(
        f.review_status.map(ModLoadOrderDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",\"min_risk_severity\":");
    write_json_opt_str(
        f.min_risk_severity
            .map(ModLoadOrderDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",\"conflicts_only\":{},\"rollback_capable_only\":{},\"keyword\":",
        f.conflicts_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push('}');
}

fn write_pagination_json(p: &ModLoadOrderDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "{{\"page_index\":{},\"page_size\":{},\"total_matching_items\":{},\"total_pages\":{},\"has_prev_page\":{},\"has_next_page\":{}}}",
        p.page_index,
        p.page_size,
        p.total_matching_items,
        p.total_pages,
        p.has_prev_page,
        p.has_next_page
    );
}

fn write_summary_json(s: &ModLoadOrderDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "{{\"total_batches\":{},\"total_entries\":{},\"matching_entries\":{},\"overall_verdict\":",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",\"verdict_ready_count\":{},\"verdict_warning_count\":{},\"verdict_blocked_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"unresolved_blocking_total\":{},\"unresolved_warning_total\":{},\"unresolved_info_total\":{},\"annotation_total\":{}}}",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_json(d: &ModLoadOrderDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"insert_count\":{},\"remove_count\":{},\"reorder_count\":{},\"pin_count\":{},\"disable_count\":{},\"conflict_override_count\":{},\"slot_moved_count\":{},\"net_slot_shift\":{},\"total_dependency_links\":{},\"override_domain_count\":{},\"core_protected_touched_count\":{},\"rollback_ready_count\":{},\"diff_digest_blake3\":",
        d.insert_count,
        d.remove_count,
        d.reorder_count,
        d.pin_count,
        d.disable_count,
        d.conflict_override_count,
        d.slot_moved_count,
        d.net_slot_shift,
        d.total_dependency_links,
        d.override_domain_count,
        d.core_protected_touched_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push('}');
}

fn write_batch_json(b: &ModLoadOrderDeltaBatchSummaryView, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_str(&b.batch_id, out);
    let _ = write!(
        out,
        ",\"logical_patch_version\":{},\"snapshot_seq\":{},\"base_order_digest_blake3\":",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_order_digest_blake3, out);
    out.push_str(",\"expected_base_order_digest_blake3\":");
    write_json_opt_str(b.expected_base_order_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"base_digest_matched\":{},\"target_order_digest_blake3\":",
        b.base_digest_matched
    );
    write_json_str(&b.target_order_digest_blake3, out);
    out.push_str(",\"patch_digest_blake3\":");
    write_json_str(&b.patch_digest_blake3, out);
    let _ = write!(
        out,
        ",\"rollback_plan_available\":{},\"rollback_digest_blake3\":",
        b.rollback_plan_available
    );
    write_json_opt_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"applied_to_active\":{},\"total_entries\":{},\"insert_count\":{},\"remove_count\":{},\"reorder_count\":{},\"pin_count\":{},\"disable_count\":{},\"conflict_override_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"affected_mod_ids\":",
        b.applied_to_active,
        b.total_entries,
        b.insert_count,
        b.remove_count,
        b.reorder_count,
        b.pin_count,
        b.disable_count,
        b.conflict_override_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.deferred_count,
        b.rolled_back_count,
        b.unresolved_blocking_count,
        b.unresolved_warning_count
    );
    write_json_str_slice(&b.affected_mod_ids, out);
    out.push_str(",\"tags\":");
    write_json_str_slice(&b.tags, out);
    out.push_str(",\"notes\":");
    write_json_str(&b.notes, out);
    out.push_str(",\"verdict\":");
    write_json_str(b.verdict.as_str(), out);
    out.push_str(",\"batch_digest_blake3\":");
    write_json_str(&b.batch_digest_blake3, out);
    out.push('}');
}

fn write_risk_flag_json(r: &ModLoadOrderDeltaRiskFlagView, out: &mut String) {
    out.push_str("{\"risk_id\":");
    write_json_str(&r.risk_id, out);
    out.push_str(",\"kind\":");
    write_json_str(r.kind.as_str(), out);
    out.push_str(",\"severity\":");
    write_json_str(r.severity.as_str(), out);
    out.push_str(",\"code\":");
    write_json_str(&r.code, out);
    out.push_str(",\"detail\":");
    write_json_str(&r.detail, out);
    let _ = write!(
        out,
        ",\"resolved\":{},\"auto_detected\":{}}}",
        r.resolved, r.auto_detected
    );
}

fn write_annotation_json(a: &ModLoadOrderDeltaAnnotationView, out: &mut String) {
    out.push_str("{\"annotation_id\":");
    write_json_str(&a.annotation_id, out);
    out.push_str(",\"author\":");
    write_json_str(&a.author, out);
    let _ = write!(out, ",\"logical_tick\":{},\"body\":", a.logical_tick);
    write_json_str(&a.body, out);
    out.push_str(",\"linked_risk_code\":");
    write_json_opt_str(a.linked_risk_code.as_deref(), out);
    out.push('}');
}

fn write_item_json(item: &ModLoadOrderDeltaPatchItemView, out: &mut String) {
    out.push_str("{\"entry_id\":");
    write_json_str(&item.entry_id, out);
    out.push_str(",\"batch_id\":");
    write_json_str(&item.batch_id, out);
    let _ = write!(
        out,
        ",\"batch_snapshot_seq\":{},\"mod_id\":",
        item.batch_snapshot_seq
    );
    write_json_str(&item.mod_id, out);
    out.push_str(",\"op_kind\":");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",\"pin_policy\":");
    write_json_str(item.pin_policy.as_str(), out);
    out.push_str(",\"override_policy\":");
    write_json_str(item.override_policy.as_str(), out);
    out.push_str(",\"previous_priority_slot\":");
    write_json_opt_u32(item.previous_priority_slot, out);
    out.push_str(",\"next_priority_slot\":");
    write_json_opt_u32(item.next_priority_slot, out);
    let _ = write!(
        out,
        ",\"slot_delta\":{},\"rank_change_summary\":",
        item.slot_delta
    );
    write_json_str(&item.rank_change_summary, out);
    let _ = write!(
        out,
        ",\"previous_enabled\":{},\"next_enabled\":{},\"core_protected\":{},\"load_before\":",
        item.previous_enabled, item.next_enabled, item.core_protected
    );
    write_json_str_slice(&item.load_before, out);
    out.push_str(",\"load_after\":");
    write_json_str_slice(&item.load_after, out);
    out.push_str(",\"override_domains\":");
    write_json_str_slice(&item.override_domains, out);
    let _ = write!(
        out,
        ",\"dependency_impact_count\":{},\"precondition_matched\":{},\"rollback_supported\":{},\"applied_to_active\":{},\"review_status\":",
        item.dependency_impact_count,
        item.precondition_matched,
        item.rollback_supported,
        item.applied_to_active
    );
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",\"verdict\":");
    write_json_str(item.verdict.as_str(), out);
    let _ = write!(
        out,
        ",\"approve_allowed\":{},\"rollback_allowed\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"unresolved_info_count\":{},\"risk_flags\":[",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count
    );
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_flag_json(r, out);
    }
    out.push_str("],\"annotations\":[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_json(a, out);
    }
    out.push_str("],\"item_digest_blake3\":");
    write_json_str(&item.item_digest_blake3, out);
    out.push('}');
}

fn write_decision_state_json(d: &ModLoadOrderDeltaDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_id\":");
    write_json_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",\"target\":");
    write_json_opt_str(d.target.map(ModLoadOrderDeltaDecisionTarget::as_str), out);
    out.push_str(",\"reason\":");
    write_json_opt_str(d.reason.as_deref(), out);
    out.push_str(",\"confirmation_token\":");
    write_json_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",\"last_completed_entry_id\":");
    write_json_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",\"last_completed_target\":");
    write_json_opt_str(
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_batch_decision_state_json(d: &ModLoadOrderDeltaBatchDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_ids\":");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",\"target\":");
    write_json_opt_str(d.target.map(ModLoadOrderDeltaDecisionTarget::as_str), out);
    out.push_str(",\"reason\":");
    write_json_opt_str(d.reason.as_deref(), out);
    out.push_str(",\"confirmation_token\":");
    write_json_opt_str(d.confirmation_token.as_deref(), out);
    let _ = write!(
        out,
        ",\"last_completed_count\":{},\"last_completed_target\":",
        d.last_completed_count
    );
    write_json_opt_str(
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_view_json(view: &ModLoadOrderDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"state_digest_blake3\":",
        view.schema_version, view.view_revision
    );
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\"filter\":");
    write_filter_json(&view.filter, out);
    out.push_str(",\"sort_order\":");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\"pagination\":");
    write_pagination_json(&view.pagination, out);
    out.push_str(",\"summary\":");
    write_summary_json(&view.summary, out);
    out.push_str(",\"diff_summary\":");
    write_diff_summary_json(&view.diff_summary, out);
    out.push_str(",\"batches\":[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_json(b, out);
    }
    out.push_str("],\"items\":[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_json(item, out);
    }
    out.push_str("],\"selected_entry_id\":");
    write_json_opt_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\"selected_detail\":");
    match &view.selected_detail {
        Some(detail) => write_item_json(detail, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"decision_state\":");
    write_decision_state_json(&view.decision_state, out);
    out.push_str(",\"batch_decision_state\":");
    write_batch_decision_state_json(&view.batch_decision_state, out);
    out.push_str(",\"view_digest_blake3\":");
    write_json_str(&view.view_digest_blake3, out);
    out.push('}');
}

// ---------------------------------------------------------------------------
// 规范 RON 编码器
// ---------------------------------------------------------------------------

fn write_ron_opt_str(v: Option<&str>, out: &mut String) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            write_json_str(s, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_opt_u32(v: Option<u32>, out: &mut String) {
    match v {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_filter_ron(f: &ModLoadOrderDeltaFilter, out: &mut String) {
    out.push_str("(batch_id:");
    write_ron_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",mod_id:");
    write_ron_opt_str(f.mod_id.as_deref(), out);
    out.push_str(",op_kind:");
    write_ron_opt_str(f.op_kind.map(ModLoadOrderDeltaOpKind::as_str), out);
    out.push_str(",pin_policy:");
    write_ron_opt_str(f.pin_policy.map(ModLoadOrderPinPolicy::as_str), out);
    out.push_str(",review_status:");
    write_ron_opt_str(
        f.review_status.map(ModLoadOrderDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",min_risk_severity:");
    write_ron_opt_str(
        f.min_risk_severity
            .map(ModLoadOrderDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",conflicts_only:{},rollback_capable_only:{},keyword:",
        f.conflicts_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push(')');
}

fn write_pagination_ron(p: &ModLoadOrderDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "(page_index:{},page_size:{},total_matching_items:{},total_pages:{},has_prev_page:{},has_next_page:{})",
        p.page_index,
        p.page_size,
        p.total_matching_items,
        p.total_pages,
        p.has_prev_page,
        p.has_next_page
    );
}

fn write_summary_ron(s: &ModLoadOrderDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "(total_batches:{},total_entries:{},matching_entries:{},overall_verdict:",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",verdict_ready_count:{},verdict_warning_count:{},verdict_blocked_count:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},unresolved_blocking_total:{},unresolved_warning_total:{},unresolved_info_total:{},annotation_total:{})",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_ron(d: &ModLoadOrderDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "(insert_count:{},remove_count:{},reorder_count:{},pin_count:{},disable_count:{},conflict_override_count:{},slot_moved_count:{},net_slot_shift:{},total_dependency_links:{},override_domain_count:{},core_protected_touched_count:{},rollback_ready_count:{},diff_digest_blake3:",
        d.insert_count,
        d.remove_count,
        d.reorder_count,
        d.pin_count,
        d.disable_count,
        d.conflict_override_count,
        d.slot_moved_count,
        d.net_slot_shift,
        d.total_dependency_links,
        d.override_domain_count,
        d.core_protected_touched_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push(')');
}

fn write_batch_ron(b: &ModLoadOrderDeltaBatchSummaryView, out: &mut String) {
    out.push_str("(batch_id:");
    write_json_str(&b.batch_id, out);
    let _ = write!(
        out,
        ",logical_patch_version:{},snapshot_seq:{},base_order_digest_blake3:",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_order_digest_blake3, out);
    out.push_str(",expected_base_order_digest_blake3:");
    write_ron_opt_str(b.expected_base_order_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",base_digest_matched:{},target_order_digest_blake3:",
        b.base_digest_matched
    );
    write_json_str(&b.target_order_digest_blake3, out);
    out.push_str(",patch_digest_blake3:");
    write_json_str(&b.patch_digest_blake3, out);
    let _ = write!(
        out,
        ",rollback_plan_available:{},rollback_digest_blake3:",
        b.rollback_plan_available
    );
    write_ron_opt_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",applied_to_active:{},total_entries:{},insert_count:{},remove_count:{},reorder_count:{},pin_count:{},disable_count:{},conflict_override_count:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},unresolved_blocking_count:{},unresolved_warning_count:{},affected_mod_ids:",
        b.applied_to_active,
        b.total_entries,
        b.insert_count,
        b.remove_count,
        b.reorder_count,
        b.pin_count,
        b.disable_count,
        b.conflict_override_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.deferred_count,
        b.rolled_back_count,
        b.unresolved_blocking_count,
        b.unresolved_warning_count
    );
    write_json_str_slice(&b.affected_mod_ids, out);
    out.push_str(",tags:");
    write_json_str_slice(&b.tags, out);
    out.push_str(",notes:");
    write_json_str(&b.notes, out);
    out.push_str(",verdict:");
    write_json_str(b.verdict.as_str(), out);
    out.push_str(",batch_digest_blake3:");
    write_json_str(&b.batch_digest_blake3, out);
    out.push(')');
}

fn write_risk_flag_ron(r: &ModLoadOrderDeltaRiskFlagView, out: &mut String) {
    out.push_str("(risk_id:");
    write_json_str(&r.risk_id, out);
    out.push_str(",kind:");
    write_json_str(r.kind.as_str(), out);
    out.push_str(",severity:");
    write_json_str(r.severity.as_str(), out);
    out.push_str(",code:");
    write_json_str(&r.code, out);
    out.push_str(",detail:");
    write_json_str(&r.detail, out);
    let _ = write!(
        out,
        ",resolved:{},auto_detected:{})",
        r.resolved, r.auto_detected
    );
}

fn write_annotation_ron(a: &ModLoadOrderDeltaAnnotationView, out: &mut String) {
    out.push_str("(annotation_id:");
    write_json_str(&a.annotation_id, out);
    out.push_str(",author:");
    write_json_str(&a.author, out);
    let _ = write!(out, ",logical_tick:{},body:", a.logical_tick);
    write_json_str(&a.body, out);
    out.push_str(",linked_risk_code:");
    write_ron_opt_str(a.linked_risk_code.as_deref(), out);
    out.push(')');
}

fn write_item_ron(item: &ModLoadOrderDeltaPatchItemView, out: &mut String) {
    out.push_str("(entry_id:");
    write_json_str(&item.entry_id, out);
    out.push_str(",batch_id:");
    write_json_str(&item.batch_id, out);
    let _ = write!(
        out,
        ",batch_snapshot_seq:{},mod_id:",
        item.batch_snapshot_seq
    );
    write_json_str(&item.mod_id, out);
    out.push_str(",op_kind:");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",pin_policy:");
    write_json_str(item.pin_policy.as_str(), out);
    out.push_str(",override_policy:");
    write_json_str(item.override_policy.as_str(), out);
    out.push_str(",previous_priority_slot:");
    write_ron_opt_u32(item.previous_priority_slot, out);
    out.push_str(",next_priority_slot:");
    write_ron_opt_u32(item.next_priority_slot, out);
    let _ = write!(out, ",slot_delta:{},rank_change_summary:", item.slot_delta);
    write_json_str(&item.rank_change_summary, out);
    let _ = write!(
        out,
        ",previous_enabled:{},next_enabled:{},core_protected:{},load_before:",
        item.previous_enabled, item.next_enabled, item.core_protected
    );
    write_json_str_slice(&item.load_before, out);
    out.push_str(",load_after:");
    write_json_str_slice(&item.load_after, out);
    out.push_str(",override_domains:");
    write_json_str_slice(&item.override_domains, out);
    let _ = write!(
        out,
        ",dependency_impact_count:{},precondition_matched:{},rollback_supported:{},applied_to_active:{},review_status:",
        item.dependency_impact_count,
        item.precondition_matched,
        item.rollback_supported,
        item.applied_to_active
    );
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",verdict:");
    write_json_str(item.verdict.as_str(), out);
    let _ = write!(
        out,
        ",approve_allowed:{},rollback_allowed:{},unresolved_blocking_count:{},unresolved_warning_count:{},unresolved_info_count:{},risk_flags:[",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count
    );
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_flag_ron(r, out);
    }
    out.push_str("],annotations:[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_ron(a, out);
    }
    out.push_str("],item_digest_blake3:");
    write_json_str(&item.item_digest_blake3, out);
    out.push(')');
}

fn write_decision_state_ron(d: &ModLoadOrderDeltaDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_id:");
    write_ron_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",target:");
    write_ron_opt_str(d.target.map(ModLoadOrderDeltaDecisionTarget::as_str), out);
    out.push_str(",reason:");
    write_ron_opt_str(d.reason.as_deref(), out);
    out.push_str(",confirmation_token:");
    write_ron_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",last_completed_entry_id:");
    write_ron_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",last_completed_target:");
    write_ron_opt_str(
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_batch_decision_state_ron(d: &ModLoadOrderDeltaBatchDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_ids:");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",target:");
    write_ron_opt_str(d.target.map(ModLoadOrderDeltaDecisionTarget::as_str), out);
    out.push_str(",reason:");
    write_ron_opt_str(d.reason.as_deref(), out);
    out.push_str(",confirmation_token:");
    write_ron_opt_str(d.confirmation_token.as_deref(), out);
    let _ = write!(
        out,
        ",last_completed_count:{},last_completed_target:",
        d.last_completed_count
    );
    write_ron_opt_str(
        d.last_completed_target
            .map(ModLoadOrderDeltaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_view_ron(view: &ModLoadOrderDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},state_digest_blake3:",
        view.schema_version, view.view_revision
    );
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",filter:");
    write_filter_ron(&view.filter, out);
    out.push_str(",sort_order:");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",pagination:");
    write_pagination_ron(&view.pagination, out);
    out.push_str(",summary:");
    write_summary_ron(&view.summary, out);
    out.push_str(",diff_summary:");
    write_diff_summary_ron(&view.diff_summary, out);
    out.push_str(",batches:[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_ron(b, out);
    }
    out.push_str("],items:[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_ron(item, out);
    }
    out.push_str("],selected_entry_id:");
    write_ron_opt_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",selected_detail:");
    match &view.selected_detail {
        Some(detail) => {
            out.push_str("Some(");
            write_item_ron(detail, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",decision_state:");
    write_decision_state_ron(&view.decision_state, out);
    out.push_str(",batch_decision_state:");
    write_batch_decision_state_ron(&view.batch_decision_state, out);
    out.push_str(",view_digest_blake3:");
    write_json_str(&view.view_digest_blake3, out);
    out.push(')');
}

// ---------------------------------------------------------------------------
// 严格 JSON / RON 统一 AST 解析器与防篡改反序列化器
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseSyntax {
    Json,
    Ron,
}

#[derive(Debug, Clone)]
enum StrictValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<StrictValue>),
    Map(Vec<(String, StrictValue)>),
}

struct StrictValueParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    syntax: ParseSyntax,
}

impl<'a> StrictValueParser<'a> {
    fn new(src: &'a str, syntax: ParseSyntax) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            syntax,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), ModLoadOrderDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "trailing characters after root value".to_owned(),
            });
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "unexpected end of input".to_owned(),
            });
        };
        match b {
            b'"' => self.parse_string().map(StrictValue::Str),
            b'[' => self.parse_array(),
            b'{' if self.syntax == ParseSyntax::Json => self.parse_object(b'{', b'}'),
            b'(' if self.syntax == ParseSyntax::Ron => self.parse_object(b'(', b')'),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => self.parse_keyword_or_option(),
        }
    }

    fn parse_keyword_or_option(&mut self) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        let start = self.pos;
        if self.src[self.pos..].starts_with("true") && self.is_boundary(self.pos + 4) {
            self.pos += 4;
            return Ok(StrictValue::Bool(true));
        }
        if self.src[self.pos..].starts_with("false") && self.is_boundary(self.pos + 5) {
            self.pos += 5;
            return Ok(StrictValue::Bool(false));
        }
        if self.syntax == ParseSyntax::Json
            && self.src[self.pos..].starts_with("null")
            && self.is_boundary(self.pos + 4)
        {
            self.pos += 4;
            return Ok(StrictValue::Null);
        }
        if self.syntax == ParseSyntax::Ron {
            if self.src[self.pos..].starts_with("None") && self.is_boundary(self.pos + 4) {
                self.pos += 4;
                return Ok(StrictValue::Null);
            }
            if self.src[self.pos..].starts_with("Some(") {
                self.pos += 5;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `)` to close Some(...)".to_owned(),
                    });
                }
                self.pos += 1;
                return Ok(inner);
            }
        }
        Err(ModLoadOrderDeltaPatchCodecError::Syntax {
            offset: start,
            message: "unexpected token".to_owned(),
        })
    }

    fn is_boundary(&self, idx: usize) -> bool {
        match self.bytes.get(idx) {
            None => true,
            Some(b) => !(b.is_ascii_alphanumeric() || *b == b'_'),
        }
    }

    fn parse_string(&mut self) -> Result<String, ModLoadOrderDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected opening quote".to_owned(),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "unterminated escape sequence".to_owned(),
                    });
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "truncated unicode escape".to_owned(),
                            });
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            ModLoadOrderDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode escape".to_owned(),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            ModLoadOrderDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode scalar".to_owned(),
                            }
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                            offset: self.pos - 1,
                            message: "unsupported escape sequence".to_owned(),
                        });
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                    ModLoadOrderDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "invalid utf-8".to_owned(),
                    }
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(ModLoadOrderDeltaPatchCodecError::Syntax {
            offset: start,
            message: "unterminated string literal".to_owned(),
        })
    }

    fn parse_int(&mut self) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected integer digits".to_owned(),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ModLoadOrderDeltaPatchCodecError::FloatForbidden { offset: start });
        }
        let slice = &self.src[start..self.pos];
        let parsed =
            slice
                .parse::<i128>()
                .map_err(|_| ModLoadOrderDeltaPatchCodecError::Syntax {
                    offset: start,
                    message: "integer literal out of range".to_owned(),
                })?;
        Ok(StrictValue::Int(parsed))
    }

    fn parse_array(&mut self) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(StrictValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.syntax == ParseSyntax::Ron && self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(StrictValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(StrictValue::Array(items));
                }
                _ => {
                    return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or `]` in array".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        open: u8,
        close: u8,
    ) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        if self.peek() != Some(open) {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "expected object opener".to_owned(),
            });
        }
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(StrictValue::Map(entries));
            }
            let key = match self.syntax {
                ParseSyntax::Json => self.parse_string()?,
                ParseSyntax::Ron => self.parse_ron_ident()?,
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                    offset: self.pos,
                    message: "expected `:` after field key".to_owned(),
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.syntax == ParseSyntax::Ron && self.peek() == Some(close) {
                        self.pos += 1;
                        return Ok(StrictValue::Map(entries));
                    }
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(StrictValue::Map(entries));
                }
                _ => {
                    return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or closing delimiter in struct".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_ron_ident(&mut self) -> Result<String, ModLoadOrderDeltaPatchCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModLoadOrderDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected RON field identifier".to_owned(),
            });
        }
        Ok(self.src[start..self.pos].to_owned())
    }
}

struct StrictObject {
    struct_name: &'static str,
    fields: BTreeMap<String, StrictValue>,
}

impl StrictObject {
    fn from_value(
        struct_name: &'static str,
        value: StrictValue,
    ) -> Result<Self, ModLoadOrderDeltaPatchCodecError> {
        let StrictValue::Map(entries) = value else {
            return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
                field: struct_name.to_owned(),
                message: "expected object/struct".to_owned(),
            });
        };
        let mut fields = BTreeMap::new();
        for (k, v) in entries {
            if fields.contains_key(&k) {
                return Err(ModLoadOrderDeltaPatchCodecError::DuplicateField {
                    struct_name,
                    field: k,
                });
            }
            fields.insert(k, v);
        }
        Ok(Self {
            struct_name,
            fields,
        })
    }

    fn take(
        &mut self,
        field: &'static str,
    ) -> Result<StrictValue, ModLoadOrderDeltaPatchCodecError> {
        self.fields
            .remove(field)
            .ok_or(ModLoadOrderDeltaPatchCodecError::MissingField {
                struct_name: self.struct_name,
                field,
            })
    }

    fn finish(self) -> Result<(), ModLoadOrderDeltaPatchCodecError> {
        if let Some((unknown, _)) = self.fields.into_iter().next() {
            return Err(ModLoadOrderDeltaPatchCodecError::UnknownField {
                struct_name: self.struct_name,
                field: unknown,
            });
        }
        Ok(())
    }
}

fn as_bool(field: &str, v: StrictValue) -> Result<bool, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Bool(b) => Ok(b),
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected bool".to_owned(),
        }),
    }
}

fn as_u32(field: &str, v: StrictValue) -> Result<u32, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u32::try_from(n).map_err(|_| ModLoadOrderDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected u32".to_owned(),
            })
        }
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u32".to_owned(),
        }),
    }
}

fn as_opt_u32(
    field: &str,
    v: StrictValue,
) -> Result<Option<u32>, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => as_u32(field, other).map(Some),
    }
}

fn as_u64(field: &str, v: StrictValue) -> Result<u64, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u64::try_from(n).map_err(|_| ModLoadOrderDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected u64".to_owned(),
            })
        }
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u64".to_owned(),
        }),
    }
}

fn as_i64(field: &str, v: StrictValue) -> Result<i64, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            i64::try_from(n).map_err(|_| ModLoadOrderDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected i64".to_owned(),
            })
        }
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected i64".to_owned(),
        }),
    }
}

fn as_usize(field: &str, v: StrictValue) -> Result<usize, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            usize::try_from(n).map_err(|_| ModLoadOrderDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected usize".to_owned(),
            })
        }
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected usize".to_owned(),
        }),
    }
}

fn as_str(field: &str, v: StrictValue) -> Result<String, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Str(s) => Ok(s),
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected string".to_owned(),
        }),
    }
}

fn as_opt_str(
    field: &str,
    v: StrictValue,
) -> Result<Option<String>, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        StrictValue::Str(s) => Ok(Some(s)),
        _ => Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected optional string".to_owned(),
        }),
    }
}

fn as_str_vec(
    field: &str,
    v: StrictValue,
) -> Result<Vec<String>, ModLoadOrderDeltaPatchCodecError> {
    let StrictValue::Array(arr) = v else {
        return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected array of strings".to_owned(),
        });
    };
    arr.into_iter().map(|el| as_str(field, el)).collect()
}

fn parse_enum<T>(
    field: &str,
    v: StrictValue,
    parse_fn: fn(&str) -> Option<T>,
) -> Result<T, ModLoadOrderDeltaPatchCodecError> {
    let raw = as_str(field, v)?;
    parse_fn(&raw).ok_or_else(|| ModLoadOrderDeltaPatchCodecError::InvalidValue {
        field: field.to_owned(),
        message: format!("unknown enum variant `{raw}`"),
    })
}

fn parse_opt_enum<T>(
    field: &str,
    v: StrictValue,
    parse_fn: fn(&str) -> Option<T>,
) -> Result<Option<T>, ModLoadOrderDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => parse_enum(field, other, parse_fn).map(Some),
    }
}

fn decode_filter(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaFilter, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaFilter", v)?;
    let filter = ModLoadOrderDeltaFilter {
        batch_id: as_opt_str("batch_id", obj.take("batch_id")?)?,
        mod_id: as_opt_str("mod_id", obj.take("mod_id")?)?,
        op_kind: parse_opt_enum(
            "op_kind",
            obj.take("op_kind")?,
            ModLoadOrderDeltaOpKind::from_str,
        )?,
        pin_policy: parse_opt_enum(
            "pin_policy",
            obj.take("pin_policy")?,
            ModLoadOrderPinPolicy::from_str,
        )?,
        review_status: parse_opt_enum(
            "review_status",
            obj.take("review_status")?,
            ModLoadOrderDeltaReviewStatus::from_str,
        )?,
        min_risk_severity: parse_opt_enum(
            "min_risk_severity",
            obj.take("min_risk_severity")?,
            ModLoadOrderDeltaRiskSeverity::from_str,
        )?,
        conflicts_only: as_bool("conflicts_only", obj.take("conflicts_only")?)?,
        rollback_capable_only: as_bool(
            "rollback_capable_only",
            obj.take("rollback_capable_only")?,
        )?,
        keyword: as_str("keyword", obj.take("keyword")?)?,
    };
    obj.finish()?;
    Ok(filter)
}

fn decode_pagination(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaPagination, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaPagination", v)?;
    let p = ModLoadOrderDeltaPagination {
        page_index: as_usize("page_index", obj.take("page_index")?)?,
        page_size: as_usize("page_size", obj.take("page_size")?)?,
        total_matching_items: as_usize("total_matching_items", obj.take("total_matching_items")?)?,
        total_pages: as_usize("total_pages", obj.take("total_pages")?)?,
        has_prev_page: as_bool("has_prev_page", obj.take("has_prev_page")?)?,
        has_next_page: as_bool("has_next_page", obj.take("has_next_page")?)?,
    };
    obj.finish()?;
    Ok(p)
}

fn decode_summary(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaPatchSummary, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaPatchSummary", v)?;
    let s = ModLoadOrderDeltaPatchSummary {
        total_batches: as_usize("total_batches", obj.take("total_batches")?)?,
        total_entries: as_usize("total_entries", obj.take("total_entries")?)?,
        matching_entries: as_usize("matching_entries", obj.take("matching_entries")?)?,
        overall_verdict: parse_enum(
            "overall_verdict",
            obj.take("overall_verdict")?,
            ModLoadOrderDeltaReviewVerdict::from_str,
        )?,
        verdict_ready_count: as_usize("verdict_ready_count", obj.take("verdict_ready_count")?)?,
        verdict_warning_count: as_usize(
            "verdict_warning_count",
            obj.take("verdict_warning_count")?,
        )?,
        verdict_blocked_count: as_usize(
            "verdict_blocked_count",
            obj.take("verdict_blocked_count")?,
        )?,
        pending_count: as_usize("pending_count", obj.take("pending_count")?)?,
        approved_count: as_usize("approved_count", obj.take("approved_count")?)?,
        rejected_count: as_usize("rejected_count", obj.take("rejected_count")?)?,
        deferred_count: as_usize("deferred_count", obj.take("deferred_count")?)?,
        rolled_back_count: as_usize("rolled_back_count", obj.take("rolled_back_count")?)?,
        unresolved_blocking_total: as_usize(
            "unresolved_blocking_total",
            obj.take("unresolved_blocking_total")?,
        )?,
        unresolved_warning_total: as_usize(
            "unresolved_warning_total",
            obj.take("unresolved_warning_total")?,
        )?,
        unresolved_info_total: as_usize(
            "unresolved_info_total",
            obj.take("unresolved_info_total")?,
        )?,
        annotation_total: as_usize("annotation_total", obj.take("annotation_total")?)?,
    };
    obj.finish()?;
    Ok(s)
}

fn decode_diff_summary(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaDiffSummaryView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaDiffSummaryView", v)?;
    let d = ModLoadOrderDeltaDiffSummaryView {
        insert_count: as_usize("insert_count", obj.take("insert_count")?)?,
        remove_count: as_usize("remove_count", obj.take("remove_count")?)?,
        reorder_count: as_usize("reorder_count", obj.take("reorder_count")?)?,
        pin_count: as_usize("pin_count", obj.take("pin_count")?)?,
        disable_count: as_usize("disable_count", obj.take("disable_count")?)?,
        conflict_override_count: as_usize(
            "conflict_override_count",
            obj.take("conflict_override_count")?,
        )?,
        slot_moved_count: as_usize("slot_moved_count", obj.take("slot_moved_count")?)?,
        net_slot_shift: as_i64("net_slot_shift", obj.take("net_slot_shift")?)?,
        total_dependency_links: as_usize(
            "total_dependency_links",
            obj.take("total_dependency_links")?,
        )?,
        override_domain_count: as_usize(
            "override_domain_count",
            obj.take("override_domain_count")?,
        )?,
        core_protected_touched_count: as_usize(
            "core_protected_touched_count",
            obj.take("core_protected_touched_count")?,
        )?,
        rollback_ready_count: as_usize("rollback_ready_count", obj.take("rollback_ready_count")?)?,
        diff_digest_blake3: as_str("diff_digest_blake3", obj.take("diff_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected_diff_digest = compute_diff_digest(&d);
    if d.diff_digest_blake3 != expected_diff_digest {
        return Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch {
            expected: expected_diff_digest,
            found: d.diff_digest_blake3,
        });
    }
    Ok(d)
}

fn decode_batch(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaBatchSummaryView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaBatchSummaryView", v)?;
    let b = ModLoadOrderDeltaBatchSummaryView {
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        logical_patch_version: as_u64("logical_patch_version", obj.take("logical_patch_version")?)?,
        snapshot_seq: as_u64("snapshot_seq", obj.take("snapshot_seq")?)?,
        base_order_digest_blake3: as_str(
            "base_order_digest_blake3",
            obj.take("base_order_digest_blake3")?,
        )?,
        expected_base_order_digest_blake3: as_opt_str(
            "expected_base_order_digest_blake3",
            obj.take("expected_base_order_digest_blake3")?,
        )?,
        base_digest_matched: as_bool("base_digest_matched", obj.take("base_digest_matched")?)?,
        target_order_digest_blake3: as_str(
            "target_order_digest_blake3",
            obj.take("target_order_digest_blake3")?,
        )?,
        patch_digest_blake3: as_str("patch_digest_blake3", obj.take("patch_digest_blake3")?)?,
        rollback_plan_available: as_bool(
            "rollback_plan_available",
            obj.take("rollback_plan_available")?,
        )?,
        rollback_digest_blake3: as_opt_str(
            "rollback_digest_blake3",
            obj.take("rollback_digest_blake3")?,
        )?,
        applied_to_active: as_bool("applied_to_active", obj.take("applied_to_active")?)?,
        total_entries: as_usize("total_entries", obj.take("total_entries")?)?,
        insert_count: as_usize("insert_count", obj.take("insert_count")?)?,
        remove_count: as_usize("remove_count", obj.take("remove_count")?)?,
        reorder_count: as_usize("reorder_count", obj.take("reorder_count")?)?,
        pin_count: as_usize("pin_count", obj.take("pin_count")?)?,
        disable_count: as_usize("disable_count", obj.take("disable_count")?)?,
        conflict_override_count: as_usize(
            "conflict_override_count",
            obj.take("conflict_override_count")?,
        )?,
        pending_count: as_usize("pending_count", obj.take("pending_count")?)?,
        approved_count: as_usize("approved_count", obj.take("approved_count")?)?,
        rejected_count: as_usize("rejected_count", obj.take("rejected_count")?)?,
        deferred_count: as_usize("deferred_count", obj.take("deferred_count")?)?,
        rolled_back_count: as_usize("rolled_back_count", obj.take("rolled_back_count")?)?,
        unresolved_blocking_count: as_usize(
            "unresolved_blocking_count",
            obj.take("unresolved_blocking_count")?,
        )?,
        unresolved_warning_count: as_usize(
            "unresolved_warning_count",
            obj.take("unresolved_warning_count")?,
        )?,
        affected_mod_ids: as_str_vec("affected_mod_ids", obj.take("affected_mod_ids")?)?,
        tags: as_str_vec("tags", obj.take("tags")?)?,
        notes: as_str("notes", obj.take("notes")?)?,
        verdict: parse_enum(
            "verdict",
            obj.take("verdict")?,
            ModLoadOrderDeltaReviewVerdict::from_str,
        )?,
        batch_digest_blake3: as_str("batch_digest_blake3", obj.take("batch_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_batch_digest(&b);
    if b.batch_digest_blake3 != expected {
        return Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch {
            expected,
            found: b.batch_digest_blake3,
        });
    }
    Ok(b)
}

fn decode_risk_flag(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaRiskFlagView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaRiskFlagView", v)?;
    let r = ModLoadOrderDeltaRiskFlagView {
        risk_id: as_str("risk_id", obj.take("risk_id")?)?,
        kind: parse_enum(
            "kind",
            obj.take("kind")?,
            ModLoadOrderDeltaRiskKind::from_str,
        )?,
        severity: parse_enum(
            "severity",
            obj.take("severity")?,
            ModLoadOrderDeltaRiskSeverity::from_str,
        )?,
        code: as_str("code", obj.take("code")?)?,
        detail: as_str("detail", obj.take("detail")?)?,
        resolved: as_bool("resolved", obj.take("resolved")?)?,
        auto_detected: as_bool("auto_detected", obj.take("auto_detected")?)?,
    };
    obj.finish()?;
    Ok(r)
}

fn decode_annotation(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaAnnotationView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaAnnotationView", v)?;
    let a = ModLoadOrderDeltaAnnotationView {
        annotation_id: as_str("annotation_id", obj.take("annotation_id")?)?,
        author: as_str("author", obj.take("author")?)?,
        logical_tick: as_u64("logical_tick", obj.take("logical_tick")?)?,
        body: as_str("body", obj.take("body")?)?,
        linked_risk_code: as_opt_str("linked_risk_code", obj.take("linked_risk_code")?)?,
    };
    obj.finish()?;
    Ok(a)
}

fn decode_item(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaPatchItemView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaPatchItemView", v)?;
    let StrictValue::Array(risk_arr) = obj.take("risk_flags")? else {
        return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: "risk_flags".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let risk_flags: Vec<_> = risk_arr
        .into_iter()
        .map(decode_risk_flag)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(ann_arr) = obj.take("annotations")? else {
        return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: "annotations".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let annotations: Vec<_> = ann_arr
        .into_iter()
        .map(decode_annotation)
        .collect::<Result<_, _>>()?;

    let item = ModLoadOrderDeltaPatchItemView {
        entry_id: as_str("entry_id", obj.take("entry_id")?)?,
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        batch_snapshot_seq: as_u64("batch_snapshot_seq", obj.take("batch_snapshot_seq")?)?,
        mod_id: as_str("mod_id", obj.take("mod_id")?)?,
        op_kind: parse_enum(
            "op_kind",
            obj.take("op_kind")?,
            ModLoadOrderDeltaOpKind::from_str,
        )?,
        pin_policy: parse_enum(
            "pin_policy",
            obj.take("pin_policy")?,
            ModLoadOrderPinPolicy::from_str,
        )?,
        override_policy: parse_enum(
            "override_policy",
            obj.take("override_policy")?,
            ModLoadOrderOverridePolicy::from_str,
        )?,
        previous_priority_slot: as_opt_u32(
            "previous_priority_slot",
            obj.take("previous_priority_slot")?,
        )?,
        next_priority_slot: as_opt_u32("next_priority_slot", obj.take("next_priority_slot")?)?,
        slot_delta: as_i64("slot_delta", obj.take("slot_delta")?)?,
        rank_change_summary: as_str("rank_change_summary", obj.take("rank_change_summary")?)?,
        previous_enabled: as_bool("previous_enabled", obj.take("previous_enabled")?)?,
        next_enabled: as_bool("next_enabled", obj.take("next_enabled")?)?,
        core_protected: as_bool("core_protected", obj.take("core_protected")?)?,
        load_before: as_str_vec("load_before", obj.take("load_before")?)?,
        load_after: as_str_vec("load_after", obj.take("load_after")?)?,
        override_domains: as_str_vec("override_domains", obj.take("override_domains")?)?,
        dependency_impact_count: as_usize(
            "dependency_impact_count",
            obj.take("dependency_impact_count")?,
        )?,
        precondition_matched: as_bool("precondition_matched", obj.take("precondition_matched")?)?,
        rollback_supported: as_bool("rollback_supported", obj.take("rollback_supported")?)?,
        applied_to_active: as_bool("applied_to_active", obj.take("applied_to_active")?)?,
        review_status: parse_enum(
            "review_status",
            obj.take("review_status")?,
            ModLoadOrderDeltaReviewStatus::from_str,
        )?,
        verdict: parse_enum(
            "verdict",
            obj.take("verdict")?,
            ModLoadOrderDeltaReviewVerdict::from_str,
        )?,
        approve_allowed: as_bool("approve_allowed", obj.take("approve_allowed")?)?,
        rollback_allowed: as_bool("rollback_allowed", obj.take("rollback_allowed")?)?,
        unresolved_blocking_count: as_usize(
            "unresolved_blocking_count",
            obj.take("unresolved_blocking_count")?,
        )?,
        unresolved_warning_count: as_usize(
            "unresolved_warning_count",
            obj.take("unresolved_warning_count")?,
        )?,
        unresolved_info_count: as_usize(
            "unresolved_info_count",
            obj.take("unresolved_info_count")?,
        )?,
        risk_flags,
        annotations,
        item_digest_blake3: as_str("item_digest_blake3", obj.take("item_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_item_digest(&item);
    if item.item_digest_blake3 != expected {
        return Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch {
            expected,
            found: item.item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_decision_state(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaDecisionStateView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaDecisionStateView", v)?;
    let d = ModLoadOrderDeltaDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            ModLoadOrderDeltaReviewPhase::from_str,
        )?,
        entry_id: as_opt_str("entry_id", obj.take("entry_id")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            ModLoadOrderDeltaDecisionTarget::from_str,
        )?,
        reason: as_opt_str("reason", obj.take("reason")?)?,
        confirmation_token: as_opt_str("confirmation_token", obj.take("confirmation_token")?)?,
        last_completed_entry_id: as_opt_str(
            "last_completed_entry_id",
            obj.take("last_completed_entry_id")?,
        )?,
        last_completed_target: parse_opt_enum(
            "last_completed_target",
            obj.take("last_completed_target")?,
            ModLoadOrderDeltaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_batch_decision_state(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaBatchDecisionStateView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaBatchDecisionStateView", v)?;
    let d = ModLoadOrderDeltaBatchDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            ModLoadOrderDeltaReviewPhase::from_str,
        )?,
        entry_ids: as_str_vec("entry_ids", obj.take("entry_ids")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            ModLoadOrderDeltaDecisionTarget::from_str,
        )?,
        reason: as_opt_str("reason", obj.take("reason")?)?,
        confirmation_token: as_opt_str("confirmation_token", obj.take("confirmation_token")?)?,
        last_completed_count: as_usize("last_completed_count", obj.take("last_completed_count")?)?,
        last_completed_target: parse_opt_enum(
            "last_completed_target",
            obj.take("last_completed_target")?,
            ModLoadOrderDeltaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_view_strict(
    v: StrictValue,
) -> Result<ModLoadOrderDeltaPatchView, ModLoadOrderDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModLoadOrderDeltaPatchView", v)?;
    let schema_version = as_u32("schema_version", obj.take("schema_version")?)?;
    if schema_version != MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION {
        return Err(ModLoadOrderDeltaPatchCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION,
        });
    }

    let StrictValue::Array(batches_arr) = obj.take("batches")? else {
        return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: "batches".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let batches: Vec<_> = batches_arr
        .into_iter()
        .map(decode_batch)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(items_arr) = obj.take("items")? else {
        return Err(ModLoadOrderDeltaPatchCodecError::InvalidValue {
            field: "items".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let items: Vec<_> = items_arr
        .into_iter()
        .map(decode_item)
        .collect::<Result<_, _>>()?;

    let selected_detail = match obj.take("selected_detail")? {
        StrictValue::Null => None,
        other => Some(decode_item(other)?),
    };

    let view = ModLoadOrderDeltaPatchView {
        schema_version,
        view_revision: as_u64("view_revision", obj.take("view_revision")?)?,
        state_digest_blake3: as_str("state_digest_blake3", obj.take("state_digest_blake3")?)?,
        filter: decode_filter(obj.take("filter")?)?,
        sort_order: parse_enum(
            "sort_order",
            obj.take("sort_order")?,
            ModLoadOrderDeltaSortOrder::from_str,
        )?,
        pagination: decode_pagination(obj.take("pagination")?)?,
        summary: decode_summary(obj.take("summary")?)?,
        diff_summary: decode_diff_summary(obj.take("diff_summary")?)?,
        batches,
        items,
        selected_entry_id: as_opt_str("selected_entry_id", obj.take("selected_entry_id")?)?,
        selected_detail,
        decision_state: decode_decision_state(obj.take("decision_state")?)?,
        batch_decision_state: decode_batch_decision_state(obj.take("batch_decision_state")?)?,
        view_digest_blake3: as_str("view_digest_blake3", obj.take("view_digest_blake3")?)?,
    };
    obj.finish()?;

    let expected = compute_view_digest(&view);
    if view.view_digest_blake3 != expected {
        return Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch {
            expected,
            found: view.view_digest_blake3,
        });
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(seed: &[u8]) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed);
        hash_to_hex(&h.finalize())
    }

    fn sample_batches() -> Vec<ModLoadOrderDeltaBatchInput> {
        vec![
            ModLoadOrderDeltaBatchInput {
                batch_id: "mlo-batch-1".to_owned(),
                logical_patch_version: 10,
                snapshot_seq: 1,
                base_order_digest_blake3: hex_digest(b"base-1"),
                expected_base_order_digest_blake3: Some(hex_digest(b"base-1")),
                target_order_digest_blake3: hex_digest(b"target-1"),
                patch_digest_blake3: hex_digest(b"patch-1"),
                rollback_plan_available: true,
                rollback_digest_blake3: Some(hex_digest(b"rb-1")),
                applied_to_active: true,
                known_baseline_mod_ids: BTreeSet::from([
                    "core.base".to_owned(),
                    "mod.combat".to_owned(),
                    "mod.ui_tweaks".to_owned(),
                    "mod.audio_hd".to_owned(),
                ]),
                tags: BTreeSet::from(["season-1".to_owned()]),
                notes: "常规加载顺序优化".to_owned(),
            },
            ModLoadOrderDeltaBatchInput {
                batch_id: "mlo-batch-2".to_owned(),
                logical_patch_version: 11,
                snapshot_seq: 2,
                base_order_digest_blake3: hex_digest(b"base-2-actual"),
                expected_base_order_digest_blake3: Some(hex_digest(b"base-2-expected")),
                target_order_digest_blake3: hex_digest(b"target-2"),
                patch_digest_blake3: hex_digest(b"patch-2"),
                rollback_plan_available: false,
                rollback_digest_blake3: None,
                applied_to_active: false,
                known_baseline_mod_ids: BTreeSet::from([
                    "core.base".to_owned(),
                    "mod.alpha".to_owned(),
                    "mod.beta".to_owned(),
                ]),
                tags: BTreeSet::from(["hotfix".to_owned()]),
                notes: "包含基线漂移与循环依赖测试批次".to_owned(),
            },
        ]
    }

    fn sample_entries() -> Vec<ModLoadOrderDeltaEntryInput> {
        vec![
            ModLoadOrderDeltaEntryInput {
                entry_id: "e.reorder.combat".to_owned(),
                batch_id: "mlo-batch-1".to_owned(),
                mod_id: "mod.combat".to_owned(),
                op_kind: ModLoadOrderDeltaOpKind::Reorder,
                pin_policy: ModLoadOrderPinPolicy::Unpinned,
                override_policy: ModLoadOrderOverridePolicy::LastWins,
                previous_priority_slot: Some(10),
                next_priority_slot: Some(4),
                previous_enabled: true,
                next_enabled: true,
                core_protected: false,
                load_before: BTreeSet::from(["mod.ui_tweaks".to_owned()]),
                load_after: BTreeSet::from(["core.base".to_owned()]),
                override_domains: BTreeSet::from(["gameplay/combat".to_owned()]),
                precondition_matched: true,
                rollback_supported: true,
                applied_to_active: true,
                initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
            ModLoadOrderDeltaEntryInput {
                entry_id: "e.insert.audio".to_owned(),
                batch_id: "mlo-batch-1".to_owned(),
                mod_id: "mod.audio_hd".to_owned(),
                op_kind: ModLoadOrderDeltaOpKind::Insert,
                pin_policy: ModLoadOrderPinPolicy::Unpinned,
                override_policy: ModLoadOrderOverridePolicy::MergePreferHigher,
                previous_priority_slot: None,
                next_priority_slot: Some(12),
                previous_enabled: false,
                next_enabled: true,
                core_protected: false,
                load_before: BTreeSet::new(),
                load_after: BTreeSet::from(["core.base".to_owned()]),
                override_domains: BTreeSet::from(["audio/sfx".to_owned()]),
                precondition_matched: true,
                rollback_supported: true,
                applied_to_active: false,
                initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
            ModLoadOrderDeltaEntryInput {
                entry_id: "e.cycle.alpha".to_owned(),
                batch_id: "mlo-batch-2".to_owned(),
                mod_id: "mod.alpha".to_owned(),
                op_kind: ModLoadOrderDeltaOpKind::ConflictOverride,
                pin_policy: ModLoadOrderPinPolicy::PinnedOrder,
                override_policy: ModLoadOrderOverridePolicy::StrictFail,
                previous_priority_slot: Some(5),
                next_priority_slot: Some(8),
                previous_enabled: true,
                next_enabled: true,
                core_protected: false,
                load_before: BTreeSet::from(["mod.beta".to_owned()]),
                load_after: BTreeSet::new(),
                override_domains: BTreeSet::from(["assets/textures".to_owned()]),
                precondition_matched: true,
                rollback_supported: true,
                applied_to_active: false,
                initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
            ModLoadOrderDeltaEntryInput {
                entry_id: "e.cycle.beta".to_owned(),
                batch_id: "mlo-batch-2".to_owned(),
                mod_id: "mod.beta".to_owned(),
                op_kind: ModLoadOrderDeltaOpKind::Disable,
                pin_policy: ModLoadOrderPinPolicy::CoreBaseLocked,
                override_policy: ModLoadOrderOverridePolicy::StrictFail,
                previous_priority_slot: Some(1),
                next_priority_slot: Some(8),
                previous_enabled: true,
                next_enabled: false,
                core_protected: true,
                load_before: BTreeSet::from(["mod.alpha".to_owned()]),
                load_after: BTreeSet::new(),
                override_domains: BTreeSet::from(["assets/textures".to_owned()]),
                precondition_matched: false,
                rollback_supported: false,
                applied_to_active: false,
                initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
        ]
    }

    #[test]
    fn unit_auto_detects_cycle_base_drift_core_protection_and_slot_delta() {
        let vm = ModLoadOrderDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let snap = vm.snapshot();

        assert_eq!(snap.summary.total_batches, 2);
        assert_eq!(snap.summary.total_entries, 4);
        assert_eq!(
            snap.summary.overall_verdict,
            ModLoadOrderDeltaReviewVerdict::Blocked
        );

        let by_id: BTreeMap<&str, _> = snap
            .items
            .iter()
            .map(|i| (i.entry_id.as_str(), i))
            .collect();

        let combat = by_id["e.reorder.combat"];
        assert_eq!(combat.slot_delta, -6);
        assert_eq!(combat.rank_change_summary, "Reorder:#10->#4(-6)");
        assert_eq!(combat.verdict, ModLoadOrderDeltaReviewVerdict::Ready);
        assert!(combat.approve_allowed);
        assert!(combat.rollback_allowed);

        let beta = by_id["e.cycle.beta"];
        assert_eq!(beta.verdict, ModLoadOrderDeltaReviewVerdict::Blocked);
        assert!(!beta.approve_allowed);
        assert!(
            beta.risk_flags
                .iter()
                .any(|r| r.kind == ModLoadOrderDeltaRiskKind::CircularDependency)
        );
        assert!(
            beta.risk_flags
                .iter()
                .any(|r| r.kind == ModLoadOrderDeltaRiskKind::BaseDigestMismatch)
        );
        assert!(
            beta.risk_flags
                .iter()
                .any(|r| r.kind == ModLoadOrderDeltaRiskKind::CoreModProtectionViolation)
        );
    }

    #[test]
    fn unit_order_invariance_filtering_sorting_and_pagination() {
        let mut batches_rev = sample_batches();
        batches_rev.reverse();
        let mut entries_rev = sample_entries();
        entries_rev.reverse();

        let vm_a = ModLoadOrderDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let vm_b = ModLoadOrderDeltaPatchViewModel::new(batches_rev, entries_rev);
        assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
        assert_eq!(
            vm_a.snapshot().view_digest_blake3,
            vm_b.snapshot().view_digest_blake3
        );

        let mut vm = vm_a;
        vm.dispatch(ModLoadOrderDeltaPatchAction::SetFilter {
            filter: ModLoadOrderDeltaFilter {
                batch_id: Some("mlo-batch-1".to_owned()),
                op_kind: Some(ModLoadOrderDeltaOpKind::Reorder),
                keyword: "COMBAT".to_owned(),
                ..ModLoadOrderDeltaFilter::default()
            },
        })
        .expect("apply filter");
        let filtered = vm.snapshot();
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].entry_id, "e.reorder.combat");

        vm.dispatch(ModLoadOrderDeltaPatchAction::ResetFilter)
            .expect("reset");
        vm.dispatch(ModLoadOrderDeltaPatchAction::SetSortOrder {
            sort_order: ModLoadOrderDeltaSortOrder::IdAsc,
        })
        .expect("sort");
        vm.dispatch(ModLoadOrderDeltaPatchAction::SetPagination {
            page_index: 1,
            page_size: 2,
        })
        .expect("paginate");
        let page1 = vm.snapshot();
        assert_eq!(page1.pagination.total_pages, 2);
        assert_eq!(page1.items.len(), 2);
        assert_eq!(page1.items[0].entry_id, "e.insert.audio");
        assert_eq!(page1.items[1].entry_id, "e.reorder.combat");
    }

    #[test]
    fn unit_blocking_risk_blocks_approve_and_two_phase_tokens_work() {
        let mut vm = ModLoadOrderDeltaPatchViewModel::new(sample_batches(), sample_entries());

        assert!(matches!(
            vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
                entry_id: "e.cycle.beta".to_owned(),
                target: ModLoadOrderDeltaDecisionTarget::Approve,
                reason: None,
            }),
            Err(ModLoadOrderDeltaPatchError::ApproveBlocked { .. })
        ));

        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "e.reorder.combat".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Approve,
            reason: Some("顺序检查无误".to_owned()),
        })
        .expect("preview approve");
        let req = vm
            .dispatch(ModLoadOrderDeltaPatchAction::RequestConfirmation)
            .expect("request token");
        let tok = req.confirmation_token.expect("token");

        assert!(matches!(
            vm.dispatch(ModLoadOrderDeltaPatchAction::ConfirmDecision {
                confirmation_token: "f".repeat(64),
            }),
            Err(ModLoadOrderDeltaPatchError::InvalidConfirmationToken { .. })
        ));

        let conf = vm
            .dispatch(ModLoadOrderDeltaPatchAction::ConfirmDecision {
                confirmation_token: tok,
            })
            .expect("confirm approve");
        assert_eq!(conf.phase, ModLoadOrderDeltaReviewPhase::Approved);
        assert_eq!(vm.drain_pending_intents().len(), 1);
    }

    #[test]
    fn unit_annotations_crud_and_token_invalidation() {
        let mut vm = ModLoadOrderDeltaPatchViewModel::new(sample_batches(), sample_entries());
        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "e.reorder.combat".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Rollback,
            reason: None,
        })
        .expect("preview rollback");
        let _ = vm
            .dispatch(ModLoadOrderDeltaPatchAction::RequestConfirmation)
            .expect("request");

        // 添加批注应使待确认令牌失效并退回 Previewed
        let outcome = vm
            .dispatch(ModLoadOrderDeltaPatchAction::UpsertAnnotation {
                entry_id: "e.reorder.combat".to_owned(),
                annotation: ModLoadOrderDeltaAnnotationInput {
                    annotation_id: "ann-1".to_owned(),
                    author: "reviewer".to_owned(),
                    logical_tick: 42,
                    body: "准备回滚至旧槽位".to_owned(),
                    linked_risk_code: None,
                },
            })
            .expect("upsert annotation");
        assert_eq!(outcome.phase, ModLoadOrderDeltaReviewPhase::Previewed);
        assert!(outcome.confirmation_token.is_none());

        vm.dispatch(ModLoadOrderDeltaPatchAction::RemoveAnnotation {
            entry_id: "e.reorder.combat".to_owned(),
            annotation_id: "ann-1".to_owned(),
        })
        .expect("remove annotation");
        assert_eq!(vm.snapshot().summary.annotation_total, 0);
    }

    #[test]
    fn unit_json_ron_roundtrip_and_strict_rejection() {
        let vm = ModLoadOrderDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let snap = vm.snapshot();

        let json = format_mod_load_order_delta_patch_view_json(&snap);
        let ron = format_mod_load_order_delta_patch_view_ron(&snap);
        assert!(json.ends_with('\n') && !json.contains('\r'));
        assert!(ron.ends_with('\n') && !ron.contains('\r'));

        assert_eq!(
            parse_mod_load_order_delta_patch_view_json_strict(&json).expect("json rt"),
            snap
        );
        assert_eq!(
            parse_mod_load_order_delta_patch_view_ron_strict(&ron).expect("ron rt"),
            snap
        );

        let with_unknown = json.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"extra_unknown\":1",
            1,
        );
        assert!(matches!(
            parse_mod_load_order_delta_patch_view_json_strict(&with_unknown),
            Err(ModLoadOrderDeltaPatchCodecError::UnknownField { .. })
        ));

        let with_float = json.replacen("\"view_revision\":0", "\"view_revision\":0.5", 1);
        assert!(matches!(
            parse_mod_load_order_delta_patch_view_json_strict(&with_float),
            Err(ModLoadOrderDeltaPatchCodecError::FloatForbidden { .. })
        ));
    }
}
