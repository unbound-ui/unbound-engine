//! Mod 沙箱资源配额增量补丁审阅与变更批准无头视图模型（Spec #293 UI 轨道）。
//!
//! 职责边界：
//! - 面向 `crates/unbound-engine-assets/src/mod_sandbox_quota_delta_patch.rs` 与
//!   `crates/unbound-engine-persist/src/mod_sandbox_quota_delta_patch_store.rs` 提供纯数据、无头、
//!   确定性的 UI 审阅视图模型与动作状态机；
//! - 零浮点、零墙钟（仅使用逻辑单调序号/步进）、零非确定性集合迭代（全量 `BTreeMap`/`BTreeSet`）；
//! - 自动执行基线摘要漂移、突破全局硬上限、高危提权扩容、越权修改已锁定/不可变配额项、
//!   非法零值或软上限高于硬上限、重复/孤立锚点与缺失回滚计划等风险检测，输出前后差异预览；
//! - 支持多维筛选、稳定排序、确定性分页、审阅批注 CRUD，以及单条目/批量两阶段 BLAKE3 令牌审批闸门
//!   （`Blocking` 级别风险严格拦截批准，防止陈旧令牌误批准）；
//! - 提供规范 LF JSON / RON / 文本摘要缓冲复用导出（`*_into(&mut String)`）与严格反序列化校验
//!   （拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照架构版本号。
pub const MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页条目数。
pub const MOD_SANDBOX_QUOTA_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许的最大每页条目数。
pub const MOD_SANDBOX_QUOTA_DELTA_MAX_PAGE_SIZE: usize = 200;
/// 万分比标度（10_000 = 100.00%）。
pub const MOD_SANDBOX_QUOTA_DELTA_BPS_SCALE: u64 = 10_000;
/// 扩容告警阈值（万分比，5_000 = +50%）。
pub const MOD_SANDBOX_QUOTA_DELTA_ESCALATION_WARN_BPS: i64 = 5_000;
/// 高危扩容阻断阈值（万分比，20_000 = +200%，即 3 倍以上）。
pub const MOD_SANDBOX_QUOTA_DELTA_ESCALATION_BLOCK_BPS: i64 = 20_000;

/// 全局系统硬上限：CPU 预算（1_000_000 微秒 = 1 秒）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CPU_BUDGET_US: u64 = 1_000_000;
/// 全局系统硬上限：单帧时间片（16_667 微秒）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FRAME_SLICE_US: u64 = 16_667;
/// 全局系统硬上限：内存上限（4 GiB）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// 全局系统硬上限：文件句柄数。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FILE_HANDLES: u64 = 4096;
/// 全局系统硬上限：并发任务数。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CONCURRENT_TASKS: u64 = 256;
/// 全局系统硬上限：存储配额（2 GiB）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_STORAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 全局系统硬上限：网络/IPC 速率（每秒操作数）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_NETWORK_IPC_RATE: u64 = 1_000_000;
/// 全局系统硬上限：能力开关（0 = 关闭，1 = 开启）。
pub const MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CAPABILITY_SWITCH: u64 = 1;

/// 视图模型状态摘要域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-state/v1";
/// 视图快照整体摘要域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-view/v1";
/// 单条目摘要域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-item/v1";
/// 批次聚合摘要域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-batch/v1";
/// 差异聚合摘要域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-diff/v1";
/// 单条目两阶段决策确认令牌域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-token/v1";
/// 批量两阶段决策确认令牌域分隔前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/mod-sandbox-quota-delta-patch-batch-token/v1";

/// Mod 沙箱资源配额维度类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaCategory {
    CpuBudgetUs,
    FrameSliceUs,
    MemoryBytes,
    FileHandles,
    ConcurrentTasks,
    StorageBytes,
    NetworkIpcRate,
    CapabilitySwitch,
}

impl ModSandboxQuotaCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuBudgetUs => "CpuBudgetUs",
            Self::FrameSliceUs => "FrameSliceUs",
            Self::MemoryBytes => "MemoryBytes",
            Self::FileHandles => "FileHandles",
            Self::ConcurrentTasks => "ConcurrentTasks",
            Self::StorageBytes => "StorageBytes",
            Self::NetworkIpcRate => "NetworkIpcRate",
            Self::CapabilitySwitch => "CapabilitySwitch",
        }
    }

    #[must_use]
    pub const fn unit_str(self) -> &'static str {
        match self {
            Self::CpuBudgetUs | Self::FrameSliceUs => "us",
            Self::MemoryBytes | Self::StorageBytes => "B",
            Self::FileHandles => "handles",
            Self::ConcurrentTasks => "tasks",
            Self::NetworkIpcRate => "ops/s",
            Self::CapabilitySwitch => "flag",
        }
    }

    #[must_use]
    pub const fn global_hard_ceiling(self) -> u64 {
        match self {
            Self::CpuBudgetUs => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CPU_BUDGET_US,
            Self::FrameSliceUs => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FRAME_SLICE_US,
            Self::MemoryBytes => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES,
            Self::FileHandles => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FILE_HANDLES,
            Self::ConcurrentTasks => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CONCURRENT_TASKS,
            Self::StorageBytes => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_STORAGE_BYTES,
            Self::NetworkIpcRate => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_NETWORK_IPC_RATE,
            Self::CapabilitySwitch => MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CAPABILITY_SWITCH,
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "CpuBudgetUs" => Some(Self::CpuBudgetUs),
            "FrameSliceUs" => Some(Self::FrameSliceUs),
            "MemoryBytes" => Some(Self::MemoryBytes),
            "FileHandles" => Some(Self::FileHandles),
            "ConcurrentTasks" => Some(Self::ConcurrentTasks),
            "StorageBytes" => Some(Self::StorageBytes),
            "NetworkIpcRate" => Some(Self::NetworkIpcRate),
            "CapabilitySwitch" => Some(Self::CapabilitySwitch),
            _ => None,
        }
    }
}

/// Mod 沙箱配额增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaDeltaOpKind {
    AddQuota,
    AdjustLimit,
    AdjustSoftHardThresholds,
    LockPolicy,
    UnlockPolicy,
    RemoveOverride,
}

impl ModSandboxQuotaDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddQuota => "AddQuota",
            Self::AdjustLimit => "AdjustLimit",
            Self::AdjustSoftHardThresholds => "AdjustSoftHardThresholds",
            Self::LockPolicy => "LockPolicy",
            Self::UnlockPolicy => "UnlockPolicy",
            Self::RemoveOverride => "RemoveOverride",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "AddQuota" => Some(Self::AddQuota),
            "AdjustLimit" => Some(Self::AdjustLimit),
            "AdjustSoftHardThresholds" => Some(Self::AdjustSoftHardThresholds),
            "LockPolicy" => Some(Self::LockPolicy),
            "UnlockPolicy" => Some(Self::UnlockPolicy),
            "RemoveOverride" => Some(Self::RemoveOverride),
            _ => None,
        }
    }
}

/// 配额条目锁定与不可变策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaLockPolicy {
    Unlocked,
    PolicyLocked,
    ImmutableCore,
}

impl ModSandboxQuotaLockPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::PolicyLocked => "PolicyLocked",
            Self::ImmutableCore => "ImmutableCore",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Unlocked" => Some(Self::Unlocked),
            "PolicyLocked" => Some(Self::PolicyLocked),
            "ImmutableCore" => Some(Self::ImmutableCore),
            _ => None,
        }
    }
}

/// 风险严重度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaRiskSeverity {
    Info,
    Warning,
    Blocking,
}

impl ModSandboxQuotaRiskSeverity {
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
pub enum ModSandboxQuotaRiskKind {
    BaseDigestMismatch,
    HardCeilingExceeded,
    HighRiskEscalation,
    LockedPolicyTampering,
    InvalidZeroOrBounds,
    DuplicateOrOrphanAnchor,
    MissingRollbackPlan,
    Custom,
}

impl ModSandboxQuotaRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::HardCeilingExceeded => "HardCeilingExceeded",
            Self::HighRiskEscalation => "HighRiskEscalation",
            Self::LockedPolicyTampering => "LockedPolicyTampering",
            Self::InvalidZeroOrBounds => "InvalidZeroOrBounds",
            Self::DuplicateOrOrphanAnchor => "DuplicateOrOrphanAnchor",
            Self::MissingRollbackPlan => "MissingRollbackPlan",
            Self::Custom => "Custom",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "BaseDigestMismatch" => Some(Self::BaseDigestMismatch),
            "HardCeilingExceeded" => Some(Self::HardCeilingExceeded),
            "HighRiskEscalation" => Some(Self::HighRiskEscalation),
            "LockedPolicyTampering" => Some(Self::LockedPolicyTampering),
            "InvalidZeroOrBounds" => Some(Self::InvalidZeroOrBounds),
            "DuplicateOrOrphanAnchor" => Some(Self::DuplicateOrOrphanAnchor),
            "MissingRollbackPlan" => Some(Self::MissingRollbackPlan),
            "Custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 审阅条目当前状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaReviewStatus {
    Pending,
    Approved,
    Rejected,
    RevisionRequested,
    RolledBack,
}

impl ModSandboxQuotaReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::RevisionRequested => "RevisionRequested",
            Self::RolledBack => "RolledBack",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Pending" => Some(Self::Pending),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "RevisionRequested" => Some(Self::RevisionRequested),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 审阅就绪结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaReviewVerdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

impl ModSandboxQuotaReviewVerdict {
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
pub enum ModSandboxQuotaDecisionTarget {
    Approve,
    Reject,
    RequestRevision,
    Rollback,
}

impl ModSandboxQuotaDecisionTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::RequestRevision => "RequestRevision",
            Self::Rollback => "Rollback",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "RequestRevision" => Some(Self::RequestRevision),
            "Rollback" => Some(Self::Rollback),
            _ => None,
        }
    }

    #[must_use]
    const fn to_review_status(self) -> ModSandboxQuotaReviewStatus {
        match self {
            Self::Approve => ModSandboxQuotaReviewStatus::Approved,
            Self::Reject => ModSandboxQuotaReviewStatus::Rejected,
            Self::RequestRevision => ModSandboxQuotaReviewStatus::RevisionRequested,
            Self::Rollback => ModSandboxQuotaReviewStatus::RolledBack,
        }
    }

    #[must_use]
    const fn to_completed_phase(self) -> ModSandboxQuotaReviewPhase {
        match self {
            Self::Approve => ModSandboxQuotaReviewPhase::Approved,
            Self::Reject => ModSandboxQuotaReviewPhase::Rejected,
            Self::RequestRevision => ModSandboxQuotaReviewPhase::RevisionRequested,
            Self::Rollback => ModSandboxQuotaReviewPhase::RolledBack,
        }
    }
}

/// 两阶段决策状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxQuotaReviewPhase {
    Idle,
    Previewed,
    AwaitingConfirmation,
    Approved,
    Rejected,
    RevisionRequested,
    RolledBack,
}

impl ModSandboxQuotaReviewPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Previewed => "Previewed",
            Self::AwaitingConfirmation => "AwaitingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::RevisionRequested => "RevisionRequested",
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
            "RevisionRequested" => Some(Self::RevisionRequested),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 稳定排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxQuotaSortOrder {
    #[default]
    RiskDescThenDeltaAbsDescThenIdAsc,
    IdAsc,
    ModIdAscThenCategoryAscThenIdAsc,
    CategoryAscThenIdAsc,
    DeltaAbsDescThenIdAsc,
    BatchSeqAscThenIdAsc,
}

impl ModSandboxQuotaSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenDeltaAbsDescThenIdAsc => "RiskDescThenDeltaAbsDescThenIdAsc",
            Self::IdAsc => "IdAsc",
            Self::ModIdAscThenCategoryAscThenIdAsc => "ModIdAscThenCategoryAscThenIdAsc",
            Self::CategoryAscThenIdAsc => "CategoryAscThenIdAsc",
            Self::DeltaAbsDescThenIdAsc => "DeltaAbsDescThenIdAsc",
            Self::BatchSeqAscThenIdAsc => "BatchSeqAscThenIdAsc",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "RiskDescThenDeltaAbsDescThenIdAsc" => Some(Self::RiskDescThenDeltaAbsDescThenIdAsc),
            "IdAsc" => Some(Self::IdAsc),
            "ModIdAscThenCategoryAscThenIdAsc" => Some(Self::ModIdAscThenCategoryAscThenIdAsc),
            "CategoryAscThenIdAsc" => Some(Self::CategoryAscThenIdAsc),
            "DeltaAbsDescThenIdAsc" => Some(Self::DeltaAbsDescThenIdAsc),
            "BatchSeqAscThenIdAsc" => Some(Self::BatchSeqAscThenIdAsc),
            _ => None,
        }
    }
}

/// 补丁批次输入模型（与持久化存储层 `ModSandboxQuotaDeltaPatchSnapshot` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaBatchInput {
    pub batch_id: String,
    pub profile_id: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_quota_digest_blake3: String,
    pub expected_base_quota_digest_blake3: Option<String>,
    pub target_quota_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub tags: BTreeSet<String>,
    pub notes: String,
}

/// 外部/自定义风险输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaRiskInput {
    pub risk_id: String,
    pub kind: ModSandboxQuotaRiskKind,
    pub severity: ModSandboxQuotaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
}

/// 审阅批注输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaAnnotationInput {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 单条沙箱资源配额增量补丁条目输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaEntryInput {
    pub entry_id: String,
    pub batch_id: String,
    pub mod_id: String,
    pub category: ModSandboxQuotaCategory,
    pub op_kind: ModSandboxQuotaDeltaOpKind,
    pub lock_policy: ModSandboxQuotaLockPolicy,
    pub before_soft_limit: Option<u64>,
    pub after_soft_limit: Option<u64>,
    pub before_hard_limit: Option<u64>,
    pub after_hard_limit: Option<u64>,
    pub custom_global_ceiling: Option<u64>,
    pub privilege_escalation_approved: bool,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub initial_review_status: ModSandboxQuotaReviewStatus,
    pub extra_risks: Vec<ModSandboxQuotaDeltaRiskInput>,
    pub initial_annotations: Vec<ModSandboxQuotaDeltaAnnotationInput>,
}

/// 多维筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxQuotaDeltaFilter {
    pub batch_id: Option<String>,
    pub mod_id: Option<String>,
    pub category: Option<ModSandboxQuotaCategory>,
    pub op_kind: Option<ModSandboxQuotaDeltaOpKind>,
    pub lock_policy: Option<ModSandboxQuotaLockPolicy>,
    pub review_status: Option<ModSandboxQuotaReviewStatus>,
    pub min_risk_severity: Option<ModSandboxQuotaRiskSeverity>,
    pub risks_only: bool,
    pub rollback_capable_only: bool,
    pub keyword: String,
}

/// 确定性分页元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPagination {
    pub page_index: usize,
    pub page_size: usize,
    pub total_matching_items: usize,
    pub total_pages: usize,
    pub has_prev_page: bool,
    pub has_next_page: bool,
}

/// 风险标记视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaRiskFlagView {
    pub risk_id: String,
    pub kind: ModSandboxQuotaRiskKind,
    pub severity: ModSandboxQuotaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
    pub auto_detected: bool,
}

/// 审阅批注视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaAnnotationView {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 单条沙箱资源配额补丁条目视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchItemView {
    pub entry_id: String,
    pub batch_id: String,
    pub batch_snapshot_seq: u64,
    pub mod_id: String,
    pub category: ModSandboxQuotaCategory,
    pub op_kind: ModSandboxQuotaDeltaOpKind,
    pub lock_policy: ModSandboxQuotaLockPolicy,
    pub before_soft_limit: Option<u64>,
    pub after_soft_limit: Option<u64>,
    pub soft_delta: i64,
    pub before_hard_limit: Option<u64>,
    pub after_hard_limit: Option<u64>,
    pub hard_delta: i64,
    pub escalation_bps: i64,
    pub effective_ceiling: u64,
    pub delta_preview: String,
    pub privilege_escalation_approved: bool,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub review_status: ModSandboxQuotaReviewStatus,
    pub verdict: ModSandboxQuotaReviewVerdict,
    pub approve_allowed: bool,
    pub rollback_allowed: bool,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub unresolved_info_count: usize,
    pub risk_flags: Vec<ModSandboxQuotaDeltaRiskFlagView>,
    pub annotations: Vec<ModSandboxQuotaDeltaAnnotationView>,
    pub item_digest_blake3: String,
}

/// 批次聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaBatchSummaryView {
    pub batch_id: String,
    pub profile_id: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_quota_digest_blake3: String,
    pub expected_base_quota_digest_blake3: Option<String>,
    pub base_digest_matched: bool,
    pub target_quota_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub total_entries: usize,
    pub add_quota_count: usize,
    pub adjust_limit_count: usize,
    pub adjust_thresholds_count: usize,
    pub lock_policy_count: usize,
    pub unlock_policy_count: usize,
    pub remove_override_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub revision_requested_count: usize,
    pub rolled_back_count: usize,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub affected_mod_ids: Vec<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub verdict: ModSandboxQuotaReviewVerdict,
    pub batch_digest_blake3: String,
}

/// 差异聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaDiffSummaryView {
    pub add_quota_count: usize,
    pub adjust_limit_count: usize,
    pub adjust_thresholds_count: usize,
    pub lock_policy_count: usize,
    pub unlock_policy_count: usize,
    pub remove_override_count: usize,
    pub escalation_count: usize,
    pub tightening_count: usize,
    pub locked_policy_touched_count: usize,
    pub ceiling_breach_count: usize,
    pub rollback_ready_count: usize,
    pub diff_digest_blake3: String,
}

/// 单条目两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaDecisionStateView {
    pub phase: ModSandboxQuotaReviewPhase,
    pub entry_id: Option<String>,
    pub target: Option<ModSandboxQuotaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_entry_id: Option<String>,
    pub last_completed_target: Option<ModSandboxQuotaDecisionTarget>,
}

/// 批量两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaBatchDecisionStateView {
    pub phase: ModSandboxQuotaReviewPhase,
    pub entry_ids: Vec<String>,
    pub target: Option<ModSandboxQuotaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_count: usize,
    pub last_completed_target: Option<ModSandboxQuotaDecisionTarget>,
}

/// 顶层全局汇总统计（含按风险级别、资源类别与审阅状态的分组计数）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchSummary {
    pub total_batches: usize,
    pub total_entries: usize,
    pub matching_entries: usize,
    pub overall_verdict: ModSandboxQuotaReviewVerdict,
    pub verdict_ready_count: usize,
    pub verdict_warning_count: usize,
    pub verdict_blocked_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub revision_requested_count: usize,
    pub rolled_back_count: usize,
    pub category_cpu_budget_count: usize,
    pub category_frame_slice_count: usize,
    pub category_memory_bytes_count: usize,
    pub category_file_handles_count: usize,
    pub category_concurrent_tasks_count: usize,
    pub category_storage_bytes_count: usize,
    pub category_network_ipc_rate_count: usize,
    pub category_capability_switch_count: usize,
    pub unresolved_blocking_total: usize,
    pub unresolved_warning_total: usize,
    pub unresolved_info_total: usize,
    pub annotation_total: usize,
}

/// 完整不可变视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchView {
    pub schema_version: u32,
    pub view_revision: u64,
    pub state_digest_blake3: String,
    pub filter: ModSandboxQuotaDeltaFilter,
    pub sort_order: ModSandboxQuotaSortOrder,
    pub pagination: ModSandboxQuotaDeltaPagination,
    pub summary: ModSandboxQuotaDeltaPatchSummary,
    pub diff_summary: ModSandboxQuotaDeltaDiffSummaryView,
    pub batches: Vec<ModSandboxQuotaDeltaBatchSummaryView>,
    pub items: Vec<ModSandboxQuotaDeltaPatchItemView>,
    pub selected_entry_id: Option<String>,
    pub selected_detail: Option<ModSandboxQuotaDeltaPatchItemView>,
    pub decision_state: ModSandboxQuotaDeltaDecisionStateView,
    pub batch_decision_state: ModSandboxQuotaDeltaBatchDecisionStateView,
    pub view_digest_blake3: String,
}

/// UI 派发动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchAction {
    SetFilter {
        filter: ModSandboxQuotaDeltaFilter,
    },
    ResetFilter,
    SetSortOrder {
        sort_order: ModSandboxQuotaSortOrder,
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
        annotation: ModSandboxQuotaDeltaAnnotationInput,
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
        target: ModSandboxQuotaDecisionTarget,
        reason: Option<String>,
    },
    RequestConfirmation,
    ConfirmDecision {
        confirmation_token: String,
    },
    CancelDecision,
    PreviewBatchDecision {
        entry_ids: Vec<String>,
        target: ModSandboxQuotaDecisionTarget,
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
pub enum ModSandboxQuotaDeltaPatchIntent {
    CommitDecision {
        entry_id: String,
        batch_id: String,
        mod_id: String,
        category: ModSandboxQuotaCategory,
        decision: ModSandboxQuotaDecisionTarget,
        reason: Option<String>,
        item_digest_blake3: String,
        confirmation_token: String,
        view_revision: u64,
    },
    CommitBatchDecision {
        entry_ids: Vec<String>,
        decision: ModSandboxQuotaDecisionTarget,
        reason: Option<String>,
        confirmation_token: String,
        view_revision: u64,
    },
}

/// 动作执行回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchActionOutcome {
    pub view_revision: u64,
    pub phase: ModSandboxQuotaReviewPhase,
    pub batch_phase: ModSandboxQuotaReviewPhase,
    pub confirmation_token: Option<String>,
    pub batch_confirmation_token: Option<String>,
    pub emitted_intent: Option<ModSandboxQuotaDeltaPatchIntent>,
}

/// 视图模型错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchError {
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
        actual: ModSandboxQuotaReviewPhase,
    },
    InvalidConfirmationToken {
        expected: String,
        provided: String,
    },
}

impl fmt::Display for ModSandboxQuotaDeltaPatchError {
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
            Self::InvalidPagination { page_size } => write!(
                f,
                "invalid pagination page_size={page_size} (expected 1..={MOD_SANDBOX_QUOTA_DELTA_MAX_PAGE_SIZE})"
            ),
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
            Self::InvalidPhaseTransition { expected, actual } => write!(
                f,
                "invalid phase transition: expected {expected}, actual {}",
                actual.as_str()
            ),
            Self::InvalidConfirmationToken { expected, provided } => write!(
                f,
                "confirmation token mismatch: expected {expected}, provided {provided}"
            ),
        }
    }
}

impl std::error::Error for ModSandboxQuotaDeltaPatchError {}

/// 严格 JSON/RON 编解码与防篡改校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchCodecError {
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

impl fmt::Display for ModSandboxQuotaDeltaPatchCodecError {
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

impl std::error::Error for ModSandboxQuotaDeltaPatchCodecError {}

#[derive(Debug, Clone)]
struct BatchRecord {
    batch_id: String,
    profile_id: String,
    logical_patch_version: u64,
    snapshot_seq: u64,
    base_quota_digest_blake3: String,
    expected_base_quota_digest_blake3: Option<String>,
    target_quota_digest_blake3: String,
    patch_digest_blake3: String,
    rollback_plan_available: bool,
    rollback_digest_blake3: Option<String>,
    applied_to_active: bool,
    tags: BTreeSet<String>,
    notes: String,
}

#[derive(Debug, Clone)]
struct EntryRecord {
    entry_id: String,
    batch_id: String,
    mod_id: String,
    category: ModSandboxQuotaCategory,
    op_kind: ModSandboxQuotaDeltaOpKind,
    lock_policy: ModSandboxQuotaLockPolicy,
    before_soft_limit: Option<u64>,
    after_soft_limit: Option<u64>,
    before_hard_limit: Option<u64>,
    after_hard_limit: Option<u64>,
    custom_global_ceiling: Option<u64>,
    privilege_escalation_approved: bool,
    precondition_matched: bool,
    rollback_supported: bool,
    applied_to_active: bool,
    review_status: ModSandboxQuotaReviewStatus,
    risk_flags: BTreeMap<String, ModSandboxQuotaDeltaRiskFlagView>,
    annotations: BTreeMap<String, ModSandboxQuotaDeltaAnnotationView>,
}

/// Mod 沙箱资源配额增量补丁审阅与变更批准无头视图模型。
#[derive(Debug, Clone)]
pub struct ModSandboxQuotaDeltaPatchViewModel {
    batches: BTreeMap<String, BatchRecord>,
    entries: BTreeMap<String, EntryRecord>,
    filter: ModSandboxQuotaDeltaFilter,
    sort_order: ModSandboxQuotaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_entry_id: Option<String>,
    decision_state: ModSandboxQuotaDeltaDecisionStateView,
    batch_decision_state: ModSandboxQuotaDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<ModSandboxQuotaDeltaPatchIntent>,
}

impl ModSandboxQuotaDeltaPatchViewModel {
    /// 构造确定性无头视图模型并自动运行批次/条目级配额合规与风险检测。
    #[must_use]
    pub fn new(
        batches: Vec<ModSandboxQuotaDeltaBatchInput>,
        entries: Vec<ModSandboxQuotaDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for b in batches {
            let batch_id = b.batch_id.trim().to_owned();
            if batch_id.is_empty() {
                continue;
            }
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
                    profile_id: b.profile_id.trim().to_owned(),
                    logical_patch_version: b.logical_patch_version,
                    snapshot_seq: b.snapshot_seq,
                    base_quota_digest_blake3: b.base_quota_digest_blake3.trim().to_owned(),
                    expected_base_quota_digest_blake3: b
                        .expected_base_quota_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    target_quota_digest_blake3: b.target_quota_digest_blake3.trim().to_owned(),
                    patch_digest_blake3: b.patch_digest_blake3.trim().to_owned(),
                    rollback_plan_available: b.rollback_plan_available,
                    rollback_digest_blake3: b
                        .rollback_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    applied_to_active: b.applied_to_active,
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

            let mut risk_flags = BTreeMap::new();
            for r in e.extra_risks {
                let risk_id = r.risk_id.trim().to_owned();
                if risk_id.is_empty() {
                    continue;
                }
                risk_flags.insert(
                    risk_id.clone(),
                    ModSandboxQuotaDeltaRiskFlagView {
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
                    ModSandboxQuotaDeltaAnnotationView {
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
                    category: e.category,
                    op_kind: e.op_kind,
                    lock_policy: e.lock_policy,
                    before_soft_limit: e.before_soft_limit,
                    after_soft_limit: e.after_soft_limit,
                    before_hard_limit: e.before_hard_limit,
                    after_hard_limit: e.after_hard_limit,
                    custom_global_ceiling: e.custom_global_ceiling,
                    privilege_escalation_approved: e.privilege_escalation_approved,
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
            filter: ModSandboxQuotaDeltaFilter::default(),
            sort_order: ModSandboxQuotaSortOrder::default(),
            page_index: 0,
            page_size: MOD_SANDBOX_QUOTA_DELTA_DEFAULT_PAGE_SIZE,
            selected_entry_id,
            decision_state: ModSandboxQuotaDeltaDecisionStateView {
                phase: ModSandboxQuotaReviewPhase::Idle,
                entry_id: None,
                target: None,
                reason: None,
                confirmation_token: None,
                last_completed_entry_id: None,
                last_completed_target: None,
            },
            batch_decision_state: ModSandboxQuotaDeltaBatchDecisionStateView {
                phase: ModSandboxQuotaReviewPhase::Idle,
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
    pub fn pending_intents(&self) -> &[ModSandboxQuotaDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空待提交意图列表。
    pub fn drain_pending_intents(&mut self) -> Vec<ModSandboxQuotaDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前状态的确定性 BLAKE3 摘要（输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_STATE_DIGEST_DOMAIN);
        h.write_u32(MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);

        h.write_u64(self.batches.len() as u64);
        for b in self.batches.values() {
            hash_str(&mut h, &b.batch_id);
            hash_str(&mut h, &b.profile_id);
            h.write_u64(b.logical_patch_version);
            h.write_u64(b.snapshot_seq);
            hash_str(&mut h, &b.base_quota_digest_blake3);
            hash_opt_str(&mut h, b.expected_base_quota_digest_blake3.as_deref());
            hash_str(&mut h, &b.target_quota_digest_blake3);
            hash_str(&mut h, &b.patch_digest_blake3);
            h.write_bool(b.rollback_plan_available);
            hash_opt_str(&mut h, b.rollback_digest_blake3.as_deref());
            h.write_bool(b.applied_to_active);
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
            hash_str(&mut h, e.category.as_str());
            hash_str(&mut h, e.op_kind.as_str());
            hash_str(&mut h, e.lock_policy.as_str());
            hash_opt_u64(&mut h, e.before_soft_limit);
            hash_opt_u64(&mut h, e.after_soft_limit);
            hash_opt_u64(&mut h, e.before_hard_limit);
            hash_opt_u64(&mut h, e.after_hard_limit);
            hash_opt_u64(&mut h, e.custom_global_ceiling);
            h.write_bool(e.privilege_escalation_approved);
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
        action: ModSandboxQuotaDeltaPatchAction,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchError> {
        let _ = self.dispatch(action)?;
        Ok(self)
    }

    /// 派发 UI 审阅或审批动作并推进状态机。
    pub fn dispatch(
        &mut self,
        action: ModSandboxQuotaDeltaPatchAction,
    ) -> Result<ModSandboxQuotaDeltaPatchActionOutcome, ModSandboxQuotaDeltaPatchError> {
        let mut emitted_intent = None;

        match action {
            ModSandboxQuotaDeltaPatchAction::SetFilter { filter } => {
                self.filter = ModSandboxQuotaDeltaFilter {
                    batch_id: filter
                        .batch_id
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    mod_id: filter
                        .mod_id
                        .map(|s| canonical_mod_id(&s))
                        .filter(|s| !s.is_empty()),
                    category: filter.category,
                    op_kind: filter.op_kind,
                    lock_policy: filter.lock_policy,
                    review_status: filter.review_status,
                    min_risk_severity: filter.min_risk_severity,
                    risks_only: filter.risks_only,
                    rollback_capable_only: filter.rollback_capable_only,
                    keyword: filter.keyword.trim().to_owned(),
                };
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::ResetFilter => {
                self.filter = ModSandboxQuotaDeltaFilter::default();
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::SetSortOrder { sort_order } => {
                self.sort_order = sort_order;
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::SetPagination {
                page_index,
                page_size,
            } => {
                if page_size == 0 || page_size > MOD_SANDBOX_QUOTA_DELTA_MAX_PAGE_SIZE {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidPagination { page_size });
                }
                self.page_index = page_index;
                self.page_size = page_size;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::SelectEntry { entry_id } => {
                if let Some(ref id) = entry_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: id.clone(),
                    });
                }
                self.selected_entry_id = entry_id;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::UpsertAnnotation {
                entry_id,
                annotation,
            } => {
                let ann_id = annotation.annotation_id.trim().to_owned();
                let author = annotation.author.trim().to_owned();
                let body = annotation.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidAnnotation {
                        reason: "annotation_id, author and body must be non-empty".to_owned(),
                    });
                }
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                entry.annotations.insert(
                    ann_id.clone(),
                    ModSandboxQuotaDeltaAnnotationView {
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
            ModSandboxQuotaDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                if entry.annotations.remove(&annotation_id).is_none() {
                    return Err(ModSandboxQuotaDeltaPatchError::AnnotationNotFound {
                        entry_id,
                        annotation_id,
                    });
                }
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::SetRiskResolved {
                entry_id,
                risk_id,
                resolved,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                let flag = entry.risk_flags.get_mut(&risk_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::RiskNotFound {
                        entry_id: entry_id.clone(),
                        risk_id: risk_id.clone(),
                    }
                })?;
                flag.resolved = resolved;
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::PreviewDecision {
                entry_id,
                target,
                reason,
            } => {
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                self.selected_entry_id = Some(entry_id.clone());
                self.decision_state.phase = ModSandboxQuotaReviewPhase::Previewed;
                self.decision_state.entry_id = Some(entry_id);
                self.decision_state.target = Some(target);
                self.decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::RequestConfirmation => {
                if self.decision_state.phase != ModSandboxQuotaReviewPhase::Previewed {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.decision_state.phase,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                let item_view = self.build_item_view(entry);
                self.view_revision = self.view_revision.saturating_add(1);
                self.decision_state.phase = ModSandboxQuotaReviewPhase::AwaitingConfirmation;
                self.decision_state.confirmation_token = None;

                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_mod_sandbox_quota_delta_decision_token(
                    &entry_id,
                    &item_view.item_digest_blake3,
                    target,
                    &state_digest_without_tok,
                );
                self.decision_state.confirmation_token = Some(token);
            }
            ModSandboxQuotaDeltaPatchAction::ConfirmDecision { confirmation_token } => {
                if self.decision_state.phase != ModSandboxQuotaReviewPhase::AwaitingConfirmation {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.decision_state.phase,
                    });
                }
                let expected = self.decision_state.confirmation_token.clone().ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;

                let (batch_id, mod_id, category, item_digest) = {
                    let entry = self.entries.get(&entry_id).ok_or_else(|| {
                        ModSandboxQuotaDeltaPatchError::EntryNotFound {
                            entry_id: entry_id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                    let view = self.build_item_view(entry);
                    (
                        entry.batch_id.clone(),
                        entry.mod_id.clone(),
                        entry.category,
                        view.item_digest_blake3,
                    )
                };

                if let Some(entry) = self.entries.get_mut(&entry_id) {
                    entry.review_status = target.to_review_status();
                    if target == ModSandboxQuotaDecisionTarget::Rollback {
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

                let intent = ModSandboxQuotaDeltaPatchIntent::CommitDecision {
                    entry_id,
                    batch_id,
                    mod_id,
                    category,
                    decision: target,
                    reason,
                    item_digest_blake3: item_digest,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            ModSandboxQuotaDeltaPatchAction::CancelDecision => {
                self.decision_state.phase = ModSandboxQuotaReviewPhase::Idle;
                self.decision_state.entry_id = None;
                self.decision_state.target = None;
                self.decision_state.reason = None;
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::PreviewBatchDecision {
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
                    return Err(ModSandboxQuotaDeltaPatchError::EmptyBatchSelection);
                }
                for id in &unique_ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModSandboxQuotaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.batch_decision_state.phase = ModSandboxQuotaReviewPhase::Previewed;
                self.batch_decision_state.entry_ids = unique_ids.into_iter().collect();
                self.batch_decision_state.target = Some(target);
                self.batch_decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            ModSandboxQuotaDeltaPatchAction::RequestBatchConfirmation => {
                if self.batch_decision_state.phase != ModSandboxQuotaReviewPhase::Previewed {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(ModSandboxQuotaDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModSandboxQuotaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.view_revision = self.view_revision.saturating_add(1);
                self.batch_decision_state.phase = ModSandboxQuotaReviewPhase::AwaitingConfirmation;
                self.batch_decision_state.confirmation_token = None;

                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_mod_sandbox_quota_delta_batch_token(
                    &ids,
                    target,
                    &state_digest_without_tok,
                );
                self.batch_decision_state.confirmation_token = Some(token);
            }
            ModSandboxQuotaDeltaPatchAction::ConfirmBatchDecision { confirmation_token } => {
                if self.batch_decision_state.phase
                    != ModSandboxQuotaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let expected = self.batch_decision_state.confirmation_token.clone().ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(ModSandboxQuotaDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(ModSandboxQuotaDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        ModSandboxQuotaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                for id in &ids {
                    if let Some(entry) = self.entries.get_mut(id) {
                        entry.review_status = target.to_review_status();
                        if target == ModSandboxQuotaDecisionTarget::Rollback {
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

                let intent = ModSandboxQuotaDeltaPatchIntent::CommitBatchDecision {
                    entry_ids: ids,
                    decision: target,
                    reason,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            ModSandboxQuotaDeltaPatchAction::CancelBatchDecision => {
                self.batch_decision_state.phase = ModSandboxQuotaReviewPhase::Idle;
                self.batch_decision_state.entry_ids.clear();
                self.batch_decision_state.target = None;
                self.batch_decision_state.reason = None;
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
        }

        Ok(ModSandboxQuotaDeltaPatchActionOutcome {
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
    pub fn snapshot(&self) -> ModSandboxQuotaDeltaPatchView {
        let state_digest_blake3 = self.state_digest_blake3();

        let all_items: Vec<ModSandboxQuotaDeltaPatchItemView> = self
            .entries
            .values()
            .map(|e| self.build_item_view(e))
            .collect();

        let mut batches_sorted: Vec<&BatchRecord> = self.batches.values().collect();
        batches_sorted.sort_by(|a, b| {
            a.snapshot_seq
                .cmp(&b.snapshot_seq)
                .then_with(|| a.batch_id.cmp(&b.batch_id))
        });

        let batches: Vec<ModSandboxQuotaDeltaBatchSummaryView> = batches_sorted
            .into_iter()
            .map(|b| build_batch_summary_view(b, &all_items))
            .collect();

        let diff_summary = build_diff_summary_view(&all_items, &self.batches);

        let mut filtered: Vec<ModSandboxQuotaDeltaPatchItemView> = all_items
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

        let pagination = ModSandboxQuotaDeltaPagination {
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

        let mut view = ModSandboxQuotaDeltaPatchView {
            schema_version: MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION,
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
        if self.decision_state.phase == ModSandboxQuotaReviewPhase::AwaitingConfirmation {
            self.decision_state.phase = ModSandboxQuotaReviewPhase::Previewed;
            self.decision_state.confirmation_token = None;
        }
        if self.batch_decision_state.phase == ModSandboxQuotaReviewPhase::AwaitingConfirmation {
            self.batch_decision_state.phase = ModSandboxQuotaReviewPhase::Previewed;
            self.batch_decision_state.confirmation_token = None;
        }
    }

    fn validate_entry_decision(
        &self,
        entry: &EntryRecord,
        target: ModSandboxQuotaDecisionTarget,
    ) -> Result<(), ModSandboxQuotaDeltaPatchError> {
        match target {
            ModSandboxQuotaDecisionTarget::Approve => {
                let blocking = count_unresolved_by_severity(
                    entry.risk_flags.values(),
                    ModSandboxQuotaRiskSeverity::Blocking,
                );
                if blocking > 0 {
                    return Err(ModSandboxQuotaDeltaPatchError::ApproveBlocked {
                        entry_id: entry.entry_id.clone(),
                        unresolved_blocking_count: blocking,
                    });
                }
            }
            ModSandboxQuotaDecisionTarget::Rollback => {
                if !self.is_rollback_allowed(entry) {
                    return Err(ModSandboxQuotaDeltaPatchError::RollbackNotAvailable {
                        entry_id: entry.entry_id.clone(),
                    });
                }
            }
            ModSandboxQuotaDecisionTarget::Reject
            | ModSandboxQuotaDecisionTarget::RequestRevision => {}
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

    fn build_item_view(&self, entry: &EntryRecord) -> ModSandboxQuotaDeltaPatchItemView {
        let batch_snapshot_seq = self
            .batches
            .get(&entry.batch_id)
            .map_or(0, |b| b.snapshot_seq);

        let soft_delta = compute_signed_delta(entry.before_soft_limit, entry.after_soft_limit);
        let hard_delta = compute_signed_delta(entry.before_hard_limit, entry.after_hard_limit);
        let escalation_bps =
            compute_escalation_bps(entry.before_hard_limit, entry.after_hard_limit);
        let effective_ceiling = effective_global_ceiling(entry);
        let delta_preview = format_delta_preview(entry);

        let mut risk_flags: Vec<ModSandboxQuotaDeltaRiskFlagView> =
            entry.risk_flags.values().cloned().collect();
        risk_flags.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.resolved.cmp(&b.resolved))
                .then_with(|| a.risk_id.cmp(&b.risk_id))
        });

        let mut annotations: Vec<ModSandboxQuotaDeltaAnnotationView> =
            entry.annotations.values().cloned().collect();
        annotations.sort_by(|a, b| {
            a.logical_tick
                .cmp(&b.logical_tick)
                .then_with(|| a.annotation_id.cmp(&b.annotation_id))
        });

        let unresolved_blocking_count =
            count_unresolved_by_severity(risk_flags.iter(), ModSandboxQuotaRiskSeverity::Blocking);
        let unresolved_warning_count =
            count_unresolved_by_severity(risk_flags.iter(), ModSandboxQuotaRiskSeverity::Warning);
        let unresolved_info_count =
            count_unresolved_by_severity(risk_flags.iter(), ModSandboxQuotaRiskSeverity::Info);

        let verdict = if unresolved_blocking_count > 0 {
            ModSandboxQuotaReviewVerdict::Blocked
        } else if unresolved_warning_count > 0 {
            ModSandboxQuotaReviewVerdict::ReadyWithWarnings
        } else {
            ModSandboxQuotaReviewVerdict::Ready
        };

        let approve_allowed = unresolved_blocking_count == 0;
        let rollback_allowed = self.is_rollback_allowed(entry);

        let mut item = ModSandboxQuotaDeltaPatchItemView {
            entry_id: entry.entry_id.clone(),
            batch_id: entry.batch_id.clone(),
            batch_snapshot_seq,
            mod_id: entry.mod_id.clone(),
            category: entry.category,
            op_kind: entry.op_kind,
            lock_policy: entry.lock_policy,
            before_soft_limit: entry.before_soft_limit,
            after_soft_limit: entry.after_soft_limit,
            soft_delta,
            before_hard_limit: entry.before_hard_limit,
            after_hard_limit: entry.after_hard_limit,
            hard_delta,
            escalation_bps,
            effective_ceiling,
            delta_preview,
            privilege_escalation_approved: entry.privilege_escalation_approved,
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
pub fn compute_mod_sandbox_quota_delta_decision_token(
    entry_id: &str,
    item_digest_blake3: &str,
    target: ModSandboxQuotaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_TOKEN_DOMAIN);
    hash_str(&mut h, entry_id);
    hash_str(&mut h, item_digest_blake3);
    hash_str(&mut h, target.as_str());
    hash_str(&mut h, state_digest_blake3);
    hash_to_hex(&h.finalize())
}

/// 计算批量两阶段确认令牌（按条目 ID 去重升序规范化，输入顺序无关）。
#[must_use]
pub fn compute_mod_sandbox_quota_delta_batch_token(
    entry_ids: &[String],
    target: ModSandboxQuotaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let canonical_ids: BTreeSet<&str> = entry_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_BATCH_TOKEN_DOMAIN);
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
pub fn format_mod_sandbox_quota_delta_patch_summary(
    view: &ModSandboxQuotaDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_quota_delta_patch_summary_into(view, &mut out);
    out
}

/// 复用缓冲区导出人类可读规范 LF 文本摘要。
pub fn format_mod_sandbox_quota_delta_patch_summary_into(
    view: &ModSandboxQuotaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ModSandboxQuotaDeltaPatchView v{} rev={} verdict={} batches={} entries={}/{}",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str(),
        view.summary.total_batches,
        view.summary.matching_entries,
        view.summary.total_entries
    );
    let _ = writeln!(
        out,
        "  status: pending={} approved={} rejected={} revision_requested={} rolled_back={}",
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.revision_requested_count,
        view.summary.rolled_back_count
    );
    let _ = writeln!(
        out,
        "  categories: cpu={} frame={} mem={} handles={} tasks={} storage={} net_ipc={} cap={}",
        view.summary.category_cpu_budget_count,
        view.summary.category_frame_slice_count,
        view.summary.category_memory_bytes_count,
        view.summary.category_file_handles_count,
        view.summary.category_concurrent_tasks_count,
        view.summary.category_storage_bytes_count,
        view.summary.category_network_ipc_rate_count,
        view.summary.category_capability_switch_count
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
        "  diff: add={} adjust={} thresholds={} lock={} unlock={} remove={} escalate={} tighten={} ceiling_breach={}",
        view.diff_summary.add_quota_count,
        view.diff_summary.adjust_limit_count,
        view.diff_summary.adjust_thresholds_count,
        view.diff_summary.lock_policy_count,
        view.diff_summary.unlock_policy_count,
        view.diff_summary.remove_override_count,
        view.diff_summary.escalation_count,
        view.diff_summary.tightening_count,
        view.diff_summary.ceiling_breach_count
    );
    let _ = writeln!(out, "  digest: {}", view.view_digest_blake3);
}

/// 导出规范 LF JSON 字符串。
#[must_use]
pub fn format_mod_sandbox_quota_delta_patch_view_json(
    view: &ModSandboxQuotaDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_quota_delta_patch_view_json_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF JSON 字符串。
pub fn format_mod_sandbox_quota_delta_patch_view_json_into(
    view: &ModSandboxQuotaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_json(view, out);
    out.push('\n');
}

/// 导出规范 LF RON 字符串。
#[must_use]
pub fn format_mod_sandbox_quota_delta_patch_view_ron(
    view: &ModSandboxQuotaDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_quota_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF RON 字符串。
pub fn format_mod_sandbox_quota_delta_patch_view_ron_into(
    view: &ModSandboxQuotaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_ron(view, out);
    out.push('\n');
}

/// 严格反序列化 JSON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_mod_sandbox_quota_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModSandboxQuotaDeltaPatchView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Json);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

/// 严格反序列化 RON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_mod_sandbox_quota_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModSandboxQuotaDeltaPatchView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Ron);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

// ---------------------------------------------------------------------------
// 自动风险与合规检测引擎
// ---------------------------------------------------------------------------

fn canonical_mod_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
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

fn effective_global_ceiling(entry: &EntryRecord) -> u64 {
    entry
        .custom_global_ceiling
        .unwrap_or_else(|| entry.category.global_hard_ceiling())
}

fn compute_signed_delta(before: Option<u64>, after: Option<u64>) -> i64 {
    match (before, after) {
        (Some(b), Some(a)) => {
            let diff = i128::from(a) - i128::from(b);
            diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        }
        (None, Some(a)) => i128::from(a).min(i128::from(i64::MAX)) as i64,
        (Some(b), None) => (-i128::from(b)).max(i128::from(i64::MIN)) as i64,
        (None, None) => 0,
    }
}

fn compute_escalation_bps(before: Option<u64>, after: Option<u64>) -> i64 {
    match (before, after) {
        (Some(b), Some(a)) if b > 0 => {
            let diff = i128::from(a) - i128::from(b);
            let scaled = diff.saturating_mul(i128::from(MOD_SANDBOX_QUOTA_DELTA_BPS_SCALE));
            let bps = scaled / i128::from(b);
            bps.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        }
        (Some(0), Some(a)) if a > 0 => MOD_SANDBOX_QUOTA_DELTA_ESCALATION_BLOCK_BPS,
        _ => 0,
    }
}

fn format_delta_preview(entry: &EntryRecord) -> String {
    let unit = entry.category.unit_str();
    let hard_part = match (entry.before_hard_limit, entry.after_hard_limit) {
        (None, Some(a)) => format!("hard:none->{a}{unit}"),
        (Some(b), None) => format!("hard:{b}{unit}->removed"),
        (Some(b), Some(a)) if b == a => format!("hard:{b}{unit}(unchanged)"),
        (Some(b), Some(a)) => {
            let delta = compute_signed_delta(Some(b), Some(a));
            if delta > 0 {
                format!("hard:{b}->{a}{unit}(+{delta})")
            } else {
                format!("hard:{b}->{a}{unit}({delta})")
            }
        }
        (None, None) => "hard:none".to_owned(),
    };
    let soft_part = match (entry.before_soft_limit, entry.after_soft_limit) {
        (None, None) => String::new(),
        (None, Some(a)) => format!(",soft:none->{a}{unit}"),
        (Some(b), None) => format!(",soft:{b}{unit}->removed"),
        (Some(b), Some(a)) if b == a => format!(",soft:{b}{unit}"),
        (Some(b), Some(a)) => {
            let delta = compute_signed_delta(Some(b), Some(a));
            if delta > 0 {
                format!(",soft:{b}->{a}{unit}(+{delta})")
            } else {
                format!(",soft:{b}->{a}{unit}({delta})")
            }
        }
    };
    format!(
        "{}:{}:{hard_part}{soft_part}",
        entry.op_kind.as_str(),
        entry.category.as_str()
    )
}

fn detect_and_attach_auto_risks(
    batches: &BTreeMap<String, BatchRecord>,
    entries: &mut BTreeMap<String, EntryRecord>,
) {
    let mut by_batch_anchor: BTreeMap<(String, String, ModSandboxQuotaCategory), Vec<String>> =
        BTreeMap::new();
    for (entry_id, entry) in entries.iter() {
        by_batch_anchor
            .entry((entry.batch_id.clone(), entry.mod_id.clone(), entry.category))
            .or_default()
            .push(entry_id.clone());
    }

    // 1. 单条目规则检测
    for entry in entries.values_mut() {
        let batch = batches.get(&entry.batch_id);
        let ceiling = effective_global_ceiling(entry);

        // 1a. 基线摘要漂移 / 前置条件不匹配
        let batch_base_mismatch = batch.is_some_and(|b| {
            b.expected_base_quota_digest_blake3
                .as_ref()
                .is_some_and(|exp| exp != &b.base_quota_digest_blake3)
        });
        if !entry.precondition_matched || batch_base_mismatch {
            insert_auto_risk(
                entry,
                "auto:base_digest_mismatch",
                ModSandboxQuotaRiskKind::BaseDigestMismatch,
                ModSandboxQuotaRiskSeverity::Blocking,
                "E_QUOTA_BASE_DRIFT",
                if batch_base_mismatch {
                    "批次基线配额摘要与期望基线不匹配，存在前置状态漂移"
                } else {
                    "条目前置条件校验失败，当前生效沙箱配额已偏离补丁基线"
                },
            );
        }

        // 1b. 非法 Mod ID 或孤立批次锚点
        if !is_valid_mod_id(&entry.mod_id) {
            insert_auto_risk(
                entry,
                "auto:invalid_mod_id",
                ModSandboxQuotaRiskKind::DuplicateOrOrphanAnchor,
                ModSandboxQuotaRiskSeverity::Blocking,
                "E_QUOTA_INVALID_MOD_ID",
                "目标 Mod ID 不符合规范（需 2..=64 位小写字母、数字或 ._-）",
            );
        }
        if batch.is_none() {
            insert_auto_risk(
                entry,
                "auto:orphan_batch_anchor",
                ModSandboxQuotaRiskKind::DuplicateOrOrphanAnchor,
                ModSandboxQuotaRiskSeverity::Blocking,
                "E_QUOTA_ORPHAN_BATCH",
                "条目引用的补丁批次不存在，属于孤立配额补丁锚点",
            );
        }

        // 1c. 越权修改已锁定/不可变配额项
        let limits_changed = entry.before_hard_limit != entry.after_hard_limit
            || entry.before_soft_limit != entry.after_soft_limit;
        match entry.lock_policy {
            ModSandboxQuotaLockPolicy::ImmutableCore => {
                if entry.op_kind != ModSandboxQuotaDeltaOpKind::LockPolicy || limits_changed {
                    insert_auto_risk(
                        entry,
                        "auto:immutable_core_policy",
                        ModSandboxQuotaRiskKind::LockedPolicyTampering,
                        ModSandboxQuotaRiskSeverity::Blocking,
                        "E_QUOTA_IMMUTABLE_CORE",
                        "尝试修改或解锁核心不可变（ImmutableCore）沙箱配额项，已触发阻塞级保护",
                    );
                }
            }
            ModSandboxQuotaLockPolicy::PolicyLocked => {
                if matches!(
                    entry.op_kind,
                    ModSandboxQuotaDeltaOpKind::UnlockPolicy
                        | ModSandboxQuotaDeltaOpKind::RemoveOverride
                ) || limits_changed
                {
                    insert_auto_risk(
                        entry,
                        "auto:policy_locked_tampering",
                        ModSandboxQuotaRiskKind::LockedPolicyTampering,
                        ModSandboxQuotaRiskSeverity::Blocking,
                        "E_QUOTA_POLICY_LOCKED",
                        "配额项当前处于锁定策略（PolicyLocked），越权调整、解锁或移除已被阻断",
                    );
                }
            }
            ModSandboxQuotaLockPolicy::Unlocked => {}
        }

        // 1d. 非法零值或软上限高于硬上限
        if entry.op_kind != ModSandboxQuotaDeltaOpKind::RemoveOverride {
            if matches!(
                entry.op_kind,
                ModSandboxQuotaDeltaOpKind::AddQuota
                    | ModSandboxQuotaDeltaOpKind::AdjustLimit
                    | ModSandboxQuotaDeltaOpKind::AdjustSoftHardThresholds
            ) && entry.after_hard_limit.is_none()
            {
                insert_auto_risk(
                    entry,
                    "auto:missing_after_hard_limit",
                    ModSandboxQuotaRiskKind::InvalidZeroOrBounds,
                    ModSandboxQuotaRiskSeverity::Blocking,
                    "E_QUOTA_MISSING_LIMIT",
                    "新增或调整配额操作缺少目标硬上限值（after_hard_limit）",
                );
            }

            if entry.category != ModSandboxQuotaCategory::CapabilitySwitch
                && (entry.after_hard_limit == Some(0) || entry.after_soft_limit == Some(0))
            {
                insert_auto_risk(
                    entry,
                    "auto:invalid_zero_quota",
                    ModSandboxQuotaRiskKind::InvalidZeroOrBounds,
                    ModSandboxQuotaRiskSeverity::Blocking,
                    "E_QUOTA_ZERO_LIMIT",
                    "数值型资源配额不允许设置为 0，请使用禁用/移除覆盖操作或合法正整数",
                );
            }

            if let (Some(soft), Some(hard)) = (entry.after_soft_limit, entry.after_hard_limit)
                && soft > hard
            {
                insert_auto_risk(
                    entry,
                    "auto:soft_exceeds_hard",
                    ModSandboxQuotaRiskKind::InvalidZeroOrBounds,
                    ModSandboxQuotaRiskSeverity::Blocking,
                    "E_QUOTA_SOFT_EXCEEDS_HARD",
                    &format!("目标软上限（{soft}）高于目标硬上限（{hard}），违反配额边界不变式"),
                );
            }
        }

        // 1e. 突破全局硬上限
        let hard_breach = entry.after_hard_limit.is_some_and(|v| v > ceiling);
        let soft_breach = entry.after_soft_limit.is_some_and(|v| v > ceiling);
        if hard_breach || soft_breach {
            let observed = entry
                .after_hard_limit
                .unwrap_or(0)
                .max(entry.after_soft_limit.unwrap_or(0));
            insert_auto_risk(
                entry,
                "auto:hard_ceiling_exceeded",
                ModSandboxQuotaRiskKind::HardCeilingExceeded,
                ModSandboxQuotaRiskSeverity::Blocking,
                "E_QUOTA_HARD_CEILING_EXCEEDED",
                &format!(
                    "目标配额值（{observed} {}）超出全局硬上限（{ceiling} {}）",
                    entry.category.unit_str(),
                    entry.category.unit_str()
                ),
            );
        }

        // 1f. 高危提权扩容检测（权限开关开启或大幅扩容）
        if entry.category == ModSandboxQuotaCategory::CapabilitySwitch {
            let enabling = entry.before_hard_limit.unwrap_or(0) == 0
                && entry.after_hard_limit.unwrap_or(0) > 0;
            if enabling && !entry.privilege_escalation_approved {
                insert_auto_risk(
                    entry,
                    "auto:capability_escalation",
                    ModSandboxQuotaRiskKind::HighRiskEscalation,
                    ModSandboxQuotaRiskSeverity::Blocking,
                    "E_QUOTA_CAPABILITY_ESCALATION",
                    "开启高危沙箱能力开关未获提权前置批准，已触发阻塞级拦截",
                );
            }
        } else {
            let bps = compute_escalation_bps(entry.before_hard_limit, entry.after_hard_limit);
            if bps >= MOD_SANDBOX_QUOTA_DELTA_ESCALATION_BLOCK_BPS
                && !entry.privilege_escalation_approved
            {
                insert_auto_risk(
                    entry,
                    "auto:high_risk_escalation",
                    ModSandboxQuotaRiskKind::HighRiskEscalation,
                    ModSandboxQuotaRiskSeverity::Blocking,
                    "E_QUOTA_HIGH_RISK_ESCALATION",
                    &format!("配额硬上限增幅达 +{bps} bps（>= +200%），未附带高危提权前置批准"),
                );
            } else if bps >= MOD_SANDBOX_QUOTA_DELTA_ESCALATION_WARN_BPS {
                insert_auto_risk(
                    entry,
                    "auto:escalation_warning",
                    ModSandboxQuotaRiskKind::HighRiskEscalation,
                    ModSandboxQuotaRiskSeverity::Warning,
                    "W_QUOTA_ESCALATION_REVIEW",
                    &format!("配额硬上限上调幅度达 +{bps} bps（>= +50%），请人工复核容量预算"),
                );
            }
        }

        // 1g. 移除覆盖项提示（Info 级别）
        if entry.op_kind == ModSandboxQuotaDeltaOpKind::RemoveOverride
            && entry.lock_policy == ModSandboxQuotaLockPolicy::Unlocked
        {
            insert_auto_risk(
                entry,
                "auto:override_removed_info",
                ModSandboxQuotaRiskKind::Custom,
                ModSandboxQuotaRiskSeverity::Info,
                "I_QUOTA_OVERRIDE_REMOVED",
                "移除自定义配额覆盖项后将回退至沙箱默认基线配额",
            );
        }

        // 1h. 缺失回滚计划
        let batch_has_rollback = batch.is_some_and(|b| b.rollback_plan_available);
        if !entry.rollback_supported || !batch_has_rollback {
            insert_auto_risk(
                entry,
                "auto:missing_rollback_plan",
                ModSandboxQuotaRiskKind::MissingRollbackPlan,
                ModSandboxQuotaRiskSeverity::Warning,
                "W_QUOTA_NO_ROLLBACK",
                "当前批次或条目未附带可用回滚计划，应用后将无法一键回滚",
            );
        }
    }

    // 2. 同批次跨条目重复 (mod_id, category) 锚点检测
    for ((_batch_id, mod_id, category), eids) in &by_batch_anchor {
        if eids.len() > 1 {
            for eid in eids {
                if let Some(entry) = entries.get_mut(eid) {
                    insert_auto_risk(
                        entry,
                        "auto:duplicate_quota_anchor",
                        ModSandboxQuotaRiskKind::DuplicateOrOrphanAnchor,
                        ModSandboxQuotaRiskSeverity::Blocking,
                        "E_QUOTA_DUPLICATE_ANCHOR",
                        &format!(
                            "同批次中存在重复的配额补丁锚点: {mod_id} / {}",
                            category.as_str()
                        ),
                    );
                }
            }
        }
    }
}

fn insert_auto_risk(
    entry: &mut EntryRecord,
    risk_id: &str,
    kind: ModSandboxQuotaRiskKind,
    severity: ModSandboxQuotaRiskSeverity,
    code: &str,
    detail: &str,
) {
    entry
        .risk_flags
        .entry(risk_id.to_owned())
        .or_insert_with(|| ModSandboxQuotaDeltaRiskFlagView {
            risk_id: risk_id.to_owned(),
            kind,
            severity,
            code: code.to_owned(),
            detail: detail.to_owned(),
            resolved: false,
            auto_detected: true,
        });
}

fn count_unresolved_by_severity<'a>(
    flags: impl Iterator<Item = &'a ModSandboxQuotaDeltaRiskFlagView>,
    severity: ModSandboxQuotaRiskSeverity,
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
    all_items: &[ModSandboxQuotaDeltaPatchItemView],
) -> ModSandboxQuotaDeltaBatchSummaryView {
    let mut total_entries = 0usize;
    let mut add_quota_count = 0usize;
    let mut adjust_limit_count = 0usize;
    let mut adjust_thresholds_count = 0usize;
    let mut lock_policy_count = 0usize;
    let mut unlock_policy_count = 0usize;
    let mut remove_override_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut revision_requested_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut unresolved_blocking_count = 0usize;
    let mut unresolved_warning_count = 0usize;
    let mut affected_mods = BTreeSet::new();

    for item in all_items.iter().filter(|i| i.batch_id == batch.batch_id) {
        total_entries += 1;
        affected_mods.insert(item.mod_id.clone());
        match item.op_kind {
            ModSandboxQuotaDeltaOpKind::AddQuota => add_quota_count += 1,
            ModSandboxQuotaDeltaOpKind::AdjustLimit => adjust_limit_count += 1,
            ModSandboxQuotaDeltaOpKind::AdjustSoftHardThresholds => adjust_thresholds_count += 1,
            ModSandboxQuotaDeltaOpKind::LockPolicy => lock_policy_count += 1,
            ModSandboxQuotaDeltaOpKind::UnlockPolicy => unlock_policy_count += 1,
            ModSandboxQuotaDeltaOpKind::RemoveOverride => remove_override_count += 1,
        }
        match item.review_status {
            ModSandboxQuotaReviewStatus::Pending => pending_count += 1,
            ModSandboxQuotaReviewStatus::Approved => approved_count += 1,
            ModSandboxQuotaReviewStatus::Rejected => rejected_count += 1,
            ModSandboxQuotaReviewStatus::RevisionRequested => revision_requested_count += 1,
            ModSandboxQuotaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        unresolved_blocking_count += item.unresolved_blocking_count;
        unresolved_warning_count += item.unresolved_warning_count;
    }

    let base_digest_matched = batch
        .expected_base_quota_digest_blake3
        .as_ref()
        .is_none_or(|exp| exp == &batch.base_quota_digest_blake3);

    let verdict = if unresolved_blocking_count > 0 || !base_digest_matched {
        ModSandboxQuotaReviewVerdict::Blocked
    } else if unresolved_warning_count > 0 {
        ModSandboxQuotaReviewVerdict::ReadyWithWarnings
    } else {
        ModSandboxQuotaReviewVerdict::Ready
    };

    let mut view = ModSandboxQuotaDeltaBatchSummaryView {
        batch_id: batch.batch_id.clone(),
        profile_id: batch.profile_id.clone(),
        logical_patch_version: batch.logical_patch_version,
        snapshot_seq: batch.snapshot_seq,
        base_quota_digest_blake3: batch.base_quota_digest_blake3.clone(),
        expected_base_quota_digest_blake3: batch.expected_base_quota_digest_blake3.clone(),
        base_digest_matched,
        target_quota_digest_blake3: batch.target_quota_digest_blake3.clone(),
        patch_digest_blake3: batch.patch_digest_blake3.clone(),
        rollback_plan_available: batch.rollback_plan_available,
        rollback_digest_blake3: batch.rollback_digest_blake3.clone(),
        applied_to_active: batch.applied_to_active,
        total_entries,
        add_quota_count,
        adjust_limit_count,
        adjust_thresholds_count,
        lock_policy_count,
        unlock_policy_count,
        remove_override_count,
        pending_count,
        approved_count,
        rejected_count,
        revision_requested_count,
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
    all_items: &[ModSandboxQuotaDeltaPatchItemView],
    batches: &BTreeMap<String, BatchRecord>,
) -> ModSandboxQuotaDeltaDiffSummaryView {
    let mut add_quota_count = 0usize;
    let mut adjust_limit_count = 0usize;
    let mut adjust_thresholds_count = 0usize;
    let mut lock_policy_count = 0usize;
    let mut unlock_policy_count = 0usize;
    let mut remove_override_count = 0usize;
    let mut escalation_count = 0usize;
    let mut tightening_count = 0usize;
    let mut locked_policy_touched_count = 0usize;
    let mut ceiling_breach_count = 0usize;
    let mut rollback_ready_count = 0usize;

    for item in all_items {
        match item.op_kind {
            ModSandboxQuotaDeltaOpKind::AddQuota => add_quota_count += 1,
            ModSandboxQuotaDeltaOpKind::AdjustLimit => adjust_limit_count += 1,
            ModSandboxQuotaDeltaOpKind::AdjustSoftHardThresholds => adjust_thresholds_count += 1,
            ModSandboxQuotaDeltaOpKind::LockPolicy => lock_policy_count += 1,
            ModSandboxQuotaDeltaOpKind::UnlockPolicy => unlock_policy_count += 1,
            ModSandboxQuotaDeltaOpKind::RemoveOverride => remove_override_count += 1,
        }
        if item.hard_delta > 0 {
            escalation_count += 1;
        } else if item.hard_delta < 0 {
            tightening_count += 1;
        }
        if item.lock_policy != ModSandboxQuotaLockPolicy::Unlocked {
            locked_policy_touched_count += 1;
        }
        if item
            .risk_flags
            .iter()
            .any(|r| !r.resolved && r.kind == ModSandboxQuotaRiskKind::HardCeilingExceeded)
        {
            ceiling_breach_count += 1;
        }
        let batch_ready = batches
            .get(&item.batch_id)
            .is_some_and(|b| b.rollback_plan_available);
        if item.applied_to_active && item.rollback_supported && batch_ready {
            rollback_ready_count += 1;
        }
    }

    let mut diff = ModSandboxQuotaDeltaDiffSummaryView {
        add_quota_count,
        adjust_limit_count,
        adjust_thresholds_count,
        lock_policy_count,
        unlock_policy_count,
        remove_override_count,
        escalation_count,
        tightening_count,
        locked_policy_touched_count,
        ceiling_breach_count,
        rollback_ready_count,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
    diff
}

fn build_global_summary(
    batches: &BTreeMap<String, BatchRecord>,
    all_items: &[ModSandboxQuotaDeltaPatchItemView],
    matching_entries: usize,
) -> ModSandboxQuotaDeltaPatchSummary {
    let mut verdict_ready_count = 0usize;
    let mut verdict_warning_count = 0usize;
    let mut verdict_blocked_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut revision_requested_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut category_cpu_budget_count = 0usize;
    let mut category_frame_slice_count = 0usize;
    let mut category_memory_bytes_count = 0usize;
    let mut category_file_handles_count = 0usize;
    let mut category_concurrent_tasks_count = 0usize;
    let mut category_storage_bytes_count = 0usize;
    let mut category_network_ipc_rate_count = 0usize;
    let mut category_capability_switch_count = 0usize;
    let mut unresolved_blocking_total = 0usize;
    let mut unresolved_warning_total = 0usize;
    let mut unresolved_info_total = 0usize;
    let mut annotation_total = 0usize;

    for item in all_items {
        match item.verdict {
            ModSandboxQuotaReviewVerdict::Ready => verdict_ready_count += 1,
            ModSandboxQuotaReviewVerdict::ReadyWithWarnings => verdict_warning_count += 1,
            ModSandboxQuotaReviewVerdict::Blocked => verdict_blocked_count += 1,
        }
        match item.review_status {
            ModSandboxQuotaReviewStatus::Pending => pending_count += 1,
            ModSandboxQuotaReviewStatus::Approved => approved_count += 1,
            ModSandboxQuotaReviewStatus::Rejected => rejected_count += 1,
            ModSandboxQuotaReviewStatus::RevisionRequested => revision_requested_count += 1,
            ModSandboxQuotaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        match item.category {
            ModSandboxQuotaCategory::CpuBudgetUs => category_cpu_budget_count += 1,
            ModSandboxQuotaCategory::FrameSliceUs => category_frame_slice_count += 1,
            ModSandboxQuotaCategory::MemoryBytes => category_memory_bytes_count += 1,
            ModSandboxQuotaCategory::FileHandles => category_file_handles_count += 1,
            ModSandboxQuotaCategory::ConcurrentTasks => category_concurrent_tasks_count += 1,
            ModSandboxQuotaCategory::StorageBytes => category_storage_bytes_count += 1,
            ModSandboxQuotaCategory::NetworkIpcRate => category_network_ipc_rate_count += 1,
            ModSandboxQuotaCategory::CapabilitySwitch => category_capability_switch_count += 1,
        }
        unresolved_blocking_total += item.unresolved_blocking_count;
        unresolved_warning_total += item.unresolved_warning_count;
        unresolved_info_total += item.unresolved_info_count;
        annotation_total += item.annotations.len();
    }

    let any_batch_base_mismatch = batches.values().any(|b| {
        b.expected_base_quota_digest_blake3
            .as_ref()
            .is_some_and(|exp| exp != &b.base_quota_digest_blake3)
    });

    let overall_verdict = if unresolved_blocking_total > 0 || any_batch_base_mismatch {
        ModSandboxQuotaReviewVerdict::Blocked
    } else if unresolved_warning_total > 0 {
        ModSandboxQuotaReviewVerdict::ReadyWithWarnings
    } else {
        ModSandboxQuotaReviewVerdict::Ready
    };

    ModSandboxQuotaDeltaPatchSummary {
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
        revision_requested_count,
        rolled_back_count,
        category_cpu_budget_count,
        category_frame_slice_count,
        category_memory_bytes_count,
        category_file_handles_count,
        category_concurrent_tasks_count,
        category_storage_bytes_count,
        category_network_ipc_rate_count,
        category_capability_switch_count,
        unresolved_blocking_total,
        unresolved_warning_total,
        unresolved_info_total,
        annotation_total,
    }
}

fn matches_filter(
    item: &ModSandboxQuotaDeltaPatchItemView,
    filter: &ModSandboxQuotaDeltaFilter,
) -> bool {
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
    if let Some(cat) = filter.category
        && item.category != cat
    {
        return false;
    }
    if let Some(op) = filter.op_kind
        && item.op_kind != op
    {
        return false;
    }
    if let Some(lock) = filter.lock_policy
        && item.lock_policy != lock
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
    if filter.risks_only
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
                .category
                .as_str()
                .to_ascii_lowercase()
                .contains(&needle)
            || item.delta_preview.to_ascii_lowercase().contains(&needle);
        let in_risks = item.risk_flags.iter().any(|r| {
            r.code.to_ascii_lowercase().contains(&needle)
                || r.detail.to_ascii_lowercase().contains(&needle)
        });
        let in_annotations = item.annotations.iter().any(|a| {
            a.author.to_ascii_lowercase().contains(&needle)
                || a.body.to_ascii_lowercase().contains(&needle)
        });
        if !(in_basic || in_risks || in_annotations) {
            return false;
        }
    }
    true
}

fn compare_items(
    a: &ModSandboxQuotaDeltaPatchItemView,
    b: &ModSandboxQuotaDeltaPatchItemView,
    order: ModSandboxQuotaSortOrder,
) -> Ordering {
    match order {
        ModSandboxQuotaSortOrder::RiskDescThenDeltaAbsDescThenIdAsc => b
            .unresolved_blocking_count
            .cmp(&a.unresolved_blocking_count)
            .then_with(|| b.unresolved_warning_count.cmp(&a.unresolved_warning_count))
            .then_with(|| {
                b.hard_delta
                    .unsigned_abs()
                    .cmp(&a.hard_delta.unsigned_abs())
            })
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModSandboxQuotaSortOrder::IdAsc => a.entry_id.cmp(&b.entry_id),
        ModSandboxQuotaSortOrder::ModIdAscThenCategoryAscThenIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModSandboxQuotaSortOrder::CategoryAscThenIdAsc => a
            .category
            .cmp(&b.category)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModSandboxQuotaSortOrder::DeltaAbsDescThenIdAsc => b
            .hard_delta
            .unsigned_abs()
            .cmp(&a.hard_delta.unsigned_abs())
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModSandboxQuotaSortOrder::BatchSeqAscThenIdAsc => a
            .batch_snapshot_seq
            .cmp(&b.batch_snapshot_seq)
            .then_with(|| a.batch_id.cmp(&b.batch_id))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
    }
}

fn compute_item_digest(item: &ModSandboxQuotaDeltaPatchItemView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_ITEM_DIGEST_DOMAIN);
    hash_str(&mut h, &item.entry_id);
    hash_str(&mut h, &item.batch_id);
    h.write_u64(item.batch_snapshot_seq);
    hash_str(&mut h, &item.mod_id);
    hash_str(&mut h, item.category.as_str());
    hash_str(&mut h, item.op_kind.as_str());
    hash_str(&mut h, item.lock_policy.as_str());
    hash_opt_u64(&mut h, item.before_soft_limit);
    hash_opt_u64(&mut h, item.after_soft_limit);
    h.write_i64(item.soft_delta);
    hash_opt_u64(&mut h, item.before_hard_limit);
    hash_opt_u64(&mut h, item.after_hard_limit);
    h.write_i64(item.hard_delta);
    h.write_i64(item.escalation_bps);
    h.write_u64(item.effective_ceiling);
    hash_str(&mut h, &item.delta_preview);
    h.write_bool(item.privilege_escalation_approved);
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

fn compute_batch_digest(batch: &ModSandboxQuotaDeltaBatchSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_BATCH_DIGEST_DOMAIN);
    hash_str(&mut h, &batch.batch_id);
    hash_str(&mut h, &batch.profile_id);
    h.write_u64(batch.logical_patch_version);
    h.write_u64(batch.snapshot_seq);
    hash_str(&mut h, &batch.base_quota_digest_blake3);
    hash_opt_str(&mut h, batch.expected_base_quota_digest_blake3.as_deref());
    h.write_bool(batch.base_digest_matched);
    hash_str(&mut h, &batch.target_quota_digest_blake3);
    hash_str(&mut h, &batch.patch_digest_blake3);
    h.write_bool(batch.rollback_plan_available);
    hash_opt_str(&mut h, batch.rollback_digest_blake3.as_deref());
    h.write_bool(batch.applied_to_active);
    h.write_u64(batch.total_entries as u64);
    h.write_u64(batch.add_quota_count as u64);
    h.write_u64(batch.adjust_limit_count as u64);
    h.write_u64(batch.adjust_thresholds_count as u64);
    h.write_u64(batch.lock_policy_count as u64);
    h.write_u64(batch.unlock_policy_count as u64);
    h.write_u64(batch.remove_override_count as u64);
    h.write_u64(batch.pending_count as u64);
    h.write_u64(batch.approved_count as u64);
    h.write_u64(batch.rejected_count as u64);
    h.write_u64(batch.revision_requested_count as u64);
    h.write_u64(batch.rolled_back_count as u64);
    h.write_u64(batch.unresolved_blocking_count as u64);
    h.write_u64(batch.unresolved_warning_count as u64);
    hash_str_slice(&mut h, &batch.affected_mod_ids);
    hash_str_slice(&mut h, &batch.tags);
    hash_str(&mut h, &batch.notes);
    hash_str(&mut h, batch.verdict.as_str());
    hash_to_hex(&h.finalize())
}

fn compute_diff_digest(diff: &ModSandboxQuotaDeltaDiffSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_DIFF_DIGEST_DOMAIN);
    h.write_u64(diff.add_quota_count as u64);
    h.write_u64(diff.adjust_limit_count as u64);
    h.write_u64(diff.adjust_thresholds_count as u64);
    h.write_u64(diff.lock_policy_count as u64);
    h.write_u64(diff.unlock_policy_count as u64);
    h.write_u64(diff.remove_override_count as u64);
    h.write_u64(diff.escalation_count as u64);
    h.write_u64(diff.tightening_count as u64);
    h.write_u64(diff.locked_policy_touched_count as u64);
    h.write_u64(diff.ceiling_breach_count as u64);
    h.write_u64(diff.rollback_ready_count as u64);
    hash_to_hex(&h.finalize())
}

fn compute_view_digest(view: &ModSandboxQuotaDeltaPatchView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_VIEW_DIGEST_DOMAIN);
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
    h.write_u64(view.summary.revision_requested_count as u64);
    h.write_u64(view.summary.rolled_back_count as u64);
    h.write_u64(view.summary.category_cpu_budget_count as u64);
    h.write_u64(view.summary.category_frame_slice_count as u64);
    h.write_u64(view.summary.category_memory_bytes_count as u64);
    h.write_u64(view.summary.category_file_handles_count as u64);
    h.write_u64(view.summary.category_concurrent_tasks_count as u64);
    h.write_u64(view.summary.category_storage_bytes_count as u64);
    h.write_u64(view.summary.category_network_ipc_rate_count as u64);
    h.write_u64(view.summary.category_capability_switch_count as u64);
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

fn hash_opt_u64(h: &mut Blake3Hasher, v: Option<u64>) {
    match v {
        Some(n) => {
            h.write_bool(true);
            h.write_u64(n);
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

fn hash_filter(h: &mut Blake3Hasher, f: &ModSandboxQuotaDeltaFilter) {
    hash_opt_str(h, f.batch_id.as_deref());
    hash_opt_str(h, f.mod_id.as_deref());
    hash_opt_str(h, f.category.map(ModSandboxQuotaCategory::as_str));
    hash_opt_str(h, f.op_kind.map(ModSandboxQuotaDeltaOpKind::as_str));
    hash_opt_str(h, f.lock_policy.map(ModSandboxQuotaLockPolicy::as_str));
    hash_opt_str(h, f.review_status.map(ModSandboxQuotaReviewStatus::as_str));
    hash_opt_str(
        h,
        f.min_risk_severity.map(ModSandboxQuotaRiskSeverity::as_str),
    );
    h.write_bool(f.risks_only);
    h.write_bool(f.rollback_capable_only);
    hash_str(h, &f.keyword);
}

fn hash_decision_state(h: &mut Blake3Hasher, d: &ModSandboxQuotaDeltaDecisionStateView) {
    hash_str(h, d.phase.as_str());
    hash_opt_str(h, d.entry_id.as_deref());
    hash_opt_str(h, d.target.map(ModSandboxQuotaDecisionTarget::as_str));
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    hash_opt_str(h, d.last_completed_entry_id.as_deref());
    hash_opt_str(
        h,
        d.last_completed_target
            .map(ModSandboxQuotaDecisionTarget::as_str),
    );
}

fn hash_batch_decision_state(h: &mut Blake3Hasher, d: &ModSandboxQuotaDeltaBatchDecisionStateView) {
    hash_str(h, d.phase.as_str());
    hash_str_slice(h, &d.entry_ids);
    hash_opt_str(h, d.target.map(ModSandboxQuotaDecisionTarget::as_str));
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    h.write_u64(d.last_completed_count as u64);
    hash_opt_str(
        h,
        d.last_completed_target
            .map(ModSandboxQuotaDecisionTarget::as_str),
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

fn write_json_opt_u64(v: Option<u64>, out: &mut String) {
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

fn write_filter_json(f: &ModSandboxQuotaDeltaFilter, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",\"mod_id\":");
    write_json_opt_str(f.mod_id.as_deref(), out);
    out.push_str(",\"category\":");
    write_json_opt_str(f.category.map(ModSandboxQuotaCategory::as_str), out);
    out.push_str(",\"op_kind\":");
    write_json_opt_str(f.op_kind.map(ModSandboxQuotaDeltaOpKind::as_str), out);
    out.push_str(",\"lock_policy\":");
    write_json_opt_str(f.lock_policy.map(ModSandboxQuotaLockPolicy::as_str), out);
    out.push_str(",\"review_status\":");
    write_json_opt_str(
        f.review_status.map(ModSandboxQuotaReviewStatus::as_str),
        out,
    );
    out.push_str(",\"min_risk_severity\":");
    write_json_opt_str(
        f.min_risk_severity.map(ModSandboxQuotaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",\"risks_only\":{},\"rollback_capable_only\":{},\"keyword\":",
        f.risks_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push('}');
}

fn write_pagination_json(p: &ModSandboxQuotaDeltaPagination, out: &mut String) {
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

fn write_summary_json(s: &ModSandboxQuotaDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "{{\"total_batches\":{},\"total_entries\":{},\"matching_entries\":{},\"overall_verdict\":",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",\"verdict_ready_count\":{},\"verdict_warning_count\":{},\"verdict_blocked_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"revision_requested_count\":{},\"rolled_back_count\":{},\"category_cpu_budget_count\":{},\"category_frame_slice_count\":{},\"category_memory_bytes_count\":{},\"category_file_handles_count\":{},\"category_concurrent_tasks_count\":{},\"category_storage_bytes_count\":{},\"category_network_ipc_rate_count\":{},\"category_capability_switch_count\":{},\"unresolved_blocking_total\":{},\"unresolved_warning_total\":{},\"unresolved_info_total\":{},\"annotation_total\":{}}}",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.revision_requested_count,
        s.rolled_back_count,
        s.category_cpu_budget_count,
        s.category_frame_slice_count,
        s.category_memory_bytes_count,
        s.category_file_handles_count,
        s.category_concurrent_tasks_count,
        s.category_storage_bytes_count,
        s.category_network_ipc_rate_count,
        s.category_capability_switch_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_json(d: &ModSandboxQuotaDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"add_quota_count\":{},\"adjust_limit_count\":{},\"adjust_thresholds_count\":{},\"lock_policy_count\":{},\"unlock_policy_count\":{},\"remove_override_count\":{},\"escalation_count\":{},\"tightening_count\":{},\"locked_policy_touched_count\":{},\"ceiling_breach_count\":{},\"rollback_ready_count\":{},\"diff_digest_blake3\":",
        d.add_quota_count,
        d.adjust_limit_count,
        d.adjust_thresholds_count,
        d.lock_policy_count,
        d.unlock_policy_count,
        d.remove_override_count,
        d.escalation_count,
        d.tightening_count,
        d.locked_policy_touched_count,
        d.ceiling_breach_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push('}');
}

fn write_batch_json(b: &ModSandboxQuotaDeltaBatchSummaryView, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_str(&b.batch_id, out);
    out.push_str(",\"profile_id\":");
    write_json_str(&b.profile_id, out);
    let _ = write!(
        out,
        ",\"logical_patch_version\":{},\"snapshot_seq\":{},\"base_quota_digest_blake3\":",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_quota_digest_blake3, out);
    out.push_str(",\"expected_base_quota_digest_blake3\":");
    write_json_opt_str(b.expected_base_quota_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"base_digest_matched\":{},\"target_quota_digest_blake3\":",
        b.base_digest_matched
    );
    write_json_str(&b.target_quota_digest_blake3, out);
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
        ",\"applied_to_active\":{},\"total_entries\":{},\"add_quota_count\":{},\"adjust_limit_count\":{},\"adjust_thresholds_count\":{},\"lock_policy_count\":{},\"unlock_policy_count\":{},\"remove_override_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"revision_requested_count\":{},\"rolled_back_count\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"affected_mod_ids\":",
        b.applied_to_active,
        b.total_entries,
        b.add_quota_count,
        b.adjust_limit_count,
        b.adjust_thresholds_count,
        b.lock_policy_count,
        b.unlock_policy_count,
        b.remove_override_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.revision_requested_count,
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

fn write_risk_flag_json(r: &ModSandboxQuotaDeltaRiskFlagView, out: &mut String) {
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

fn write_annotation_json(a: &ModSandboxQuotaDeltaAnnotationView, out: &mut String) {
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

fn write_item_json(item: &ModSandboxQuotaDeltaPatchItemView, out: &mut String) {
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
    out.push_str(",\"category\":");
    write_json_str(item.category.as_str(), out);
    out.push_str(",\"op_kind\":");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",\"lock_policy\":");
    write_json_str(item.lock_policy.as_str(), out);
    out.push_str(",\"before_soft_limit\":");
    write_json_opt_u64(item.before_soft_limit, out);
    out.push_str(",\"after_soft_limit\":");
    write_json_opt_u64(item.after_soft_limit, out);
    let _ = write!(
        out,
        ",\"soft_delta\":{},\"before_hard_limit\":",
        item.soft_delta
    );
    write_json_opt_u64(item.before_hard_limit, out);
    out.push_str(",\"after_hard_limit\":");
    write_json_opt_u64(item.after_hard_limit, out);
    let _ = write!(
        out,
        ",\"hard_delta\":{},\"escalation_bps\":{},\"effective_ceiling\":{},\"delta_preview\":",
        item.hard_delta, item.escalation_bps, item.effective_ceiling
    );
    write_json_str(&item.delta_preview, out);
    let _ = write!(
        out,
        ",\"privilege_escalation_approved\":{},\"precondition_matched\":{},\"rollback_supported\":{},\"applied_to_active\":{},\"review_status\":",
        item.privilege_escalation_approved,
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

fn write_decision_state_json(d: &ModSandboxQuotaDeltaDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_id\":");
    write_json_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",\"target\":");
    write_json_opt_str(d.target.map(ModSandboxQuotaDecisionTarget::as_str), out);
    out.push_str(",\"reason\":");
    write_json_opt_str(d.reason.as_deref(), out);
    out.push_str(",\"confirmation_token\":");
    write_json_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",\"last_completed_entry_id\":");
    write_json_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",\"last_completed_target\":");
    write_json_opt_str(
        d.last_completed_target
            .map(ModSandboxQuotaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_batch_decision_state_json(
    d: &ModSandboxQuotaDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_ids\":");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",\"target\":");
    write_json_opt_str(d.target.map(ModSandboxQuotaDecisionTarget::as_str), out);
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
            .map(ModSandboxQuotaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_view_json(view: &ModSandboxQuotaDeltaPatchView, out: &mut String) {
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
    for (idx, i) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_json(i, out);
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

fn write_ron_opt_u64(v: Option<u64>, out: &mut String) {
    match v {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_filter_ron(f: &ModSandboxQuotaDeltaFilter, out: &mut String) {
    out.push_str("(batch_id:");
    write_ron_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",mod_id:");
    write_ron_opt_str(f.mod_id.as_deref(), out);
    out.push_str(",category:");
    write_ron_opt_str(f.category.map(ModSandboxQuotaCategory::as_str), out);
    out.push_str(",op_kind:");
    write_ron_opt_str(f.op_kind.map(ModSandboxQuotaDeltaOpKind::as_str), out);
    out.push_str(",lock_policy:");
    write_ron_opt_str(f.lock_policy.map(ModSandboxQuotaLockPolicy::as_str), out);
    out.push_str(",review_status:");
    write_ron_opt_str(
        f.review_status.map(ModSandboxQuotaReviewStatus::as_str),
        out,
    );
    out.push_str(",min_risk_severity:");
    write_ron_opt_str(
        f.min_risk_severity.map(ModSandboxQuotaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",risks_only:{},rollback_capable_only:{},keyword:",
        f.risks_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push(')');
}

fn write_pagination_ron(p: &ModSandboxQuotaDeltaPagination, out: &mut String) {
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

fn write_summary_ron(s: &ModSandboxQuotaDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "(total_batches:{},total_entries:{},matching_entries:{},overall_verdict:",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",verdict_ready_count:{},verdict_warning_count:{},verdict_blocked_count:{},pending_count:{},approved_count:{},rejected_count:{},revision_requested_count:{},rolled_back_count:{},category_cpu_budget_count:{},category_frame_slice_count:{},category_memory_bytes_count:{},category_file_handles_count:{},category_concurrent_tasks_count:{},category_storage_bytes_count:{},category_network_ipc_rate_count:{},category_capability_switch_count:{},unresolved_blocking_total:{},unresolved_warning_total:{},unresolved_info_total:{},annotation_total:{})",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.revision_requested_count,
        s.rolled_back_count,
        s.category_cpu_budget_count,
        s.category_frame_slice_count,
        s.category_memory_bytes_count,
        s.category_file_handles_count,
        s.category_concurrent_tasks_count,
        s.category_storage_bytes_count,
        s.category_network_ipc_rate_count,
        s.category_capability_switch_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_ron(d: &ModSandboxQuotaDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "(add_quota_count:{},adjust_limit_count:{},adjust_thresholds_count:{},lock_policy_count:{},unlock_policy_count:{},remove_override_count:{},escalation_count:{},tightening_count:{},locked_policy_touched_count:{},ceiling_breach_count:{},rollback_ready_count:{},diff_digest_blake3:",
        d.add_quota_count,
        d.adjust_limit_count,
        d.adjust_thresholds_count,
        d.lock_policy_count,
        d.unlock_policy_count,
        d.remove_override_count,
        d.escalation_count,
        d.tightening_count,
        d.locked_policy_touched_count,
        d.ceiling_breach_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push(')');
}

fn write_batch_ron(b: &ModSandboxQuotaDeltaBatchSummaryView, out: &mut String) {
    out.push_str("(batch_id:");
    write_json_str(&b.batch_id, out);
    out.push_str(",profile_id:");
    write_json_str(&b.profile_id, out);
    let _ = write!(
        out,
        ",logical_patch_version:{},snapshot_seq:{},base_quota_digest_blake3:",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_quota_digest_blake3, out);
    out.push_str(",expected_base_quota_digest_blake3:");
    write_ron_opt_str(b.expected_base_quota_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",base_digest_matched:{},target_quota_digest_blake3:",
        b.base_digest_matched
    );
    write_json_str(&b.target_quota_digest_blake3, out);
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
        ",applied_to_active:{},total_entries:{},add_quota_count:{},adjust_limit_count:{},adjust_thresholds_count:{},lock_policy_count:{},unlock_policy_count:{},remove_override_count:{},pending_count:{},approved_count:{},rejected_count:{},revision_requested_count:{},rolled_back_count:{},unresolved_blocking_count:{},unresolved_warning_count:{},affected_mod_ids:",
        b.applied_to_active,
        b.total_entries,
        b.add_quota_count,
        b.adjust_limit_count,
        b.adjust_thresholds_count,
        b.lock_policy_count,
        b.unlock_policy_count,
        b.remove_override_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.revision_requested_count,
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

fn write_risk_flag_ron(r: &ModSandboxQuotaDeltaRiskFlagView, out: &mut String) {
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

fn write_annotation_ron(a: &ModSandboxQuotaDeltaAnnotationView, out: &mut String) {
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

fn write_item_ron(item: &ModSandboxQuotaDeltaPatchItemView, out: &mut String) {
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
    out.push_str(",category:");
    write_json_str(item.category.as_str(), out);
    out.push_str(",op_kind:");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",lock_policy:");
    write_json_str(item.lock_policy.as_str(), out);
    out.push_str(",before_soft_limit:");
    write_ron_opt_u64(item.before_soft_limit, out);
    out.push_str(",after_soft_limit:");
    write_ron_opt_u64(item.after_soft_limit, out);
    let _ = write!(out, ",soft_delta:{},before_hard_limit:", item.soft_delta);
    write_ron_opt_u64(item.before_hard_limit, out);
    out.push_str(",after_hard_limit:");
    write_ron_opt_u64(item.after_hard_limit, out);
    let _ = write!(
        out,
        ",hard_delta:{},escalation_bps:{},effective_ceiling:{},delta_preview:",
        item.hard_delta, item.escalation_bps, item.effective_ceiling
    );
    write_json_str(&item.delta_preview, out);
    let _ = write!(
        out,
        ",privilege_escalation_approved:{},precondition_matched:{},rollback_supported:{},applied_to_active:{},review_status:",
        item.privilege_escalation_approved,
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

fn write_decision_state_ron(d: &ModSandboxQuotaDeltaDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_id:");
    write_ron_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",target:");
    write_ron_opt_str(d.target.map(ModSandboxQuotaDecisionTarget::as_str), out);
    out.push_str(",reason:");
    write_ron_opt_str(d.reason.as_deref(), out);
    out.push_str(",confirmation_token:");
    write_ron_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",last_completed_entry_id:");
    write_ron_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",last_completed_target:");
    write_ron_opt_str(
        d.last_completed_target
            .map(ModSandboxQuotaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_batch_decision_state_ron(
    d: &ModSandboxQuotaDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_ids:");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",target:");
    write_ron_opt_str(d.target.map(ModSandboxQuotaDecisionTarget::as_str), out);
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
            .map(ModSandboxQuotaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_view_ron(view: &ModSandboxQuotaDeltaPatchView, out: &mut String) {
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
    for (idx, i) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_ron(i, out);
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
// 严格 JSON/RON 解析器（零浮点、零外部依赖、拒绝未知/重复/缺失字段）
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

    fn expect_eof(&mut self) -> Result<(), ModSandboxQuotaDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "trailing characters after root value".to_owned(),
            });
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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

    fn parse_keyword_or_option(
        &mut self,
    ) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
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
                    return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `)` to close Some(...)".to_owned(),
                    });
                }
                self.pos += 1;
                return Ok(inner);
            }
        }
        Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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

    fn parse_string(&mut self) -> Result<String, ModSandboxQuotaDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
                    return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
                            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "truncated unicode escape".to_owned(),
                            });
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            ModSandboxQuotaDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode escape".to_owned(),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            ModSandboxQuotaDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode scalar".to_owned(),
                            }
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                            offset: self.pos - 1,
                            message: "unsupported escape sequence".to_owned(),
                        });
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                    ModSandboxQuotaDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "invalid utf-8".to_owned(),
                    }
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
            offset: start,
            message: "unterminated string literal".to_owned(),
        })
    }

    fn parse_int(&mut self) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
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
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected integer digits".to_owned(),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ModSandboxQuotaDeltaPatchCodecError::FloatForbidden { offset: start });
        }
        let slice = &self.src[start..self.pos];
        let parsed =
            slice
                .parse::<i128>()
                .map_err(|_| ModSandboxQuotaDeltaPatchCodecError::Syntax {
                    offset: start,
                    message: "integer literal out of range".to_owned(),
                })?;
        Ok(StrictValue::Int(parsed))
    }

    fn parse_array(&mut self) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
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
                    return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
    ) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
        if self.peek() != Some(open) {
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
                return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
                    return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or closing delimiter in struct".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_ron_ident(&mut self) -> Result<String, ModSandboxQuotaDeltaPatchCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModSandboxQuotaDeltaPatchCodecError::Syntax {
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
    ) -> Result<Self, ModSandboxQuotaDeltaPatchCodecError> {
        let StrictValue::Map(entries) = value else {
            return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
                field: struct_name.to_owned(),
                message: "expected object/struct".to_owned(),
            });
        };
        let mut fields = BTreeMap::new();
        for (k, v) in entries {
            if fields.contains_key(&k) {
                return Err(ModSandboxQuotaDeltaPatchCodecError::DuplicateField {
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
    ) -> Result<StrictValue, ModSandboxQuotaDeltaPatchCodecError> {
        self.fields
            .remove(field)
            .ok_or(ModSandboxQuotaDeltaPatchCodecError::MissingField {
                struct_name: self.struct_name,
                field,
            })
    }

    fn finish(self) -> Result<(), ModSandboxQuotaDeltaPatchCodecError> {
        if let Some((unknown, _)) = self.fields.into_iter().next() {
            return Err(ModSandboxQuotaDeltaPatchCodecError::UnknownField {
                struct_name: self.struct_name,
                field: unknown,
            });
        }
        Ok(())
    }
}

fn as_bool(field: &str, v: StrictValue) -> Result<bool, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Bool(b) => Ok(b),
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected bool".to_owned(),
        }),
    }
}

fn as_u32(field: &str, v: StrictValue) -> Result<u32, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u32::try_from(n).map_err(|_| ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "u32 out of range".to_owned(),
            })
        }
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u32 integer".to_owned(),
        }),
    }
}

fn as_u64(field: &str, v: StrictValue) -> Result<u64, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u64::try_from(n).map_err(|_| ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "u64 out of range".to_owned(),
            })
        }
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u64 integer".to_owned(),
        }),
    }
}

fn as_opt_u64(
    field: &str,
    v: StrictValue,
) -> Result<Option<u64>, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => as_u64(field, other).map(Some),
    }
}

fn as_i64(field: &str, v: StrictValue) -> Result<i64, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            i64::try_from(n).map_err(|_| ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "i64 out of range".to_owned(),
            })
        }
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected i64 integer".to_owned(),
        }),
    }
}

fn as_usize(field: &str, v: StrictValue) -> Result<usize, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            usize::try_from(n).map_err(|_| ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "usize out of range".to_owned(),
            })
        }
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected usize integer".to_owned(),
        }),
    }
}

fn as_str(field: &str, v: StrictValue) -> Result<String, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Str(s) => Ok(s),
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected string".to_owned(),
        }),
    }
}

fn as_opt_str(
    field: &str,
    v: StrictValue,
) -> Result<Option<String>, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        StrictValue::Str(s) => Ok(Some(s)),
        _ => Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected optional string".to_owned(),
        }),
    }
}

fn as_str_vec(
    field: &str,
    v: StrictValue,
) -> Result<Vec<String>, ModSandboxQuotaDeltaPatchCodecError> {
    let StrictValue::Array(items) = v else {
        return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected string array".to_owned(),
        });
    };
    items.into_iter().map(|i| as_str(field, i)).collect()
}

fn parse_enum<T>(
    field: &str,
    v: StrictValue,
    parse: fn(&str) -> Option<T>,
) -> Result<T, ModSandboxQuotaDeltaPatchCodecError> {
    let raw = as_str(field, v)?;
    parse(&raw).ok_or_else(|| ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
        field: field.to_owned(),
        message: format!("unknown enum variant `{raw}`"),
    })
}

fn parse_opt_enum<T>(
    field: &str,
    v: StrictValue,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, ModSandboxQuotaDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => parse_enum(field, other, parse).map(Some),
    }
}

fn decode_filter(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaFilter, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaFilter", v)?;
    let filter = ModSandboxQuotaDeltaFilter {
        batch_id: as_opt_str("batch_id", obj.take("batch_id")?)?,
        mod_id: as_opt_str("mod_id", obj.take("mod_id")?)?,
        category: parse_opt_enum(
            "category",
            obj.take("category")?,
            ModSandboxQuotaCategory::from_str,
        )?,
        op_kind: parse_opt_enum(
            "op_kind",
            obj.take("op_kind")?,
            ModSandboxQuotaDeltaOpKind::from_str,
        )?,
        lock_policy: parse_opt_enum(
            "lock_policy",
            obj.take("lock_policy")?,
            ModSandboxQuotaLockPolicy::from_str,
        )?,
        review_status: parse_opt_enum(
            "review_status",
            obj.take("review_status")?,
            ModSandboxQuotaReviewStatus::from_str,
        )?,
        min_risk_severity: parse_opt_enum(
            "min_risk_severity",
            obj.take("min_risk_severity")?,
            ModSandboxQuotaRiskSeverity::from_str,
        )?,
        risks_only: as_bool("risks_only", obj.take("risks_only")?)?,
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
) -> Result<ModSandboxQuotaDeltaPagination, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaPagination", v)?;
    let p = ModSandboxQuotaDeltaPagination {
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
) -> Result<ModSandboxQuotaDeltaPatchSummary, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaPatchSummary", v)?;
    let s = ModSandboxQuotaDeltaPatchSummary {
        total_batches: as_usize("total_batches", obj.take("total_batches")?)?,
        total_entries: as_usize("total_entries", obj.take("total_entries")?)?,
        matching_entries: as_usize("matching_entries", obj.take("matching_entries")?)?,
        overall_verdict: parse_enum(
            "overall_verdict",
            obj.take("overall_verdict")?,
            ModSandboxQuotaReviewVerdict::from_str,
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
        revision_requested_count: as_usize(
            "revision_requested_count",
            obj.take("revision_requested_count")?,
        )?,
        rolled_back_count: as_usize("rolled_back_count", obj.take("rolled_back_count")?)?,
        category_cpu_budget_count: as_usize(
            "category_cpu_budget_count",
            obj.take("category_cpu_budget_count")?,
        )?,
        category_frame_slice_count: as_usize(
            "category_frame_slice_count",
            obj.take("category_frame_slice_count")?,
        )?,
        category_memory_bytes_count: as_usize(
            "category_memory_bytes_count",
            obj.take("category_memory_bytes_count")?,
        )?,
        category_file_handles_count: as_usize(
            "category_file_handles_count",
            obj.take("category_file_handles_count")?,
        )?,
        category_concurrent_tasks_count: as_usize(
            "category_concurrent_tasks_count",
            obj.take("category_concurrent_tasks_count")?,
        )?,
        category_storage_bytes_count: as_usize(
            "category_storage_bytes_count",
            obj.take("category_storage_bytes_count")?,
        )?,
        category_network_ipc_rate_count: as_usize(
            "category_network_ipc_rate_count",
            obj.take("category_network_ipc_rate_count")?,
        )?,
        category_capability_switch_count: as_usize(
            "category_capability_switch_count",
            obj.take("category_capability_switch_count")?,
        )?,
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
) -> Result<ModSandboxQuotaDeltaDiffSummaryView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaDiffSummaryView", v)?;
    let d = ModSandboxQuotaDeltaDiffSummaryView {
        add_quota_count: as_usize("add_quota_count", obj.take("add_quota_count")?)?,
        adjust_limit_count: as_usize("adjust_limit_count", obj.take("adjust_limit_count")?)?,
        adjust_thresholds_count: as_usize(
            "adjust_thresholds_count",
            obj.take("adjust_thresholds_count")?,
        )?,
        lock_policy_count: as_usize("lock_policy_count", obj.take("lock_policy_count")?)?,
        unlock_policy_count: as_usize("unlock_policy_count", obj.take("unlock_policy_count")?)?,
        remove_override_count: as_usize(
            "remove_override_count",
            obj.take("remove_override_count")?,
        )?,
        escalation_count: as_usize("escalation_count", obj.take("escalation_count")?)?,
        tightening_count: as_usize("tightening_count", obj.take("tightening_count")?)?,
        locked_policy_touched_count: as_usize(
            "locked_policy_touched_count",
            obj.take("locked_policy_touched_count")?,
        )?,
        ceiling_breach_count: as_usize("ceiling_breach_count", obj.take("ceiling_breach_count")?)?,
        rollback_ready_count: as_usize("rollback_ready_count", obj.take("rollback_ready_count")?)?,
        diff_digest_blake3: as_str("diff_digest_blake3", obj.take("diff_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_diff_digest(&d);
    if d.diff_digest_blake3 != expected {
        return Err(ModSandboxQuotaDeltaPatchCodecError::DigestMismatch {
            expected,
            found: d.diff_digest_blake3,
        });
    }
    Ok(d)
}

fn decode_batch(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaBatchSummaryView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaBatchSummaryView", v)?;
    let b = ModSandboxQuotaDeltaBatchSummaryView {
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        profile_id: as_str("profile_id", obj.take("profile_id")?)?,
        logical_patch_version: as_u64("logical_patch_version", obj.take("logical_patch_version")?)?,
        snapshot_seq: as_u64("snapshot_seq", obj.take("snapshot_seq")?)?,
        base_quota_digest_blake3: as_str(
            "base_quota_digest_blake3",
            obj.take("base_quota_digest_blake3")?,
        )?,
        expected_base_quota_digest_blake3: as_opt_str(
            "expected_base_quota_digest_blake3",
            obj.take("expected_base_quota_digest_blake3")?,
        )?,
        base_digest_matched: as_bool("base_digest_matched", obj.take("base_digest_matched")?)?,
        target_quota_digest_blake3: as_str(
            "target_quota_digest_blake3",
            obj.take("target_quota_digest_blake3")?,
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
        add_quota_count: as_usize("add_quota_count", obj.take("add_quota_count")?)?,
        adjust_limit_count: as_usize("adjust_limit_count", obj.take("adjust_limit_count")?)?,
        adjust_thresholds_count: as_usize(
            "adjust_thresholds_count",
            obj.take("adjust_thresholds_count")?,
        )?,
        lock_policy_count: as_usize("lock_policy_count", obj.take("lock_policy_count")?)?,
        unlock_policy_count: as_usize("unlock_policy_count", obj.take("unlock_policy_count")?)?,
        remove_override_count: as_usize(
            "remove_override_count",
            obj.take("remove_override_count")?,
        )?,
        pending_count: as_usize("pending_count", obj.take("pending_count")?)?,
        approved_count: as_usize("approved_count", obj.take("approved_count")?)?,
        rejected_count: as_usize("rejected_count", obj.take("rejected_count")?)?,
        revision_requested_count: as_usize(
            "revision_requested_count",
            obj.take("revision_requested_count")?,
        )?,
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
            ModSandboxQuotaReviewVerdict::from_str,
        )?,
        batch_digest_blake3: as_str("batch_digest_blake3", obj.take("batch_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_batch_digest(&b);
    if b.batch_digest_blake3 != expected {
        return Err(ModSandboxQuotaDeltaPatchCodecError::DigestMismatch {
            expected,
            found: b.batch_digest_blake3,
        });
    }
    Ok(b)
}

fn decode_risk_flag(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaRiskFlagView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaRiskFlagView", v)?;
    let r = ModSandboxQuotaDeltaRiskFlagView {
        risk_id: as_str("risk_id", obj.take("risk_id")?)?,
        kind: parse_enum("kind", obj.take("kind")?, ModSandboxQuotaRiskKind::from_str)?,
        severity: parse_enum(
            "severity",
            obj.take("severity")?,
            ModSandboxQuotaRiskSeverity::from_str,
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
) -> Result<ModSandboxQuotaDeltaAnnotationView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaAnnotationView", v)?;
    let a = ModSandboxQuotaDeltaAnnotationView {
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
) -> Result<ModSandboxQuotaDeltaPatchItemView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaPatchItemView", v)?;
    let StrictValue::Array(raw_risks) = obj.take("risk_flags")? else {
        return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: "risk_flags".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let mut risk_flags = Vec::with_capacity(raw_risks.len());
    for rv in raw_risks {
        risk_flags.push(decode_risk_flag(rv)?);
    }

    let StrictValue::Array(raw_anns) = obj.take("annotations")? else {
        return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: "annotations".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let mut annotations = Vec::with_capacity(raw_anns.len());
    for av in raw_anns {
        annotations.push(decode_annotation(av)?);
    }

    let item = ModSandboxQuotaDeltaPatchItemView {
        entry_id: as_str("entry_id", obj.take("entry_id")?)?,
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        batch_snapshot_seq: as_u64("batch_snapshot_seq", obj.take("batch_snapshot_seq")?)?,
        mod_id: as_str("mod_id", obj.take("mod_id")?)?,
        category: parse_enum(
            "category",
            obj.take("category")?,
            ModSandboxQuotaCategory::from_str,
        )?,
        op_kind: parse_enum(
            "op_kind",
            obj.take("op_kind")?,
            ModSandboxQuotaDeltaOpKind::from_str,
        )?,
        lock_policy: parse_enum(
            "lock_policy",
            obj.take("lock_policy")?,
            ModSandboxQuotaLockPolicy::from_str,
        )?,
        before_soft_limit: as_opt_u64("before_soft_limit", obj.take("before_soft_limit")?)?,
        after_soft_limit: as_opt_u64("after_soft_limit", obj.take("after_soft_limit")?)?,
        soft_delta: as_i64("soft_delta", obj.take("soft_delta")?)?,
        before_hard_limit: as_opt_u64("before_hard_limit", obj.take("before_hard_limit")?)?,
        after_hard_limit: as_opt_u64("after_hard_limit", obj.take("after_hard_limit")?)?,
        hard_delta: as_i64("hard_delta", obj.take("hard_delta")?)?,
        escalation_bps: as_i64("escalation_bps", obj.take("escalation_bps")?)?,
        effective_ceiling: as_u64("effective_ceiling", obj.take("effective_ceiling")?)?,
        delta_preview: as_str("delta_preview", obj.take("delta_preview")?)?,
        privilege_escalation_approved: as_bool(
            "privilege_escalation_approved",
            obj.take("privilege_escalation_approved")?,
        )?,
        precondition_matched: as_bool("precondition_matched", obj.take("precondition_matched")?)?,
        rollback_supported: as_bool("rollback_supported", obj.take("rollback_supported")?)?,
        applied_to_active: as_bool("applied_to_active", obj.take("applied_to_active")?)?,
        review_status: parse_enum(
            "review_status",
            obj.take("review_status")?,
            ModSandboxQuotaReviewStatus::from_str,
        )?,
        verdict: parse_enum(
            "verdict",
            obj.take("verdict")?,
            ModSandboxQuotaReviewVerdict::from_str,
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
        return Err(ModSandboxQuotaDeltaPatchCodecError::DigestMismatch {
            expected,
            found: item.item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_decision_state(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaDecisionStateView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaDecisionStateView", v)?;
    let d = ModSandboxQuotaDeltaDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            ModSandboxQuotaReviewPhase::from_str,
        )?,
        entry_id: as_opt_str("entry_id", obj.take("entry_id")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            ModSandboxQuotaDecisionTarget::from_str,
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
            ModSandboxQuotaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_batch_decision_state(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaBatchDecisionStateView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaBatchDecisionStateView", v)?;
    let d = ModSandboxQuotaDeltaBatchDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            ModSandboxQuotaReviewPhase::from_str,
        )?,
        entry_ids: as_str_vec("entry_ids", obj.take("entry_ids")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            ModSandboxQuotaDecisionTarget::from_str,
        )?,
        reason: as_opt_str("reason", obj.take("reason")?)?,
        confirmation_token: as_opt_str("confirmation_token", obj.take("confirmation_token")?)?,
        last_completed_count: as_usize("last_completed_count", obj.take("last_completed_count")?)?,
        last_completed_target: parse_opt_enum(
            "last_completed_target",
            obj.take("last_completed_target")?,
            ModSandboxQuotaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_view_strict(
    v: StrictValue,
) -> Result<ModSandboxQuotaDeltaPatchView, ModSandboxQuotaDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("ModSandboxQuotaDeltaPatchView", v)?;
    let schema_version = as_u32("schema_version", obj.take("schema_version")?)?;
    if schema_version != MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION {
        return Err(
            ModSandboxQuotaDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: schema_version,
                expected: MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION,
            },
        );
    }

    let StrictValue::Array(raw_batches) = obj.take("batches")? else {
        return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: "batches".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let mut batches = Vec::with_capacity(raw_batches.len());
    for bv in raw_batches {
        batches.push(decode_batch(bv)?);
    }

    let StrictValue::Array(raw_items) = obj.take("items")? else {
        return Err(ModSandboxQuotaDeltaPatchCodecError::InvalidValue {
            field: "items".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let mut items = Vec::with_capacity(raw_items.len());
    for iv in raw_items {
        items.push(decode_item(iv)?);
    }

    let selected_detail = match obj.take("selected_detail")? {
        StrictValue::Null => None,
        other => Some(decode_item(other)?),
    };

    let view = ModSandboxQuotaDeltaPatchView {
        schema_version,
        view_revision: as_u64("view_revision", obj.take("view_revision")?)?,
        state_digest_blake3: as_str("state_digest_blake3", obj.take("state_digest_blake3")?)?,
        filter: decode_filter(obj.take("filter")?)?,
        sort_order: parse_enum(
            "sort_order",
            obj.take("sort_order")?,
            ModSandboxQuotaSortOrder::from_str,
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
        return Err(ModSandboxQuotaDeltaPatchCodecError::DigestMismatch {
            expected,
            found: view.view_digest_blake3,
        });
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_digest(seed: &[u8]) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed);
        hash_to_hex(&h.finalize())
    }

    fn sample_batch(batch_id: &str, seq: u64, mismatch: bool) -> ModSandboxQuotaDeltaBatchInput {
        ModSandboxQuotaDeltaBatchInput {
            batch_id: batch_id.to_owned(),
            profile_id: "default-sandbox".to_owned(),
            logical_patch_version: seq,
            snapshot_seq: seq,
            base_quota_digest_blake3: test_digest(b"base"),
            expected_base_quota_digest_blake3: Some(test_digest(if mismatch {
                b"base-other"
            } else {
                b"base"
            })),
            target_quota_digest_blake3: test_digest(b"target"),
            patch_digest_blake3: test_digest(b"patch"),
            rollback_plan_available: true,
            rollback_digest_blake3: Some(test_digest(b"rollback")),
            applied_to_active: false,
            tags: BTreeSet::from(["quota".to_owned()]),
            notes: "unit test batch".to_owned(),
        }
    }

    fn sample_entry(
        entry_id: &str,
        batch_id: &str,
        mod_id: &str,
        category: ModSandboxQuotaCategory,
    ) -> ModSandboxQuotaDeltaEntryInput {
        ModSandboxQuotaDeltaEntryInput {
            entry_id: entry_id.to_owned(),
            batch_id: batch_id.to_owned(),
            mod_id: mod_id.to_owned(),
            category,
            op_kind: ModSandboxQuotaDeltaOpKind::AdjustLimit,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: Some(128 * 1024 * 1024),
            after_soft_limit: Some(160 * 1024 * 1024),
            before_hard_limit: Some(256 * 1024 * 1024),
            after_hard_limit: Some(320 * 1024 * 1024),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        }
    }

    #[test]
    fn auto_detects_ceiling_zero_bounds_locked_and_escalation_risks() {
        let mut e_ceiling = sample_entry(
            "q.ceiling",
            "b1",
            "mod.mem_heavy",
            ModSandboxQuotaCategory::MemoryBytes,
        );
        e_ceiling.after_hard_limit = Some(MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES + 1);

        let mut e_bounds = sample_entry(
            "q.bounds",
            "b1",
            "mod.cpu_bad",
            ModSandboxQuotaCategory::CpuBudgetUs,
        );
        e_bounds.before_soft_limit = Some(2_000);
        e_bounds.before_hard_limit = Some(4_000);
        e_bounds.after_soft_limit = Some(6_000);
        e_bounds.after_hard_limit = Some(5_000);

        let mut e_zero = sample_entry(
            "q.zero",
            "b1",
            "mod.handles_zero",
            ModSandboxQuotaCategory::FileHandles,
        );
        e_zero.before_soft_limit = Some(32);
        e_zero.before_hard_limit = Some(64);
        e_zero.after_soft_limit = Some(0);
        e_zero.after_hard_limit = Some(0);

        let mut e_locked = sample_entry(
            "q.locked",
            "b1",
            "core.sandbox_guard",
            ModSandboxQuotaCategory::FrameSliceUs,
        );
        e_locked.lock_policy = ModSandboxQuotaLockPolicy::ImmutableCore;
        e_locked.before_soft_limit = Some(2_000);
        e_locked.before_hard_limit = Some(4_000);
        e_locked.after_soft_limit = Some(2_500);
        e_locked.after_hard_limit = Some(4_500);

        let mut e_escalate = sample_entry(
            "q.escalate",
            "b1",
            "mod.net_burst",
            ModSandboxQuotaCategory::NetworkIpcRate,
        );
        e_escalate.before_soft_limit = Some(100);
        e_escalate.before_hard_limit = Some(200);
        e_escalate.after_soft_limit = Some(500);
        e_escalate.after_hard_limit = Some(1_000);

        let vm = ModSandboxQuotaDeltaPatchViewModel::new(
            vec![sample_batch("b1", 1, false)],
            vec![e_ceiling, e_bounds, e_zero, e_locked, e_escalate],
        );
        let snap = vm.snapshot();
        let by_id: BTreeMap<&str, _> = snap
            .items
            .iter()
            .map(|i| (i.entry_id.as_str(), i))
            .collect();

        assert!(
            by_id["q.ceiling"]
                .risk_flags
                .iter()
                .any(|r| r.kind == ModSandboxQuotaRiskKind::HardCeilingExceeded)
        );
        assert!(
            by_id["q.bounds"]
                .risk_flags
                .iter()
                .any(|r| r.code == "E_QUOTA_SOFT_EXCEEDS_HARD")
        );
        assert!(
            by_id["q.zero"]
                .risk_flags
                .iter()
                .any(|r| r.code == "E_QUOTA_ZERO_LIMIT")
        );
        assert!(
            by_id["q.locked"]
                .risk_flags
                .iter()
                .any(|r| r.kind == ModSandboxQuotaRiskKind::LockedPolicyTampering)
        );
        assert!(
            by_id["q.escalate"]
                .risk_flags
                .iter()
                .any(|r| r.kind == ModSandboxQuotaRiskKind::HighRiskEscalation
                    && r.severity == ModSandboxQuotaRiskSeverity::Blocking)
        );
        assert_eq!(snap.summary.verdict_blocked_count, 5);
    }

    #[test]
    fn stale_confirmation_token_invalidated_on_state_mutation() {
        let mut vm = ModSandboxQuotaDeltaPatchViewModel::new(
            vec![sample_batch("b1", 1, false)],
            vec![sample_entry(
                "q.safe",
                "b1",
                "mod.safe",
                ModSandboxQuotaCategory::MemoryBytes,
            )],
        );

        vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewDecision {
            entry_id: "q.safe".to_owned(),
            target: ModSandboxQuotaDecisionTarget::Approve,
            reason: Some("looks good".to_owned()),
        })
        .expect("preview");

        let stale_tok = vm
            .dispatch(ModSandboxQuotaDeltaPatchAction::RequestConfirmation)
            .expect("request token")
            .confirmation_token
            .expect("token");

        // 添加批注导致状态变更，待确认令牌自动失效
        let after_ann = vm
            .dispatch(ModSandboxQuotaDeltaPatchAction::UpsertAnnotation {
                entry_id: "q.safe".to_owned(),
                annotation: ModSandboxQuotaDeltaAnnotationInput {
                    annotation_id: "ann-1".to_owned(),
                    author: "reviewer".to_owned(),
                    logical_tick: 10,
                    body: "added note".to_owned(),
                    linked_risk_code: None,
                },
            })
            .expect("upsert annotation");
        assert_eq!(after_ann.phase, ModSandboxQuotaReviewPhase::Previewed);
        assert!(after_ann.confirmation_token.is_none());

        // 使用陈旧令牌直接确认被拒绝
        assert!(matches!(
            vm.dispatch(ModSandboxQuotaDeltaPatchAction::ConfirmDecision {
                confirmation_token: stale_tok,
            }),
            Err(ModSandboxQuotaDeltaPatchError::InvalidPhaseTransition { .. })
        ));
    }

    #[test]
    fn strict_parsers_reject_float_literals_and_verify_roundtrip() {
        let vm = ModSandboxQuotaDeltaPatchViewModel::new(
            vec![sample_batch("b1", 1, false)],
            vec![sample_entry(
                "q.safe",
                "b1",
                "mod.safe",
                ModSandboxQuotaCategory::StorageBytes,
            )],
        );
        let snap = vm.snapshot();
        let json = format_mod_sandbox_quota_delta_patch_view_json(&snap);
        let ron = format_mod_sandbox_quota_delta_patch_view_ron(&snap);

        assert_eq!(
            parse_mod_sandbox_quota_delta_patch_view_json_strict(&json).expect("json rt"),
            snap
        );
        assert_eq!(
            parse_mod_sandbox_quota_delta_patch_view_ron_strict(&ron).expect("ron rt"),
            snap
        );

        let float_json = json.replacen("\"view_revision\":0", "\"view_revision\":0.5", 1);
        assert!(matches!(
            parse_mod_sandbox_quota_delta_patch_view_json_strict(&float_json),
            Err(ModSandboxQuotaDeltaPatchCodecError::FloatForbidden { .. })
        ));
    }
}
