//! Pure data-driven, headless UI ViewModel for Mod Hot-Reload Plan Delta Patch review,
//! version comparison, rollback rehearsal, and deterministic audit export (Spec #293 / #228).
//!
//! Aligns with:
//! - `crates/unbound-engine-assets/src/mod_hot_reload_plan_delta_patch.rs` (PR #600)
//! - `crates/unbound-engine-persist/src/mod_hot_reload_plan_delta_patch_store.rs` (PR #614)
//! - `crates/unbound-engine-ui/src/mod_quarantine_delta_patch_view.rs` (PR #608)
//! - `crates/unbound-engine-ui/src/narrative_quest_delta_patch_view.rs` (PR #616)
//!
//! Design guarantees:
//! - Zero new dependencies (`std` + `unbound_engine_core::{Blake3Hasher, hash_to_hex}` only).
//! - Deterministic `BTreeMap` / `BTreeSet` everywhere; zero `HashMap`/`HashSet`, zero floats,
//!   zero wall-clock or randomness.
//! - Dual-layer BLAKE3 digest & audit-chain verification, DAG cycle / dangling-dependency alerts,
//!   `ColdRestartRequired` / protected core Mod & stage / atomic checkpoint / approval token gates.
//! - Two-phase BLAKE3 confirmation workflow with `view_revision` optimistic concurrency and
//!   single-use token replay rejection.
//! - Deterministic LF-only text summary, strict JSON, and strict RON codecs (`*_into` + wrappers).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// Schema version for `ModHotReloadPlanDeltaPatchView` serialization and validation.
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION: u32 = 1;

/// Expected lowercase hexadecimal BLAKE3 digest length (32 bytes = 64 hex chars).
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN: usize = 64;

/// Basis-point scale (10,000 bps = 100.00%) for integer-only deterministic ratios.
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE: u32 = 10_000;

/// Default page size for paginated delta item views.
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_PAGE_SIZE: u32 = 25;

/// Minimum length for a valid approval token.
pub const MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MIN_LEN: usize = 8;

/// Maximum length for a valid approval token.
pub const MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MAX_LEN: usize = 128;

// ---------------------------------------------------------------------------
// Aligned Domain Enums
// ---------------------------------------------------------------------------

/// Execution strategy of a hot-reload plan, stage, or step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaStrategy {
    HotSwap,
    StageRestart,
    ColdRestartRequired,
}

impl ModHotReloadPlanDeltaStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotSwap => "hot_swap",
            Self::StageRestart => "stage_restart",
            Self::ColdRestartRequired => "cold_restart_required",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "hot_swap" => Some(Self::HotSwap),
            "stage_restart" => Some(Self::StageRestart),
            "cold_restart_required" => Some(Self::ColdRestartRequired),
            _ => None,
        }
    }

    /// Monotonic severity rank (`HotSwap = 1`, `StageRestart = 2`, `ColdRestartRequired = 3`).
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::HotSwap => 1,
            Self::StageRestart => 2,
            Self::ColdRestartRequired => 3,
        }
    }

    #[must_use]
    pub const fn is_hot_reloadable(self) -> bool {
        !matches!(self, Self::ColdRestartRequired)
    }

    #[must_use]
    pub const fn requires_cold_restart(self) -> bool {
        matches!(self, Self::ColdRestartRequired)
    }
}

/// Lifecycle phase of a hot-reload execution stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanStagePhase {
    PreValidate,
    AssetInvalidate,
    ModRemount,
    ScriptRebind,
    PostCommit,
}

impl ModHotReloadPlanStagePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreValidate => "pre_validate",
            Self::AssetInvalidate => "asset_invalidate",
            Self::ModRemount => "mod_remount",
            Self::ScriptRebind => "script_rebind",
            Self::PostCommit => "post_commit",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "pre_validate" => Some(Self::PreValidate),
            "asset_invalidate" => Some(Self::AssetInvalidate),
            "mod_remount" => Some(Self::ModRemount),
            "script_rebind" => Some(Self::ScriptRebind),
            "post_commit" => Some(Self::PostCommit),
            _ => None,
        }
    }
}

/// Operation kind of an individual step within a hot-reload stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanStepKind {
    InvalidateAssets,
    ReloadConfigPatch,
    RemountModLayer,
    RebindDependents,
    VerifyCheckpoint,
    ColdRestartBarrier,
}

impl ModHotReloadPlanStepKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidateAssets => "invalidate_assets",
            Self::ReloadConfigPatch => "reload_config_patch",
            Self::RemountModLayer => "remount_mod_layer",
            Self::RebindDependents => "rebind_dependents",
            Self::VerifyCheckpoint => "verify_checkpoint",
            Self::ColdRestartBarrier => "cold_restart_barrier",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "invalidate_assets" => Some(Self::InvalidateAssets),
            "reload_config_patch" => Some(Self::ReloadConfigPatch),
            "remount_mod_layer" => Some(Self::RemountModLayer),
            "rebind_dependents" => Some(Self::RebindDependents),
            "verify_checkpoint" => Some(Self::VerifyCheckpoint),
            "cold_restart_barrier" => Some(Self::ColdRestartBarrier),
            _ => None,
        }
    }
}

/// Delta patch mutation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModHotReloadPlanDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "add" => Some(Self::Add),
            "update" => Some(Self::Update),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }

    /// Returns the inverse operation for rollback rehearsal.
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Add => Self::Remove,
            Self::Update => Self::Update,
            Self::Remove => Self::Add,
        }
    }
}

/// Domain category of a hot-reload plan delta item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaItemKind {
    ExecutionStrategy,
    CheckpointPolicy,
    StageSpec,
    MountEdge,
    ProtectedModPolicy,
    ProtectedStagePolicy,
}

impl ModHotReloadPlanDeltaItemKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionStrategy => "execution_strategy",
            Self::CheckpointPolicy => "checkpoint_policy",
            Self::StageSpec => "stage_spec",
            Self::MountEdge => "mount_edge",
            Self::ProtectedModPolicy => "protected_mod_policy",
            Self::ProtectedStagePolicy => "protected_stage_policy",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "execution_strategy" => Some(Self::ExecutionStrategy),
            "checkpoint_policy" => Some(Self::CheckpointPolicy),
            "stage_spec" => Some(Self::StageSpec),
            "mount_edge" => Some(Self::MountEdge),
            "protected_mod_policy" => Some(Self::ProtectedModPolicy),
            "protected_stage_policy" => Some(Self::ProtectedStagePolicy),
            _ => None,
        }
    }
}

/// Policy violation severity level for automated risk diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanPolicyViolationLevel {
    Info,
    Warning,
    Blocking,
}

impl ModHotReloadPlanPolicyViolationLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "blocking" => Some(Self::Blocking),
            _ => None,
        }
    }

    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }
}

/// Automated risk diagnostic classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanRiskKind {
    InvalidDigestFormat,
    PayloadDigestMismatch,
    ContentDigestMismatch,
    AuditChainBroken,
    BaselineDrift,
    RevisionRegression,
    StepDependencyCycle,
    DanglingStepDependency,
    ColdRestartDowngradeBlocked,
    ProtectedModMutationBlocked,
    ProtectedStageMutationBlocked,
    ProtectedModSetRemovalBlocked,
    ProtectedStageSetRemovalBlocked,
    AtomicCheckpointPolicyViolation,
    InvalidOrMissingApprovalToken,
    ConcurrentPatchConflict,
    NoopDelta,
    StrategyEscalation,
    ColdRestartBarrierActive,
}

impl ModHotReloadPlanRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "invalid_digest_format",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::BaselineDrift => "baseline_drift",
            Self::RevisionRegression => "revision_regression",
            Self::StepDependencyCycle => "step_dependency_cycle",
            Self::DanglingStepDependency => "dangling_step_dependency",
            Self::ColdRestartDowngradeBlocked => "cold_restart_downgrade_blocked",
            Self::ProtectedModMutationBlocked => "protected_mod_mutation_blocked",
            Self::ProtectedStageMutationBlocked => "protected_stage_mutation_blocked",
            Self::ProtectedModSetRemovalBlocked => "protected_mod_set_removal_blocked",
            Self::ProtectedStageSetRemovalBlocked => "protected_stage_set_removal_blocked",
            Self::AtomicCheckpointPolicyViolation => "atomic_checkpoint_policy_violation",
            Self::InvalidOrMissingApprovalToken => "invalid_or_missing_approval_token",
            Self::ConcurrentPatchConflict => "concurrent_patch_conflict",
            Self::NoopDelta => "noop_delta",
            Self::StrategyEscalation => "strategy_escalation",
            Self::ColdRestartBarrierActive => "cold_restart_barrier_active",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "invalid_digest_format" => Some(Self::InvalidDigestFormat),
            "payload_digest_mismatch" => Some(Self::PayloadDigestMismatch),
            "content_digest_mismatch" => Some(Self::ContentDigestMismatch),
            "audit_chain_broken" => Some(Self::AuditChainBroken),
            "baseline_drift" => Some(Self::BaselineDrift),
            "revision_regression" => Some(Self::RevisionRegression),
            "step_dependency_cycle" => Some(Self::StepDependencyCycle),
            "dangling_step_dependency" => Some(Self::DanglingStepDependency),
            "cold_restart_downgrade_blocked" => Some(Self::ColdRestartDowngradeBlocked),
            "protected_mod_mutation_blocked" => Some(Self::ProtectedModMutationBlocked),
            "protected_stage_mutation_blocked" => Some(Self::ProtectedStageMutationBlocked),
            "protected_mod_set_removal_blocked" => Some(Self::ProtectedModSetRemovalBlocked),
            "protected_stage_set_removal_blocked" => Some(Self::ProtectedStageSetRemovalBlocked),
            "atomic_checkpoint_policy_violation" => Some(Self::AtomicCheckpointPolicyViolation),
            "invalid_or_missing_approval_token" => Some(Self::InvalidOrMissingApprovalToken),
            "concurrent_patch_conflict" => Some(Self::ConcurrentPatchConflict),
            "noop_delta" => Some(Self::NoopDelta),
            "strategy_escalation" => Some(Self::StrategyEscalation),
            "cold_restart_barrier_active" => Some(Self::ColdRestartBarrierActive),
            _ => None,
        }
    }
}

/// UI status badges attached to delta items and batch summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanStatusBadge {
    ColdRestartRequired,
    ProtectedCoreMod,
    ProtectedStage,
    ApprovalTokenGate,
    AtomicCheckpointGate,
    DagCycleAlert,
    DanglingDependencyAlert,
    AuditChainAlert,
    ConcurrentConflictAlert,
    HotReloadReady,
}

impl ModHotReloadPlanStatusBadge {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdRestartRequired => "cold_restart_required",
            Self::ProtectedCoreMod => "protected_core_mod",
            Self::ProtectedStage => "protected_stage",
            Self::ApprovalTokenGate => "approval_token_gate",
            Self::AtomicCheckpointGate => "atomic_checkpoint_gate",
            Self::DagCycleAlert => "dag_cycle_alert",
            Self::DanglingDependencyAlert => "dangling_dependency_alert",
            Self::AuditChainAlert => "audit_chain_alert",
            Self::ConcurrentConflictAlert => "concurrent_conflict_alert",
            Self::HotReloadReady => "hot_reload_ready",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "cold_restart_required" => Some(Self::ColdRestartRequired),
            "protected_core_mod" => Some(Self::ProtectedCoreMod),
            "protected_stage" => Some(Self::ProtectedStage),
            "approval_token_gate" => Some(Self::ApprovalTokenGate),
            "atomic_checkpoint_gate" => Some(Self::AtomicCheckpointGate),
            "dag_cycle_alert" => Some(Self::DagCycleAlert),
            "dangling_dependency_alert" => Some(Self::DanglingDependencyAlert),
            "audit_chain_alert" => Some(Self::AuditChainAlert),
            "concurrent_conflict_alert" => Some(Self::ConcurrentConflictAlert),
            "hot_reload_ready" => Some(Self::HotReloadReady),
            _ => None,
        }
    }
}

/// Review decision verdict for two-phase item or batch workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanReviewVerdict {
    Approve,
    Reject,
    Defer,
    Rollback,
}

impl ModHotReloadPlanReviewVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Defer => "defer",
            Self::Rollback => "rollback",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "approve" => Some(Self::Approve),
            "reject" => Some(Self::Reject),
            "defer" => Some(Self::Defer),
            "rollback" => Some(Self::Rollback),
            _ => None,
        }
    }
}

/// Materialized review status of an item or batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanReviewStatus {
    Pending,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl ModHotReloadPlanReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
            Self::RolledBack => "rolled_back",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "deferred" => Some(Self::Deferred),
            "rolled_back" => Some(Self::RolledBack),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_verdict(verdict: ModHotReloadPlanReviewVerdict) -> Self {
        match verdict {
            ModHotReloadPlanReviewVerdict::Approve => Self::Approved,
            ModHotReloadPlanReviewVerdict::Reject => Self::Rejected,
            ModHotReloadPlanReviewVerdict::Defer => Self::Deferred,
            ModHotReloadPlanReviewVerdict::Rollback => Self::RolledBack,
        }
    }
}

/// Line classification for structured forward/rollback diff previews.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDiffLineKind {
    Added,
    Removed,
    Changed,
    Context,
}

impl ModHotReloadPlanDiffLineKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
            Self::Context => "context",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "added" => Some(Self::Added),
            "removed" => Some(Self::Removed),
            "changed" => Some(Self::Changed),
            "context" => Some(Self::Context),
            _ => None,
        }
    }

    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Added => Self::Removed,
            Self::Removed => Self::Added,
            Self::Changed => Self::Changed,
            Self::Context => Self::Context,
        }
    }
}

/// Deterministic sort order for projected delta items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModHotReloadPlanDeltaSortOrder {
    #[default]
    RiskSeverityDesc,
    StrategySeverityDesc,
    ItemIdAsc,
    OpKindAsc,
    ReviewStatusAsc,
}

impl ModHotReloadPlanDeltaSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskSeverityDesc => "risk_severity_desc",
            Self::StrategySeverityDesc => "strategy_severity_desc",
            Self::ItemIdAsc => "item_id_asc",
            Self::OpKindAsc => "op_kind_asc",
            Self::ReviewStatusAsc => "review_status_asc",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "risk_severity_desc" => Some(Self::RiskSeverityDesc),
            "strategy_severity_desc" => Some(Self::StrategySeverityDesc),
            "item_id_asc" => Some(Self::ItemIdAsc),
            "op_kind_asc" => Some(Self::OpKindAsc),
            "review_status_asc" => Some(Self::ReviewStatusAsc),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Input Snapshot & Policy Structures
// ---------------------------------------------------------------------------

/// Step definition inside a hot-reload stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanStepState {
    pub step_id: String,
    pub stage_id: String,
    pub mod_id: String,
    pub kind: ModHotReloadPlanStepKind,
    pub strategy: ModHotReloadPlanDeltaStrategy,
    pub depends_on_steps: BTreeSet<String>,
    pub asset_paths: BTreeSet<String>,
    pub rollback_checkpoint_required: bool,
    pub protected: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// Stage definition inside a hot-reload plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanStageState {
    pub stage_id: String,
    pub phase: ModHotReloadPlanStagePhase,
    pub order_index: u32,
    pub strategy: ModHotReloadPlanDeltaStrategy,
    pub atomic_checkpoint_barrier: bool,
    pub protected: bool,
    pub steps: BTreeMap<String, ModHotReloadPlanStepState>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// Directed mount dependency edge between two mods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanMountEdgeState {
    pub edge_id: String,
    pub source_mod_id: String,
    pub target_mod_id: String,
    pub mount_id: String,
    pub asset_path: String,
    pub hard_dependency: bool,
}

/// Atomic checkpoint & rollback policy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanCheckpointPolicyState {
    pub require_atomic_checkpoint: bool,
    pub baseline_load_plan_digest_hex: String,
    pub baseline_overlay_digest_hex: String,
    pub expected_checkpoint_digest_hex: String,
    pub guarded_mod_ids: BTreeSet<String>,
    pub rollback_asset_digests: BTreeMap<String, String>,
}

/// Approval policy governing security gates for a delta patch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaApprovalPolicy {
    pub allow_protected_mutation: bool,
    pub allow_cold_restart_downgrade: bool,
    pub allow_atomic_checkpoint_downgrade: bool,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
    pub require_atomic_checkpoint_integrity: bool,
    pub strict_dependency_acyclic_check: bool,
    pub protected_mod_ids: BTreeSet<String>,
    pub protected_stage_ids: BTreeSet<String>,
    pub approved_protected_mod_ids: BTreeSet<String>,
    pub approved_protected_stage_ids: BTreeSet<String>,
    pub known_step_ids: BTreeSet<String>,
    pub required_approval_token: Option<String>,
}

impl Default for ModHotReloadPlanDeltaApprovalPolicy {
    fn default() -> Self {
        Self {
            allow_protected_mutation: false,
            allow_cold_restart_downgrade: false,
            allow_atomic_checkpoint_downgrade: false,
            allow_revision_regression: false,
            allow_noop_patch: false,
            require_atomic_checkpoint_integrity: true,
            strict_dependency_acyclic_check: true,
            protected_mod_ids: BTreeSet::new(),
            protected_stage_ids: BTreeSet::new(),
            approved_protected_mod_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
            known_step_ids: BTreeSet::new(),
            required_approval_token: None,
        }
    }
}

/// Input descriptor for one delta item within a hot-reload plan patch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaItemInput {
    pub item_id: String,
    pub item_kind: ModHotReloadPlanDeltaItemKind,
    pub op_kind: ModHotReloadPlanDeltaOpKind,
    pub target_id: String,
    pub before_strategy: Option<ModHotReloadPlanDeltaStrategy>,
    pub after_strategy: Option<ModHotReloadPlanDeltaStrategy>,
    pub before_checkpoint: Option<ModHotReloadPlanCheckpointPolicyState>,
    pub after_checkpoint: Option<ModHotReloadPlanCheckpointPolicyState>,
    pub before_stage: Option<ModHotReloadPlanStageState>,
    pub after_stage: Option<ModHotReloadPlanStageState>,
    pub before_mount_edge: Option<ModHotReloadPlanMountEdgeState>,
    pub after_mount_edge: Option<ModHotReloadPlanMountEdgeState>,
    pub before_value: Option<String>,
    pub after_value: Option<String>,
    pub override_approved: bool,
    pub requires_approval_token: bool,
    pub approval_token: Option<String>,
    pub reason: String,
}

/// Complete batch input projected from Assets delta patch + Persist audit store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchBatchInput {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub expected_base_revision: Option<u64>,
    pub base_effective_strategy: ModHotReloadPlanDeltaStrategy,
    pub target_effective_strategy: ModHotReloadPlanDeltaStrategy,
    pub base_snapshot_blake3_hex: String,
    pub expected_base_snapshot_blake3_hex: Option<String>,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub expected_prev_audit_hash: Option<String>,
    pub audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub approval_token: Option<String>,
    pub approval_notes: Vec<String>,
    pub approval_policy: ModHotReloadPlanDeltaApprovalPolicy,
    pub concurrent_conflict_item_ids: BTreeSet<String>,
    pub items: Vec<ModHotReloadPlanDeltaItemInput>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

// ---------------------------------------------------------------------------
// Projected View Structures
// ---------------------------------------------------------------------------

/// Single automated risk flag on an item or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanRiskFlag {
    pub kind: ModHotReloadPlanRiskKind,
    pub level: ModHotReloadPlanPolicyViolationLevel,
    pub code: String,
    pub message: String,
}

/// Single line of a structured forward or rollback diff preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDiffLine {
    pub kind: ModHotReloadPlanDiffLineKind,
    pub field_path: String,
    pub before_value: String,
    pub after_value: String,
}

/// Inverse rollback rehearsal preview for an individual delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanRollbackPreview {
    pub inverse_op_kind: ModHotReloadPlanDeltaOpKind,
    pub target_revision: u64,
    pub restores_atomic_checkpoint: bool,
    pub requires_cold_restart: bool,
    pub diff_lines: Vec<ModHotReloadPlanDiffLine>,
    pub preview_digest_blake3: String,
}

/// Pending two-phase confirmation state for an item or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanPendingConfirmation {
    pub verdict: ModHotReloadPlanReviewVerdict,
    pub actor: String,
    pub note: String,
    pub confirm_token: String,
}

/// Recorded final review decision for an item or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanReviewDecision {
    pub verdict: ModHotReloadPlanReviewVerdict,
    pub actor: String,
    pub note: String,
    pub confirm_token: String,
}

/// Reviewer annotation attached to the batch or a specific delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaAnnotation {
    pub annotation_id: String,
    pub target_item_id: Option<String>,
    pub author: String,
    pub body: String,
}

/// Input payload for creating an annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaAnnotationInput {
    pub annotation_id: String,
    pub target_item_id: Option<String>,
    pub author: String,
    pub body: String,
}

/// Per-category aggregation summary within a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanGroupSummary {
    pub item_kind: ModHotReloadPlanDeltaItemKind,
    pub total_items: u32,
    pub blocking_items: u32,
    pub warning_items: u32,
    pub cold_restart_items: u32,
    pub reviewed_items: u32,
}

/// Projected view of one delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaItemView {
    pub item_id: String,
    pub item_kind: ModHotReloadPlanDeltaItemKind,
    pub op_kind: ModHotReloadPlanDeltaOpKind,
    pub target_id: String,
    pub effective_strategy: ModHotReloadPlanDeltaStrategy,
    pub stage_phase: Option<ModHotReloadPlanStagePhase>,
    pub affected_mod_ids: BTreeSet<String>,
    pub affected_stage_ids: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub badges: BTreeSet<ModHotReloadPlanStatusBadge>,
    pub highest_violation_level: Option<ModHotReloadPlanPolicyViolationLevel>,
    pub is_blocking: bool,
    pub requires_cold_restart: bool,
    pub touches_protected_core: bool,
    pub has_dag_alert: bool,
    pub reason: String,
    pub risk_flags: Vec<ModHotReloadPlanRiskFlag>,
    pub forward_diff: Vec<ModHotReloadPlanDiffLine>,
    pub rollback_preview: ModHotReloadPlanRollbackPreview,
    pub review_status: ModHotReloadPlanReviewStatus,
    pub pending_confirmation: Option<ModHotReloadPlanPendingConfirmation>,
    pub decision: Option<ModHotReloadPlanReviewDecision>,
    pub item_digest_blake3: String,
}

/// Projected batch-level summary including audit integrity and gate counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanBatchSummaryView {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_effective_strategy: ModHotReloadPlanDeltaStrategy,
    pub target_effective_strategy: ModHotReloadPlanDeltaStrategy,
    pub author: String,
    pub reason: String,
    pub payload_digest_valid: bool,
    pub content_digest_valid: bool,
    pub audit_chain_valid: bool,
    pub integrity_coverage_bps: u32,
    pub total_item_count: u32,
    pub blocking_item_count: u32,
    pub warning_item_count: u32,
    pub cold_restart_item_count: u32,
    pub protected_item_count: u32,
    pub dag_alert_item_count: u32,
    pub approved_item_count: u32,
    pub rejected_item_count: u32,
    pub deferred_item_count: u32,
    pub rolled_back_item_count: u32,
    pub reviewed_ratio_bps: u32,
    pub batch_badges: BTreeSet<ModHotReloadPlanStatusBadge>,
    pub batch_risk_flags: Vec<ModHotReloadPlanRiskFlag>,
    pub group_summaries: Vec<ModHotReloadPlanGroupSummary>,
    pub batch_review_status: ModHotReloadPlanReviewStatus,
    pub batch_pending_confirmation: Option<ModHotReloadPlanPendingConfirmation>,
    pub batch_decision: Option<ModHotReloadPlanReviewDecision>,
    pub approval_notes: Vec<String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub expected_payload_blake3_hex: String,
    pub expected_content_blake3_hex: String,
    pub audit_hash_hex: Option<String>,
}

/// Multi-dimensional filter for projected delta items.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModHotReloadPlanDeltaFilter {
    pub item_kind: Option<ModHotReloadPlanDeltaItemKind>,
    pub op_kind: Option<ModHotReloadPlanDeltaOpKind>,
    pub strategy: Option<ModHotReloadPlanDeltaStrategy>,
    pub stage_phase: Option<ModHotReloadPlanStagePhase>,
    pub badge: Option<ModHotReloadPlanStatusBadge>,
    pub review_status: Option<ModHotReloadPlanReviewStatus>,
    pub min_violation_level: Option<ModHotReloadPlanPolicyViolationLevel>,
    pub blocking_only: bool,
    pub cold_restart_only: bool,
    pub protected_only: bool,
    pub dag_alert_only: bool,
    pub search_query: String,
}

/// Pagination parameters for projected delta items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPagination {
    pub page: u32,
    pub page_size: u32,
}

impl Default for ModHotReloadPlanDeltaPagination {
    fn default() -> Self {
        Self {
            page: 0,
            page_size: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_PAGE_SIZE,
        }
    }
}

/// Complete deterministic UI View snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchView {
    pub schema_version: u32,
    pub view_revision: u64,
    pub batch_summary: ModHotReloadPlanBatchSummaryView,
    pub filter: ModHotReloadPlanDeltaFilter,
    pub sort_order: ModHotReloadPlanDeltaSortOrder,
    pub page: u32,
    pub page_size: u32,
    pub total_filtered_items: u32,
    pub total_pages: u32,
    pub selected_item_id: Option<String>,
    pub items: Vec<ModHotReloadPlanDeltaItemView>,
    pub annotations: Vec<ModHotReloadPlanDeltaAnnotation>,
    pub view_digest_blake3: String,
}

// ---------------------------------------------------------------------------
// Cross-Version Comparison & Batch Rollback Rehearsal Views
// ---------------------------------------------------------------------------

/// Structured diff between two `ModHotReloadPlanDeltaPatchView` snapshots (version comparison).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanViewVersionDiff {
    pub base_patch_id: String,
    pub target_patch_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub strategy_changed: bool,
    pub base_strategy: ModHotReloadPlanDeltaStrategy,
    pub target_strategy: ModHotReloadPlanDeltaStrategy,
    pub audit_chain_continuous: bool,
    pub added_item_ids: BTreeSet<String>,
    pub removed_item_ids: BTreeSet<String>,
    pub modified_item_ids: BTreeSet<String>,
    pub unchanged_item_ids: BTreeSet<String>,
    pub newly_introduced_badges: BTreeSet<ModHotReloadPlanStatusBadge>,
    pub resolved_badges: BTreeSet<ModHotReloadPlanStatusBadge>,
    pub blocking_count_delta: i64,
    pub diff_digest_blake3: String,
}

/// One step in a batch-level rollback rehearsal plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanRollbackRehearsalStep {
    pub order: u32,
    pub item_id: String,
    pub item_kind: ModHotReloadPlanDeltaItemKind,
    pub inverse_op_kind: ModHotReloadPlanDeltaOpKind,
    pub restores_atomic_checkpoint: bool,
    pub requires_cold_restart: bool,
    pub preview_digest_blake3: String,
}

/// Complete batch-level rollback rehearsal output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanBatchRollbackRehearsal {
    pub patch_id: String,
    pub from_revision: u64,
    pub target_revision: u64,
    pub requires_cold_restart: bool,
    pub restores_atomic_checkpoint: bool,
    pub affected_mod_ids: BTreeSet<String>,
    pub affected_stage_ids: BTreeSet<String>,
    pub blocking_caveats: Vec<String>,
    pub steps: Vec<ModHotReloadPlanRollbackRehearsalStep>,
    pub rehearsal_digest_blake3: String,
}

// ---------------------------------------------------------------------------
// Actions, Intents & Errors
// ---------------------------------------------------------------------------

/// State-machine actions accepted by `ModHotReloadPlanDeltaPatchViewModel::dispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchAction {
    SelectItem {
        item_id: Option<String>,
    },
    SetFilter(ModHotReloadPlanDeltaFilter),
    ResetFilter,
    SetSortOrder(ModHotReloadPlanDeltaSortOrder),
    SetPagination(ModHotReloadPlanDeltaPagination),
    RequestItemDecision {
        item_id: String,
        verdict: ModHotReloadPlanReviewVerdict,
        actor: String,
        note: String,
        expected_view_revision: u64,
    },
    ConfirmItemDecision {
        item_id: String,
        confirm_token: String,
        expected_view_revision: u64,
    },
    CancelItemDecision {
        item_id: String,
        expected_view_revision: u64,
    },
    RequestBatchDecision {
        verdict: ModHotReloadPlanReviewVerdict,
        actor: String,
        note: String,
        expected_view_revision: u64,
    },
    ConfirmBatchDecision {
        confirm_token: String,
        expected_view_revision: u64,
    },
    CancelBatchDecision {
        expected_view_revision: u64,
    },
    AddAnnotation {
        input: ModHotReloadPlanDeltaAnnotationInput,
        expected_view_revision: u64,
    },
    UpdateAnnotation {
        annotation_id: String,
        body: String,
        expected_view_revision: u64,
    },
    DeleteAnnotation {
        annotation_id: String,
        expected_view_revision: u64,
    },
}

/// Side-effect intents emitted by `ModHotReloadPlanDeltaPatchViewModel::dispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchIntent {
    ItemDecisionPending {
        item_id: String,
        verdict: ModHotReloadPlanReviewVerdict,
        confirm_token: String,
    },
    ItemDecisionCommitted {
        item_id: String,
        verdict: ModHotReloadPlanReviewVerdict,
        confirm_token: String,
    },
    ItemDecisionCancelled {
        item_id: String,
    },
    BatchDecisionPending {
        patch_id: String,
        verdict: ModHotReloadPlanReviewVerdict,
        confirm_token: String,
    },
    BatchDecisionCommitted {
        patch_id: String,
        verdict: ModHotReloadPlanReviewVerdict,
        confirm_token: String,
    },
    BatchDecisionCancelled {
        patch_id: String,
    },
    AnnotationUpserted {
        annotation_id: String,
    },
    AnnotationDeleted {
        annotation_id: String,
    },
}

/// Dispatch result containing emitted intents and updated view revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchDispatchResult {
    pub view_revision: u64,
    pub intents: Vec<ModHotReloadPlanDeltaPatchIntent>,
}

/// Action dispatch error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchError {
    RevisionConflict {
        expected: u64,
        actual: u64,
    },
    UnknownItemId {
        item_id: String,
    },
    BlockingItemCannotBeApproved {
        item_id: String,
        blocking_flags: usize,
    },
    BlockingBatchCannotBeApproved {
        blocking_items: u32,
        blocking_batch_flags: usize,
    },
    NoPendingConfirmation {
        target: String,
    },
    InvalidConfirmToken {
        target: String,
    },
    TokenAlreadyConsumed {
        confirm_token: String,
    },
    EmptyActor,
    InvalidAnnotationId,
    DuplicateAnnotationId {
        annotation_id: String,
    },
    UnknownAnnotationId {
        annotation_id: String,
    },
    EmptyAnnotationBody,
}

impl std::fmt::Display for ModHotReloadPlanDeltaPatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RevisionConflict { expected, actual } => {
                write!(f, "revision conflict: expected {expected}, actual {actual}")
            }
            Self::UnknownItemId { item_id } => write!(f, "unknown item_id: {item_id}"),
            Self::BlockingItemCannotBeApproved {
                item_id,
                blocking_flags,
            } => write!(
                f,
                "blocking item {item_id} cannot be approved ({blocking_flags} blocking flags)"
            ),
            Self::BlockingBatchCannotBeApproved {
                blocking_items,
                blocking_batch_flags,
            } => write!(
                f,
                "blocking batch cannot be approved ({blocking_items} blocking items, {blocking_batch_flags} batch flags)"
            ),
            Self::NoPendingConfirmation { target } => {
                write!(f, "no pending confirmation for {target}")
            }
            Self::InvalidConfirmToken { target } => {
                write!(f, "invalid confirm token for {target}")
            }
            Self::TokenAlreadyConsumed { confirm_token } => {
                write!(f, "confirm token already consumed: {confirm_token}")
            }
            Self::EmptyActor => write!(f, "actor cannot be empty"),
            Self::InvalidAnnotationId => write!(f, "annotation_id cannot be empty"),
            Self::DuplicateAnnotationId { annotation_id } => {
                write!(f, "duplicate annotation_id: {annotation_id}")
            }
            Self::UnknownAnnotationId { annotation_id } => {
                write!(f, "unknown annotation_id: {annotation_id}")
            }
            Self::EmptyAnnotationBody => write!(f, "annotation body cannot be empty"),
        }
    }
}

impl std::error::Error for ModHotReloadPlanDeltaPatchError {}

/// Strict codec parsing error for JSON / RON roundtrip validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchCodecError {
    SyntaxError { offset: usize, message: String },
    FloatingPointForbidden { offset: usize },
    UnknownField { container: String, field: String },
    DuplicateField { container: String, field: String },
    MissingField { container: String, field: String },
    InvalidEnumValue { field: String, value: String },
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    ViewDigestMismatch { expected: String, actual: String },
}

impl std::fmt::Display for ModHotReloadPlanDeltaPatchCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SyntaxError { offset, message } => {
                write!(f, "syntax error at offset {offset}: {message}")
            }
            Self::FloatingPointForbidden { offset } => {
                write!(f, "floating point literal forbidden at offset {offset}")
            }
            Self::UnknownField { container, field } => {
                write!(f, "unknown field `{field}` in `{container}`")
            }
            Self::DuplicateField { container, field } => {
                write!(f, "duplicate field `{field}` in `{container}`")
            }
            Self::MissingField { container, field } => {
                write!(f, "missing required field `{field}` in `{container}`")
            }
            Self::InvalidEnumValue { field, value } => {
                write!(f, "invalid enum value `{value}` for field `{field}`")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported schema_version: expected {expected}, actual {actual}"
                )
            }
            Self::ViewDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "view_digest_blake3 mismatch: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

impl std::error::Error for ModHotReloadPlanDeltaPatchCodecError {}

// ---------------------------------------------------------------------------
// Digest & Validation Helpers
// ---------------------------------------------------------------------------

/// Checks whether a string is a valid 64-character lowercase hexadecimal BLAKE3 digest.
#[must_use]
pub fn is_valid_mod_hot_reload_plan_digest_hex(value: &str) -> bool {
    value.len() == MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks whether an approval token satisfies length and ASCII character-set constraints.
#[must_use]
pub fn is_valid_mod_hot_reload_plan_approval_token(token: &str) -> bool {
    let len = token.len();
    (MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MIN_LEN..=MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MAX_LEN)
        .contains(&len)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.write_bytes(&(s.len() as u64).to_le_bytes());
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.write_bytes(&[1u8]);
            hash_str(h, v);
        }
        None => h.write_bytes(&[0u8]),
    }
}

fn hash_u32(h: &mut Blake3Hasher, v: u32) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_u64(h: &mut Blake3Hasher, v: u64) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_bool(h: &mut Blake3Hasher, v: bool) {
    h.write_bytes(&[u8::from(v)]);
}

fn hash_set_str(h: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_u64(h, set.len() as u64);
    for s in set {
        hash_str(h, s);
    }
}

fn hash_map_str(h: &mut Blake3Hasher, map: &BTreeMap<String, String>) {
    hash_u64(h, map.len() as u64);
    for (k, v) in map {
        hash_str(h, k);
        hash_str(h, v);
    }
}

fn hash_step_state(h: &mut Blake3Hasher, step: &ModHotReloadPlanStepState) {
    hash_str(h, &step.step_id);
    hash_str(h, &step.stage_id);
    hash_str(h, &step.mod_id);
    hash_str(h, step.kind.as_str());
    hash_str(h, step.strategy.as_str());
    hash_set_str(h, &step.depends_on_steps);
    hash_set_str(h, &step.asset_paths);
    hash_bool(h, step.rollback_checkpoint_required);
    hash_bool(h, step.protected);
    hash_set_str(h, &step.tags);
    hash_map_str(h, &step.metadata);
}

fn hash_stage_state(h: &mut Blake3Hasher, stage: &ModHotReloadPlanStageState) {
    hash_str(h, &stage.stage_id);
    hash_str(h, stage.phase.as_str());
    hash_u32(h, stage.order_index);
    hash_str(h, stage.strategy.as_str());
    hash_bool(h, stage.atomic_checkpoint_barrier);
    hash_bool(h, stage.protected);
    hash_u64(h, stage.steps.len() as u64);
    for (k, step) in &stage.steps {
        hash_str(h, k);
        hash_step_state(h, step);
    }
    hash_set_str(h, &stage.tags);
    hash_map_str(h, &stage.metadata);
}

fn hash_mount_edge_state(h: &mut Blake3Hasher, edge: &ModHotReloadPlanMountEdgeState) {
    hash_str(h, &edge.edge_id);
    hash_str(h, &edge.source_mod_id);
    hash_str(h, &edge.target_mod_id);
    hash_str(h, &edge.mount_id);
    hash_str(h, &edge.asset_path);
    hash_bool(h, edge.hard_dependency);
}

fn hash_checkpoint_state(h: &mut Blake3Hasher, cp: &ModHotReloadPlanCheckpointPolicyState) {
    hash_bool(h, cp.require_atomic_checkpoint);
    hash_str(h, &cp.baseline_load_plan_digest_hex);
    hash_str(h, &cp.baseline_overlay_digest_hex);
    hash_str(h, &cp.expected_checkpoint_digest_hex);
    hash_set_str(h, &cp.guarded_mod_ids);
    hash_map_str(h, &cp.rollback_asset_digests);
}

fn hash_item_input(h: &mut Blake3Hasher, item: &ModHotReloadPlanDeltaItemInput) {
    hash_str(h, &item.item_id);
    hash_str(h, item.item_kind.as_str());
    hash_str(h, item.op_kind.as_str());
    hash_str(h, &item.target_id);
    hash_opt_str(h, item.before_strategy.map(|s| s.as_str()));
    hash_opt_str(h, item.after_strategy.map(|s| s.as_str()));
    match &item.before_checkpoint {
        Some(cp) => {
            h.write_bytes(&[1u8]);
            hash_checkpoint_state(h, cp);
        }
        None => h.write_bytes(&[0u8]),
    }
    match &item.after_checkpoint {
        Some(cp) => {
            h.write_bytes(&[1u8]);
            hash_checkpoint_state(h, cp);
        }
        None => h.write_bytes(&[0u8]),
    }
    match &item.before_stage {
        Some(st) => {
            h.write_bytes(&[1u8]);
            hash_stage_state(h, st);
        }
        None => h.write_bytes(&[0u8]),
    }
    match &item.after_stage {
        Some(st) => {
            h.write_bytes(&[1u8]);
            hash_stage_state(h, st);
        }
        None => h.write_bytes(&[0u8]),
    }
    match &item.before_mount_edge {
        Some(e) => {
            h.write_bytes(&[1u8]);
            hash_mount_edge_state(h, e);
        }
        None => h.write_bytes(&[0u8]),
    }
    match &item.after_mount_edge {
        Some(e) => {
            h.write_bytes(&[1u8]);
            hash_mount_edge_state(h, e);
        }
        None => h.write_bytes(&[0u8]),
    }
    hash_opt_str(h, item.before_value.as_deref());
    hash_opt_str(h, item.after_value.as_deref());
    hash_bool(h, item.override_approved);
    hash_bool(h, item.requires_approval_token);
    hash_opt_str(h, item.approval_token.as_deref());
    hash_str(h, &item.reason);
}

/// Computes Layer-1 canonical BLAKE3 digest over the sorted delta items (permutation-invariant).
#[must_use]
pub fn compute_mod_hot_reload_plan_delta_payload_blake3_hex(
    batch: &ModHotReloadPlanDeltaPatchBatchInput,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_delta_patch_payload_v1");
    let mut sorted_items: Vec<&ModHotReloadPlanDeltaItemInput> = batch.items.iter().collect();
    sorted_items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    hash_u64(&mut h, sorted_items.len() as u64);
    for item in sorted_items {
        hash_item_input(&mut h, item);
    }
    hash_to_hex(&h.finalize())
}

/// Computes Layer-2 canonical BLAKE3 digest binding envelope metadata + payload digest.
#[must_use]
pub fn compute_mod_hot_reload_plan_delta_content_blake3_hex(
    batch: &ModHotReloadPlanDeltaPatchBatchInput,
    payload_blake3_hex: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_delta_patch_content_v1");
    hash_u32(&mut h, batch.schema_version);
    hash_str(&mut h, &batch.patch_id);
    hash_u64(&mut h, batch.sequence);
    hash_str(&mut h, &batch.workspace_id);
    hash_str(&mut h, &batch.plan_id);
    hash_u64(&mut h, batch.base_revision);
    hash_u64(&mut h, batch.target_revision);
    hash_str(&mut h, batch.base_effective_strategy.as_str());
    hash_str(&mut h, batch.target_effective_strategy.as_str());
    hash_str(&mut h, &batch.base_snapshot_blake3_hex);
    hash_str(&mut h, &batch.target_snapshot_blake3_hex);
    hash_opt_str(&mut h, batch.prev_audit_hash.as_deref());
    hash_str(&mut h, &batch.author);
    hash_str(&mut h, &batch.reason);
    hash_opt_str(&mut h, batch.approval_token.as_deref());
    let mut sorted_notes = batch.approval_notes.clone();
    sorted_notes.sort();
    hash_u64(&mut h, sorted_notes.len() as u64);
    for note in &sorted_notes {
        hash_str(&mut h, note);
    }
    hash_str(&mut h, payload_blake3_hex);
    hash_to_hex(&h.finalize())
}

/// Computes the expected Persist audit-chain hash for a batch record.
#[must_use]
pub fn compute_mod_hot_reload_plan_delta_audit_hash_hex(
    batch: &ModHotReloadPlanDeltaPatchBatchInput,
    content_blake3_hex: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_delta_patch_audit_v1");
    hash_u64(&mut h, batch.sequence);
    hash_str(&mut h, &batch.patch_id);
    hash_opt_str(&mut h, batch.prev_audit_hash.as_deref());
    hash_str(&mut h, content_blake3_hex);
    hash_to_hex(&h.finalize())
}

fn compute_diff_preview_digest(
    inverse_op: ModHotReloadPlanDeltaOpKind,
    target_revision: u64,
    restores_atomic_checkpoint: bool,
    requires_cold_restart: bool,
    lines: &[ModHotReloadPlanDiffLine],
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_rollback_preview_v1");
    hash_str(&mut h, inverse_op.as_str());
    hash_u64(&mut h, target_revision);
    hash_bool(&mut h, restores_atomic_checkpoint);
    hash_bool(&mut h, requires_cold_restart);
    hash_u64(&mut h, lines.len() as u64);
    for line in lines {
        hash_str(&mut h, line.kind.as_str());
        hash_str(&mut h, &line.field_path);
        hash_str(&mut h, &line.before_value);
        hash_str(&mut h, &line.after_value);
    }
    hash_to_hex(&h.finalize())
}

fn compute_item_digest(item: &ModHotReloadPlanDeltaItemView) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_delta_item_view_v1");
    hash_str(&mut h, &item.item_id);
    hash_str(&mut h, item.item_kind.as_str());
    hash_str(&mut h, item.op_kind.as_str());
    hash_str(&mut h, &item.target_id);
    hash_str(&mut h, item.effective_strategy.as_str());
    hash_opt_str(&mut h, item.stage_phase.map(|p| p.as_str()));
    hash_set_str(&mut h, &item.affected_mod_ids);
    hash_set_str(&mut h, &item.affected_stage_ids);
    hash_set_str(&mut h, &item.tags);
    hash_u64(&mut h, item.badges.len() as u64);
    for b in &item.badges {
        hash_str(&mut h, b.as_str());
    }
    hash_opt_str(&mut h, item.highest_violation_level.map(|l| l.as_str()));
    hash_bool(&mut h, item.is_blocking);
    hash_bool(&mut h, item.requires_cold_restart);
    hash_bool(&mut h, item.touches_protected_core);
    hash_bool(&mut h, item.has_dag_alert);
    hash_str(&mut h, &item.reason);
    hash_u64(&mut h, item.risk_flags.len() as u64);
    for flag in &item.risk_flags {
        hash_str(&mut h, flag.kind.as_str());
        hash_str(&mut h, flag.level.as_str());
        hash_str(&mut h, &flag.code);
        hash_str(&mut h, &flag.message);
    }
    hash_u64(&mut h, item.forward_diff.len() as u64);
    for line in &item.forward_diff {
        hash_str(&mut h, line.kind.as_str());
        hash_str(&mut h, &line.field_path);
        hash_str(&mut h, &line.before_value);
        hash_str(&mut h, &line.after_value);
    }
    hash_str(&mut h, &item.rollback_preview.preview_digest_blake3);
    hash_str(&mut h, item.review_status.as_str());
    if let Some(p) = &item.pending_confirmation {
        h.write_bytes(&[1u8]);
        hash_str(&mut h, p.verdict.as_str());
        hash_str(&mut h, &p.actor);
        hash_str(&mut h, &p.note);
        hash_str(&mut h, &p.confirm_token);
    } else {
        h.write_bytes(&[0u8]);
    }
    if let Some(d) = &item.decision {
        h.write_bytes(&[1u8]);
        hash_str(&mut h, d.verdict.as_str());
        hash_str(&mut h, &d.actor);
        hash_str(&mut h, &d.note);
        hash_str(&mut h, &d.confirm_token);
    } else {
        h.write_bytes(&[0u8]);
    }
    hash_to_hex(&h.finalize())
}

/// Computes the canonical BLAKE3 digest covering every field of a projected view (excluding `view_digest_blake3`).
#[must_use]
pub fn compute_mod_hot_reload_plan_delta_view_digest_blake3(
    view: &ModHotReloadPlanDeltaPatchView,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_delta_patch_view_v1");
    hash_u32(&mut h, view.schema_version);
    hash_u64(&mut h, view.view_revision);

    let bs = &view.batch_summary;
    hash_str(&mut h, &bs.patch_id);
    hash_u64(&mut h, bs.sequence);
    hash_str(&mut h, &bs.workspace_id);
    hash_str(&mut h, &bs.plan_id);
    hash_u64(&mut h, bs.base_revision);
    hash_u64(&mut h, bs.target_revision);
    hash_str(&mut h, bs.base_effective_strategy.as_str());
    hash_str(&mut h, bs.target_effective_strategy.as_str());
    hash_str(&mut h, &bs.author);
    hash_str(&mut h, &bs.reason);
    hash_bool(&mut h, bs.payload_digest_valid);
    hash_bool(&mut h, bs.content_digest_valid);
    hash_bool(&mut h, bs.audit_chain_valid);
    hash_u32(&mut h, bs.integrity_coverage_bps);
    hash_u32(&mut h, bs.total_item_count);
    hash_u32(&mut h, bs.blocking_item_count);
    hash_u32(&mut h, bs.warning_item_count);
    hash_u32(&mut h, bs.cold_restart_item_count);
    hash_u32(&mut h, bs.protected_item_count);
    hash_u32(&mut h, bs.dag_alert_item_count);
    hash_u32(&mut h, bs.approved_item_count);
    hash_u32(&mut h, bs.rejected_item_count);
    hash_u32(&mut h, bs.deferred_item_count);
    hash_u32(&mut h, bs.rolled_back_item_count);
    hash_u32(&mut h, bs.reviewed_ratio_bps);
    hash_u64(&mut h, bs.batch_badges.len() as u64);
    for b in &bs.batch_badges {
        hash_str(&mut h, b.as_str());
    }
    hash_u64(&mut h, bs.batch_risk_flags.len() as u64);
    for f in &bs.batch_risk_flags {
        hash_str(&mut h, f.kind.as_str());
        hash_str(&mut h, f.level.as_str());
        hash_str(&mut h, &f.code);
        hash_str(&mut h, &f.message);
    }
    hash_u64(&mut h, bs.group_summaries.len() as u64);
    for g in &bs.group_summaries {
        hash_str(&mut h, g.item_kind.as_str());
        hash_u32(&mut h, g.total_items);
        hash_u32(&mut h, g.blocking_items);
        hash_u32(&mut h, g.warning_items);
        hash_u32(&mut h, g.cold_restart_items);
        hash_u32(&mut h, g.reviewed_items);
    }
    hash_str(&mut h, bs.batch_review_status.as_str());
    if let Some(p) = &bs.batch_pending_confirmation {
        h.write_bytes(&[1u8]);
        hash_str(&mut h, p.verdict.as_str());
        hash_str(&mut h, &p.actor);
        hash_str(&mut h, &p.note);
        hash_str(&mut h, &p.confirm_token);
    } else {
        h.write_bytes(&[0u8]);
    }
    if let Some(d) = &bs.batch_decision {
        h.write_bytes(&[1u8]);
        hash_str(&mut h, d.verdict.as_str());
        hash_str(&mut h, &d.actor);
        hash_str(&mut h, &d.note);
        hash_str(&mut h, &d.confirm_token);
    } else {
        h.write_bytes(&[0u8]);
    }
    hash_u64(&mut h, bs.approval_notes.len() as u64);
    for n in &bs.approval_notes {
        hash_str(&mut h, n);
    }
    hash_str(&mut h, &bs.payload_blake3_hex);
    hash_str(&mut h, &bs.content_blake3_hex);
    hash_str(&mut h, &bs.expected_payload_blake3_hex);
    hash_str(&mut h, &bs.expected_content_blake3_hex);
    hash_opt_str(&mut h, bs.audit_hash_hex.as_deref());

    let flt = &view.filter;
    hash_opt_str(&mut h, flt.item_kind.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.op_kind.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.strategy.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.stage_phase.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.badge.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.review_status.map(|v| v.as_str()));
    hash_opt_str(&mut h, flt.min_violation_level.map(|v| v.as_str()));
    hash_bool(&mut h, flt.blocking_only);
    hash_bool(&mut h, flt.cold_restart_only);
    hash_bool(&mut h, flt.protected_only);
    hash_bool(&mut h, flt.dag_alert_only);
    hash_str(&mut h, &flt.search_query);

    hash_str(&mut h, view.sort_order.as_str());
    hash_u32(&mut h, view.page);
    hash_u32(&mut h, view.page_size);
    hash_u32(&mut h, view.total_filtered_items);
    hash_u32(&mut h, view.total_pages);
    hash_opt_str(&mut h, view.selected_item_id.as_deref());

    hash_u64(&mut h, view.items.len() as u64);
    for item in &view.items {
        hash_str(&mut h, &compute_item_digest(item));
    }

    hash_u64(&mut h, view.annotations.len() as u64);
    for ann in &view.annotations {
        hash_str(&mut h, &ann.annotation_id);
        hash_opt_str(&mut h, ann.target_item_id.as_deref());
        hash_str(&mut h, &ann.author);
        hash_str(&mut h, &ann.body);
    }

    hash_to_hex(&h.finalize())
}

struct ConfirmTokenInput<'a> {
    scope: &'a str,
    patch_id: &'a str,
    target_id: &'a str,
    verdict: ModHotReloadPlanReviewVerdict,
    actor: &'a str,
    note: &'a str,
    view_revision: u64,
    nonce: u64,
}

fn derive_confirm_token(input: ConfirmTokenInput<'_>) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_confirm_token_v1");
    hash_str(&mut h, input.scope);
    hash_str(&mut h, input.patch_id);
    hash_str(&mut h, input.target_id);
    hash_str(&mut h, input.verdict.as_str());
    hash_str(&mut h, input.actor);
    hash_str(&mut h, input.note);
    hash_u64(&mut h, input.view_revision);
    hash_u64(&mut h, input.nonce);
    hash_to_hex(&h.finalize())
}

// ---------------------------------------------------------------------------
// DAG Cycle Detection, Forward Diff & Evaluation Engine
// ---------------------------------------------------------------------------

fn detect_step_cycles(steps: &BTreeMap<String, ModHotReloadPlanStepState>) -> BTreeSet<String> {
    // Standard 3-color DFS over deterministic BTreeMap/BTreeSet ordering.
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut cycle_nodes: BTreeSet<String> = BTreeSet::new();

    fn dfs<'a>(
        node: &'a str,
        steps: &'a BTreeMap<String, ModHotReloadPlanStepState>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        cycle_nodes: &mut BTreeSet<String>,
    ) {
        state.insert(node, 1);
        stack.push(node);
        if let Some(step) = steps.get(node) {
            for dep in &step.depends_on_steps {
                if !steps.contains_key(dep.as_str()) {
                    continue;
                }
                match state.get(dep.as_str()).copied().unwrap_or(0) {
                    0 => dfs(dep.as_str(), steps, state, stack, cycle_nodes),
                    1 => {
                        if let Some(pos) = stack.iter().position(|&n| n == dep.as_str()) {
                            for &c in &stack[pos..] {
                                cycle_nodes.insert(c.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
    }

    let mut stack = Vec::new();
    for id in steps.keys() {
        if state.get(id.as_str()).copied().unwrap_or(0) == 0 {
            dfs(id.as_str(), steps, &mut state, &mut stack, &mut cycle_nodes);
        }
    }
    cycle_nodes
}

fn format_set_compact(set: &BTreeSet<String>) -> String {
    if set.is_empty() {
        return "[]".to_owned();
    }
    let mut out = String::from("[");
    for (idx, v) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(v);
    }
    out.push(']');
    out
}

fn push_diff(
    lines: &mut Vec<ModHotReloadPlanDiffLine>,
    kind: ModHotReloadPlanDiffLineKind,
    field_path: impl Into<String>,
    before: impl Into<String>,
    after: impl Into<String>,
) {
    lines.push(ModHotReloadPlanDiffLine {
        kind,
        field_path: field_path.into(),
        before_value: before.into(),
        after_value: after.into(),
    });
}

fn build_stage_diff(
    before: Option<&ModHotReloadPlanStageState>,
    after: Option<&ModHotReloadPlanStageState>,
) -> Vec<ModHotReloadPlanDiffLine> {
    let mut lines = Vec::new();
    match (before, after) {
        (None, Some(a)) => {
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Added,
                "stage.phase",
                "",
                a.phase.as_str(),
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Added,
                "stage.order_index",
                "",
                a.order_index.to_string(),
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Added,
                "stage.strategy",
                "",
                a.strategy.as_str(),
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Added,
                "stage.atomic_checkpoint_barrier",
                "",
                a.atomic_checkpoint_barrier.to_string(),
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Added,
                "stage.protected",
                "",
                a.protected.to_string(),
            );
            for (step_id, step) in &a.steps {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Added,
                    format!("stage.steps.{step_id}"),
                    "",
                    format!(
                        "mod={} kind={} strategy={} protected={} checkpoint={}",
                        step.mod_id,
                        step.kind.as_str(),
                        step.strategy.as_str(),
                        step.protected,
                        step.rollback_checkpoint_required
                    ),
                );
            }
        }
        (Some(b), None) => {
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Removed,
                "stage.phase",
                b.phase.as_str(),
                "",
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Removed,
                "stage.strategy",
                b.strategy.as_str(),
                "",
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Removed,
                "stage.atomic_checkpoint_barrier",
                b.atomic_checkpoint_barrier.to_string(),
                "",
            );
            push_diff(
                &mut lines,
                ModHotReloadPlanDiffLineKind::Removed,
                "stage.protected",
                b.protected.to_string(),
                "",
            );
            for (step_id, step) in &b.steps {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Removed,
                    format!("stage.steps.{step_id}"),
                    format!(
                        "mod={} kind={} strategy={}",
                        step.mod_id,
                        step.kind.as_str(),
                        step.strategy.as_str()
                    ),
                    "",
                );
            }
        }
        (Some(b), Some(a)) => {
            if b.phase != a.phase {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Changed,
                    "stage.phase",
                    b.phase.as_str(),
                    a.phase.as_str(),
                );
            }
            if b.order_index != a.order_index {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Changed,
                    "stage.order_index",
                    b.order_index.to_string(),
                    a.order_index.to_string(),
                );
            }
            if b.strategy != a.strategy {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Changed,
                    "stage.strategy",
                    b.strategy.as_str(),
                    a.strategy.as_str(),
                );
            }
            if b.atomic_checkpoint_barrier != a.atomic_checkpoint_barrier {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Changed,
                    "stage.atomic_checkpoint_barrier",
                    b.atomic_checkpoint_barrier.to_string(),
                    a.atomic_checkpoint_barrier.to_string(),
                );
            }
            if b.protected != a.protected {
                push_diff(
                    &mut lines,
                    ModHotReloadPlanDiffLineKind::Changed,
                    "stage.protected",
                    b.protected.to_string(),
                    a.protected.to_string(),
                );
            }
            let all_step_ids: BTreeSet<&String> = b.steps.keys().chain(a.steps.keys()).collect();
            for step_id in all_step_ids {
                match (b.steps.get(step_id), a.steps.get(step_id)) {
                    (None, Some(sa)) => push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Added,
                        format!("stage.steps.{step_id}"),
                        "",
                        format!(
                            "mod={} kind={} strategy={}",
                            sa.mod_id,
                            sa.kind.as_str(),
                            sa.strategy.as_str()
                        ),
                    ),
                    (Some(sb), None) => push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Removed,
                        format!("stage.steps.{step_id}"),
                        format!(
                            "mod={} kind={} strategy={}",
                            sb.mod_id,
                            sb.kind.as_str(),
                            sb.strategy.as_str()
                        ),
                        "",
                    ),
                    (Some(sb), Some(sa)) if sb != sa => {
                        if sb.strategy != sa.strategy {
                            push_diff(
                                &mut lines,
                                ModHotReloadPlanDiffLineKind::Changed,
                                format!("stage.steps.{step_id}.strategy"),
                                sb.strategy.as_str(),
                                sa.strategy.as_str(),
                            );
                        }
                        if sb.kind != sa.kind {
                            push_diff(
                                &mut lines,
                                ModHotReloadPlanDiffLineKind::Changed,
                                format!("stage.steps.{step_id}.kind"),
                                sb.kind.as_str(),
                                sa.kind.as_str(),
                            );
                        }
                        if sb.depends_on_steps != sa.depends_on_steps {
                            push_diff(
                                &mut lines,
                                ModHotReloadPlanDiffLineKind::Changed,
                                format!("stage.steps.{step_id}.depends_on_steps"),
                                format_set_compact(&sb.depends_on_steps),
                                format_set_compact(&sa.depends_on_steps),
                            );
                        }
                        if sb.rollback_checkpoint_required != sa.rollback_checkpoint_required {
                            push_diff(
                                &mut lines,
                                ModHotReloadPlanDiffLineKind::Changed,
                                format!("stage.steps.{step_id}.rollback_checkpoint_required"),
                                sb.rollback_checkpoint_required.to_string(),
                                sa.rollback_checkpoint_required.to_string(),
                            );
                        }
                        if sb.protected != sa.protected {
                            push_diff(
                                &mut lines,
                                ModHotReloadPlanDiffLineKind::Changed,
                                format!("stage.steps.{step_id}.protected"),
                                sb.protected.to_string(),
                                sa.protected.to_string(),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        (None, None) => {}
    }
    lines
}

fn build_item_forward_diff(item: &ModHotReloadPlanDeltaItemInput) -> Vec<ModHotReloadPlanDiffLine> {
    let mut lines = Vec::new();
    match item.item_kind {
        ModHotReloadPlanDeltaItemKind::ExecutionStrategy => {
            let b = item.before_strategy.map_or("", |s| s.as_str());
            let a = item.after_strategy.map_or("", |s| s.as_str());
            let kind = match item.op_kind {
                ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanDiffLineKind::Added,
                ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadPlanDiffLineKind::Removed,
                ModHotReloadPlanDeltaOpKind::Update => ModHotReloadPlanDiffLineKind::Changed,
            };
            push_diff(&mut lines, kind, "plan.effective_strategy", b, a);
        }
        ModHotReloadPlanDeltaItemKind::CheckpointPolicy => {
            match (&item.before_checkpoint, &item.after_checkpoint) {
                (None, Some(a)) => {
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Added,
                        "checkpoint.require_atomic_checkpoint",
                        "",
                        a.require_atomic_checkpoint.to_string(),
                    );
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Added,
                        "checkpoint.expected_checkpoint_digest_hex",
                        "",
                        &a.expected_checkpoint_digest_hex,
                    );
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Added,
                        "checkpoint.guarded_mod_ids",
                        "",
                        format_set_compact(&a.guarded_mod_ids),
                    );
                }
                (Some(b), None) => {
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Removed,
                        "checkpoint.require_atomic_checkpoint",
                        b.require_atomic_checkpoint.to_string(),
                        "",
                    );
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Removed,
                        "checkpoint.expected_checkpoint_digest_hex",
                        &b.expected_checkpoint_digest_hex,
                        "",
                    );
                }
                (Some(b), Some(a)) => {
                    if b.require_atomic_checkpoint != a.require_atomic_checkpoint {
                        push_diff(
                            &mut lines,
                            ModHotReloadPlanDiffLineKind::Changed,
                            "checkpoint.require_atomic_checkpoint",
                            b.require_atomic_checkpoint.to_string(),
                            a.require_atomic_checkpoint.to_string(),
                        );
                    }
                    if b.expected_checkpoint_digest_hex != a.expected_checkpoint_digest_hex {
                        push_diff(
                            &mut lines,
                            ModHotReloadPlanDiffLineKind::Changed,
                            "checkpoint.expected_checkpoint_digest_hex",
                            &b.expected_checkpoint_digest_hex,
                            &a.expected_checkpoint_digest_hex,
                        );
                    }
                    if b.guarded_mod_ids != a.guarded_mod_ids {
                        push_diff(
                            &mut lines,
                            ModHotReloadPlanDiffLineKind::Changed,
                            "checkpoint.guarded_mod_ids",
                            format_set_compact(&b.guarded_mod_ids),
                            format_set_compact(&a.guarded_mod_ids),
                        );
                    }
                }
                (None, None) => {}
            }
        }
        ModHotReloadPlanDeltaItemKind::StageSpec => {
            lines = build_stage_diff(item.before_stage.as_ref(), item.after_stage.as_ref());
        }
        ModHotReloadPlanDeltaItemKind::MountEdge => {
            match (&item.before_mount_edge, &item.after_mount_edge) {
                (None, Some(a)) => {
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Added,
                        "mount_edge.route",
                        "",
                        format!(
                            "{} -> {} ({}, hard={})",
                            a.source_mod_id, a.target_mod_id, a.asset_path, a.hard_dependency
                        ),
                    );
                }
                (Some(b), None) => {
                    push_diff(
                        &mut lines,
                        ModHotReloadPlanDiffLineKind::Removed,
                        "mount_edge.route",
                        format!(
                            "{} -> {} ({}, hard={})",
                            b.source_mod_id, b.target_mod_id, b.asset_path, b.hard_dependency
                        ),
                        "",
                    );
                }
                (Some(b), Some(a)) => {
                    if b.asset_path != a.asset_path {
                        push_diff(
                            &mut lines,
                            ModHotReloadPlanDiffLineKind::Changed,
                            "mount_edge.asset_path",
                            &b.asset_path,
                            &a.asset_path,
                        );
                    }
                    if b.hard_dependency != a.hard_dependency {
                        push_diff(
                            &mut lines,
                            ModHotReloadPlanDiffLineKind::Changed,
                            "mount_edge.hard_dependency",
                            b.hard_dependency.to_string(),
                            a.hard_dependency.to_string(),
                        );
                    }
                }
                (None, None) => {}
            }
        }
        ModHotReloadPlanDeltaItemKind::ProtectedModPolicy
        | ModHotReloadPlanDeltaItemKind::ProtectedStagePolicy => {
            let path = match item.item_kind {
                ModHotReloadPlanDeltaItemKind::ProtectedModPolicy => "policy.protected_mod_ids",
                _ => "policy.protected_stage_ids",
            };
            let kind = match item.op_kind {
                ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanDiffLineKind::Added,
                ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadPlanDiffLineKind::Removed,
                ModHotReloadPlanDeltaOpKind::Update => ModHotReloadPlanDiffLineKind::Changed,
            };
            push_diff(
                &mut lines,
                kind,
                path,
                item.before_value.as_deref().unwrap_or(""),
                item.after_value.as_deref().unwrap_or(""),
            );
        }
    }
    lines
}

fn build_rollback_preview(
    item: &ModHotReloadPlanDeltaItemInput,
    base_revision: u64,
    forward_diff: &[ModHotReloadPlanDiffLine],
    effective_strategy: ModHotReloadPlanDeltaStrategy,
) -> ModHotReloadPlanRollbackPreview {
    let inverse_op_kind = item.op_kind.inverse();
    let diff_lines: Vec<ModHotReloadPlanDiffLine> = forward_diff
        .iter()
        .map(|l| ModHotReloadPlanDiffLine {
            kind: l.kind.inverse(),
            field_path: l.field_path.clone(),
            before_value: l.after_value.clone(),
            after_value: l.before_value.clone(),
        })
        .collect();
    let restores_atomic_checkpoint = item
        .before_checkpoint
        .as_ref()
        .is_some_and(|c| c.require_atomic_checkpoint)
        || item
            .before_stage
            .as_ref()
            .is_some_and(|s| s.atomic_checkpoint_barrier);
    let requires_cold_restart = effective_strategy.requires_cold_restart()
        || item
            .before_strategy
            .is_some_and(ModHotReloadPlanDeltaStrategy::requires_cold_restart)
        || item
            .before_stage
            .as_ref()
            .is_some_and(|s| s.strategy.requires_cold_restart());
    let preview_digest_blake3 = compute_diff_preview_digest(
        inverse_op_kind,
        base_revision,
        restores_atomic_checkpoint,
        requires_cold_restart,
        &diff_lines,
    );
    ModHotReloadPlanRollbackPreview {
        inverse_op_kind,
        target_revision: base_revision,
        restores_atomic_checkpoint,
        requires_cold_restart,
        diff_lines,
        preview_digest_blake3,
    }
}

fn push_flag(
    flags: &mut Vec<ModHotReloadPlanRiskFlag>,
    kind: ModHotReloadPlanRiskKind,
    level: ModHotReloadPlanPolicyViolationLevel,
    code: impl Into<String>,
    message: impl Into<String>,
) {
    flags.push(ModHotReloadPlanRiskFlag {
        kind,
        level,
        code: code.into(),
        message: message.into(),
    });
}

fn highest_level(
    flags: &[ModHotReloadPlanRiskFlag],
) -> Option<ModHotReloadPlanPolicyViolationLevel> {
    flags.iter().map(|f| f.level).max()
}

fn collect_all_known_steps(batch: &ModHotReloadPlanDeltaPatchBatchInput) -> BTreeSet<String> {
    let mut known = batch.approval_policy.known_step_ids.clone();
    for item in &batch.items {
        if let Some(st) = &item.after_stage {
            for step_id in st.steps.keys() {
                known.insert(step_id.clone());
            }
        }
    }
    known
}

fn evaluate_item(
    batch: &ModHotReloadPlanDeltaPatchBatchInput,
    item: &ModHotReloadPlanDeltaItemInput,
    all_known_steps: &BTreeSet<String>,
) -> ModHotReloadPlanDeltaItemView {
    let policy = &batch.approval_policy;
    let mut risk_flags = Vec::new();
    let mut badges = BTreeSet::new();
    let mut affected_mod_ids = BTreeSet::new();
    let mut affected_stage_ids = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut touches_protected_core = false;
    let mut has_dag_alert = false;

    let stage_phase = item
        .after_stage
        .as_ref()
        .or(item.before_stage.as_ref())
        .map(|s| s.phase);

    let mut effective_strategy = item
        .after_strategy
        .or(item.before_strategy)
        .or_else(|| item.after_stage.as_ref().map(|s| s.strategy))
        .or_else(|| item.before_stage.as_ref().map(|s| s.strategy))
        .unwrap_or(ModHotReloadPlanDeltaStrategy::HotSwap);

    // Collect affected mods/stages/tags & check step-level strategies
    if let Some(st) = &item.before_stage {
        affected_stage_ids.insert(st.stage_id.clone());
        tags.extend(st.tags.iter().cloned());
        for step in st.steps.values() {
            affected_mod_ids.insert(step.mod_id.clone());
            tags.extend(step.tags.iter().cloned());
        }
    }
    if let Some(st) = &item.after_stage {
        affected_stage_ids.insert(st.stage_id.clone());
        tags.extend(st.tags.iter().cloned());
        for step in st.steps.values() {
            affected_mod_ids.insert(step.mod_id.clone());
            tags.extend(step.tags.iter().cloned());
            if step.strategy.severity_rank() > effective_strategy.severity_rank() {
                effective_strategy = step.strategy;
            }
            if step.kind == ModHotReloadPlanStepKind::ColdRestartBarrier {
                effective_strategy = ModHotReloadPlanDeltaStrategy::ColdRestartRequired;
            }
        }
    }
    if let Some(e) = &item.before_mount_edge {
        affected_mod_ids.insert(e.source_mod_id.clone());
        affected_mod_ids.insert(e.target_mod_id.clone());
    }
    if let Some(e) = &item.after_mount_edge {
        affected_mod_ids.insert(e.source_mod_id.clone());
        affected_mod_ids.insert(e.target_mod_id.clone());
    }
    if let Some(cp) = &item.before_checkpoint {
        affected_mod_ids.extend(cp.guarded_mod_ids.iter().cloned());
    }
    if let Some(cp) = &item.after_checkpoint {
        affected_mod_ids.extend(cp.guarded_mod_ids.iter().cloned());
    }
    if item.item_kind == ModHotReloadPlanDeltaItemKind::ProtectedModPolicy {
        if let Some(v) = &item.before_value {
            affected_mod_ids.insert(v.clone());
        }
        if let Some(v) = &item.after_value {
            affected_mod_ids.insert(v.clone());
        }
    }
    if item.item_kind == ModHotReloadPlanDeltaItemKind::ProtectedStagePolicy {
        if let Some(v) = &item.before_value {
            affected_stage_ids.insert(v.clone());
        }
        if let Some(v) = &item.after_value {
            affected_stage_ids.insert(v.clone());
        }
    }

    // 1. Concurrent patch conflict check
    if batch.concurrent_conflict_item_ids.contains(&item.item_id) {
        badges.insert(ModHotReloadPlanStatusBadge::ConcurrentConflictAlert);
        push_flag(
            &mut risk_flags,
            ModHotReloadPlanRiskKind::ConcurrentPatchConflict,
            ModHotReloadPlanPolicyViolationLevel::Blocking,
            "CONCURRENT_PATCH_CONFLICT",
            format!("item `{}` conflicts with concurrent patch", item.item_id),
        );
    }

    // 2. ColdRestartRequired badge, strategy escalation & unauthorized downgrade
    if effective_strategy.requires_cold_restart() {
        badges.insert(ModHotReloadPlanStatusBadge::ColdRestartRequired);
        push_flag(
            &mut risk_flags,
            ModHotReloadPlanRiskKind::ColdRestartBarrierActive,
            ModHotReloadPlanPolicyViolationLevel::Warning,
            "COLD_RESTART_REQUIRED",
            format!("item `{}` requires cold restart barrier", item.item_id),
        );
    }

    let check_strategy_transition =
        |before_s: ModHotReloadPlanDeltaStrategy,
         after_s: ModHotReloadPlanDeltaStrategy,
         label: &str,
         risk_flags: &mut Vec<ModHotReloadPlanRiskFlag>,
         badges: &mut BTreeSet<ModHotReloadPlanStatusBadge>| {
            if before_s.requires_cold_restart() && !after_s.requires_cold_restart() {
                badges.insert(ModHotReloadPlanStatusBadge::ColdRestartRequired);
                if !policy.allow_cold_restart_downgrade && !item.override_approved {
                    push_flag(
                        risk_flags,
                        ModHotReloadPlanRiskKind::ColdRestartDowngradeBlocked,
                        ModHotReloadPlanPolicyViolationLevel::Blocking,
                        "COLD_RESTART_DOWNGRADE_BLOCKED",
                        format!(
                            "{label} attempts unauthorized downgrade from cold_restart_required to {}",
                            after_s.as_str()
                        ),
                    );
                }
            } else if after_s.severity_rank() > before_s.severity_rank() {
                push_flag(
                    risk_flags,
                    ModHotReloadPlanRiskKind::StrategyEscalation,
                    ModHotReloadPlanPolicyViolationLevel::Warning,
                    "STRATEGY_ESCALATION",
                    format!(
                        "{label} escalates reload strategy from {} to {}",
                        before_s.as_str(),
                        after_s.as_str()
                    ),
                );
            }
        };

    if let (Some(bs), Some(as_)) = (item.before_strategy, item.after_strategy) {
        check_strategy_transition(bs, as_, "plan strategy", &mut risk_flags, &mut badges);
    }
    if let (Some(bst), Some(ast)) = (&item.before_stage, &item.after_stage) {
        check_strategy_transition(
            bst.strategy,
            ast.strategy,
            &format!("stage `{}`", ast.stage_id),
            &mut risk_flags,
            &mut badges,
        );
    }

    // 3. Protected core mods & protected stages gates
    for mod_id in &affected_mod_ids {
        if policy.protected_mod_ids.contains(mod_id) {
            touches_protected_core = true;
            badges.insert(ModHotReloadPlanStatusBadge::ProtectedCoreMod);
            if item.item_kind == ModHotReloadPlanDeltaItemKind::ProtectedModPolicy
                && item.op_kind == ModHotReloadPlanDeltaOpKind::Remove
            {
                if !policy.allow_protected_mutation && !item.override_approved {
                    push_flag(
                        &mut risk_flags,
                        ModHotReloadPlanRiskKind::ProtectedModSetRemovalBlocked,
                        ModHotReloadPlanPolicyViolationLevel::Blocking,
                        "PROTECTED_MOD_SET_REMOVAL_BLOCKED",
                        format!(
                            "removing protected core mod `{mod_id}` from protection set is blocked"
                        ),
                    );
                }
            } else if !policy.allow_protected_mutation
                && !policy.approved_protected_mod_ids.contains(mod_id)
                && !item.override_approved
            {
                push_flag(
                    &mut risk_flags,
                    ModHotReloadPlanRiskKind::ProtectedModMutationBlocked,
                    ModHotReloadPlanPolicyViolationLevel::Blocking,
                    "PROTECTED_MOD_MUTATION_BLOCKED",
                    format!("mutation touching protected core mod `{mod_id}` requires approval"),
                );
            }
        }
    }

    let stage_explicitly_protected = item.before_stage.as_ref().is_some_and(|s| s.protected)
        || item.after_stage.as_ref().is_some_and(|s| s.protected)
        || item
            .before_stage
            .as_ref()
            .is_some_and(|s| s.steps.values().any(|st| st.protected))
        || item
            .after_stage
            .as_ref()
            .is_some_and(|s| s.steps.values().any(|st| st.protected));

    if stage_explicitly_protected {
        touches_protected_core = true;
        badges.insert(ModHotReloadPlanStatusBadge::ProtectedStage);
    }

    for stage_id in &affected_stage_ids {
        let is_protected_stage =
            policy.protected_stage_ids.contains(stage_id) || stage_explicitly_protected;
        if is_protected_stage {
            touches_protected_core = true;
            badges.insert(ModHotReloadPlanStatusBadge::ProtectedStage);
            if item.item_kind == ModHotReloadPlanDeltaItemKind::ProtectedStagePolicy
                && item.op_kind == ModHotReloadPlanDeltaOpKind::Remove
            {
                if !policy.allow_protected_mutation && !item.override_approved {
                    push_flag(
                        &mut risk_flags,
                        ModHotReloadPlanRiskKind::ProtectedStageSetRemovalBlocked,
                        ModHotReloadPlanPolicyViolationLevel::Blocking,
                        "PROTECTED_STAGE_SET_REMOVAL_BLOCKED",
                        format!(
                            "removing protected stage `{stage_id}` from protection set is blocked"
                        ),
                    );
                }
            } else if !policy.allow_protected_mutation
                && !policy.approved_protected_stage_ids.contains(stage_id)
                && !item.override_approved
            {
                push_flag(
                    &mut risk_flags,
                    ModHotReloadPlanRiskKind::ProtectedStageMutationBlocked,
                    ModHotReloadPlanPolicyViolationLevel::Blocking,
                    "PROTECTED_STAGE_MUTATION_BLOCKED",
                    format!("mutation touching protected stage `{stage_id}` requires approval"),
                );
            }
        }
    }

    // 4. Atomic checkpoint policy gates
    if let (Some(bcp), Some(acp)) = (&item.before_checkpoint, &item.after_checkpoint) {
        if bcp.require_atomic_checkpoint || acp.require_atomic_checkpoint {
            badges.insert(ModHotReloadPlanStatusBadge::AtomicCheckpointGate);
        }
        if bcp.require_atomic_checkpoint
            && !acp.require_atomic_checkpoint
            && !policy.allow_atomic_checkpoint_downgrade
            && !item.override_approved
        {
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::AtomicCheckpointPolicyViolation,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "ATOMIC_CHECKPOINT_DOWNGRADE_BLOCKED",
                "disabling require_atomic_checkpoint is blocked by policy",
            );
        }
        if policy.require_atomic_checkpoint_integrity
            && acp.require_atomic_checkpoint
            && (!is_valid_mod_hot_reload_plan_digest_hex(&acp.expected_checkpoint_digest_hex)
                || !is_valid_mod_hot_reload_plan_digest_hex(&acp.baseline_load_plan_digest_hex)
                || !is_valid_mod_hot_reload_plan_digest_hex(&acp.baseline_overlay_digest_hex))
        {
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::AtomicCheckpointPolicyViolation,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "ATOMIC_CHECKPOINT_DIGEST_INVALID",
                "atomic checkpoint policy requires valid 64-hex BLAKE3 digests",
            );
        }
    } else if let Some(acp) = &item.after_checkpoint
        && acp.require_atomic_checkpoint
    {
        badges.insert(ModHotReloadPlanStatusBadge::AtomicCheckpointGate);
        if policy.require_atomic_checkpoint_integrity
            && (!is_valid_mod_hot_reload_plan_digest_hex(&acp.expected_checkpoint_digest_hex)
                || !is_valid_mod_hot_reload_plan_digest_hex(&acp.baseline_load_plan_digest_hex)
                || !is_valid_mod_hot_reload_plan_digest_hex(&acp.baseline_overlay_digest_hex))
        {
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::AtomicCheckpointPolicyViolation,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "ATOMIC_CHECKPOINT_DIGEST_INVALID",
                "atomic checkpoint policy requires valid 64-hex BLAKE3 digests",
            );
        }
    }

    if let Some(bst) = &item.before_stage {
        if bst.atomic_checkpoint_barrier {
            badges.insert(ModHotReloadPlanStatusBadge::AtomicCheckpointGate);
            let after_has_barrier = item
                .after_stage
                .as_ref()
                .is_some_and(|s| s.atomic_checkpoint_barrier);
            if !after_has_barrier
                && !policy.allow_atomic_checkpoint_downgrade
                && !item.override_approved
            {
                push_flag(
                    &mut risk_flags,
                    ModHotReloadPlanRiskKind::AtomicCheckpointPolicyViolation,
                    ModHotReloadPlanPolicyViolationLevel::Blocking,
                    "STAGE_CHECKPOINT_BARRIER_REMOVED",
                    format!(
                        "removing atomic_checkpoint_barrier from stage `{}` is blocked",
                        bst.stage_id
                    ),
                );
            }
        }
    } else if let Some(ast) = &item.after_stage
        && ast.atomic_checkpoint_barrier
    {
        badges.insert(ModHotReloadPlanStatusBadge::AtomicCheckpointGate);
    }

    // 5. DAG cycle & dangling step dependency diagnostics
    if let Some(ast) = &item.after_stage {
        let cycle_nodes = detect_step_cycles(&ast.steps);
        if !cycle_nodes.is_empty() {
            has_dag_alert = true;
            badges.insert(ModHotReloadPlanStatusBadge::DagCycleAlert);
            let level = if policy.strict_dependency_acyclic_check {
                ModHotReloadPlanPolicyViolationLevel::Blocking
            } else {
                ModHotReloadPlanPolicyViolationLevel::Warning
            };
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::StepDependencyCycle,
                level,
                "STEP_DEPENDENCY_CYCLE",
                format!(
                    "stage `{}` contains step dependency cycle: {}",
                    ast.stage_id,
                    format_set_compact(&cycle_nodes)
                ),
            );
        }

        let mut dangling = BTreeSet::new();
        for step in ast.steps.values() {
            for dep in &step.depends_on_steps {
                if !ast.steps.contains_key(dep) && !all_known_steps.contains(dep) {
                    dangling.insert(format!("{}->{}", step.step_id, dep));
                }
            }
        }
        if !dangling.is_empty() {
            has_dag_alert = true;
            badges.insert(ModHotReloadPlanStatusBadge::DanglingDependencyAlert);
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::DanglingStepDependency,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "DANGLING_STEP_DEPENDENCY",
                format!(
                    "stage `{}` references unknown step dependencies: {}",
                    ast.stage_id,
                    format_set_compact(&dangling)
                ),
            );
        }
    }

    // 6. Approval token gate
    if item.requires_approval_token || policy.required_approval_token.is_some() {
        badges.insert(ModHotReloadPlanStatusBadge::ApprovalTokenGate);
        let effective_token = item
            .approval_token
            .as_deref()
            .or(batch.approval_token.as_deref());
        let token_ok = match (effective_token, policy.required_approval_token.as_deref()) {
            (Some(tok), Some(req)) => {
                is_valid_mod_hot_reload_plan_approval_token(tok) && tok == req
            }
            (Some(tok), None) => is_valid_mod_hot_reload_plan_approval_token(tok),
            (None, _) => false,
        };
        if !token_ok {
            push_flag(
                &mut risk_flags,
                ModHotReloadPlanRiskKind::InvalidOrMissingApprovalToken,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "INVALID_OR_MISSING_APPROVAL_TOKEN",
                format!(
                    "item `{}` requires a valid matching approval token",
                    item.item_id
                ),
            );
        }
    }

    // 7. Forward diff, noop detection & rollback preview
    let forward_diff = build_item_forward_diff(item);
    if forward_diff.is_empty() {
        let level = if policy.allow_noop_patch {
            ModHotReloadPlanPolicyViolationLevel::Info
        } else {
            ModHotReloadPlanPolicyViolationLevel::Blocking
        };
        push_flag(
            &mut risk_flags,
            ModHotReloadPlanRiskKind::NoopDelta,
            level,
            "NOOP_DELTA_ITEM",
            format!(
                "item `{}` produces no observable state change",
                item.item_id
            ),
        );
    }

    let rollback_preview =
        build_rollback_preview(item, batch.base_revision, &forward_diff, effective_strategy);

    let highest_violation_level = highest_level(&risk_flags);
    let is_blocking =
        highest_violation_level == Some(ModHotReloadPlanPolicyViolationLevel::Blocking);
    if !is_blocking && !effective_strategy.requires_cold_restart() {
        badges.insert(ModHotReloadPlanStatusBadge::HotReloadReady);
    }

    let mut view_item = ModHotReloadPlanDeltaItemView {
        item_id: item.item_id.clone(),
        item_kind: item.item_kind,
        op_kind: item.op_kind,
        target_id: item.target_id.clone(),
        effective_strategy,
        stage_phase,
        affected_mod_ids,
        affected_stage_ids,
        tags,
        badges,
        highest_violation_level,
        is_blocking,
        requires_cold_restart: effective_strategy.requires_cold_restart(),
        touches_protected_core,
        has_dag_alert,
        reason: item.reason.clone(),
        risk_flags,
        forward_diff,
        rollback_preview,
        review_status: ModHotReloadPlanReviewStatus::Pending,
        pending_confirmation: None,
        decision: None,
        item_digest_blake3: String::new(),
    };
    view_item.item_digest_blake3 = compute_item_digest(&view_item);
    view_item
}

// ---------------------------------------------------------------------------
// ViewModel
// ---------------------------------------------------------------------------

/// Headless, pure data-driven UI ViewModel for Mod Hot-Reload Plan Delta Patches.
#[derive(Debug, Clone)]
pub struct ModHotReloadPlanDeltaPatchViewModel {
    schema_version: u32,
    view_revision: u64,
    token_nonce: u64,
    patch_id: String,
    sequence: u64,
    workspace_id: String,
    plan_id: String,
    base_revision: u64,
    target_revision: u64,
    base_effective_strategy: ModHotReloadPlanDeltaStrategy,
    target_effective_strategy: ModHotReloadPlanDeltaStrategy,
    author: String,
    reason: String,
    payload_digest_valid: bool,
    content_digest_valid: bool,
    audit_chain_valid: bool,
    integrity_coverage_bps: u32,
    payload_blake3_hex: String,
    content_blake3_hex: String,
    expected_payload_blake3_hex: String,
    expected_content_blake3_hex: String,
    audit_hash_hex: Option<String>,
    approval_notes: Vec<String>,
    batch_risk_flags: Vec<ModHotReloadPlanRiskFlag>,
    batch_review_status: ModHotReloadPlanReviewStatus,
    batch_pending_confirmation: Option<ModHotReloadPlanPendingConfirmation>,
    batch_decision: Option<ModHotReloadPlanReviewDecision>,
    items: BTreeMap<String, ModHotReloadPlanDeltaItemView>,
    annotations: BTreeMap<String, ModHotReloadPlanDeltaAnnotation>,
    used_confirm_tokens: BTreeSet<String>,
    filter: ModHotReloadPlanDeltaFilter,
    sort_order: ModHotReloadPlanDeltaSortOrder,
    pagination: ModHotReloadPlanDeltaPagination,
    selected_item_id: Option<String>,
}

impl ModHotReloadPlanDeltaPatchViewModel {
    /// Projects a `ModHotReloadPlanDeltaPatchBatchInput` into a deterministic ViewModel.
    #[must_use]
    pub fn from_batch(batch: &ModHotReloadPlanDeltaPatchBatchInput) -> Self {
        let expected_payload = compute_mod_hot_reload_plan_delta_payload_blake3_hex(batch);
        let expected_content =
            compute_mod_hot_reload_plan_delta_content_blake3_hex(batch, &expected_payload);
        let expected_audit =
            compute_mod_hot_reload_plan_delta_audit_hash_hex(batch, &expected_content);

        let mut batch_risk_flags = Vec::new();

        // Digest format checks
        for (label, digest) in [
            ("base_snapshot_blake3_hex", &batch.base_snapshot_blake3_hex),
            (
                "target_snapshot_blake3_hex",
                &batch.target_snapshot_blake3_hex,
            ),
            ("payload_blake3_hex", &batch.payload_blake3_hex),
            ("content_blake3_hex", &batch.content_blake3_hex),
        ] {
            if !is_valid_mod_hot_reload_plan_digest_hex(digest) {
                push_flag(
                    &mut batch_risk_flags,
                    ModHotReloadPlanRiskKind::InvalidDigestFormat,
                    ModHotReloadPlanPolicyViolationLevel::Blocking,
                    "INVALID_DIGEST_FORMAT",
                    format!("{label} is not a valid 64-char lowercase hex BLAKE3 digest"),
                );
            }
        }

        // Layer-1 payload digest verification
        let payload_digest_valid = batch.payload_blake3_hex == expected_payload;
        if !payload_digest_valid {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::PayloadDigestMismatch,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "PAYLOAD_DIGEST_MISMATCH",
                "layer-1 payload_blake3_hex does not match canonical delta items",
            );
        }

        // Layer-2 content digest verification
        let content_digest_valid = batch.content_blake3_hex == expected_content;
        if !content_digest_valid {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::ContentDigestMismatch,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "CONTENT_DIGEST_MISMATCH",
                "layer-2 content_blake3_hex does not match canonical patch envelope",
            );
        }

        // Audit chain verification
        let mut audit_chain_valid = true;
        if let Some(exp_prev) = &batch.expected_prev_audit_hash
            && batch.prev_audit_hash.as_deref() != Some(exp_prev.as_str())
        {
            audit_chain_valid = false;
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::AuditChainBroken,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "AUDIT_CHAIN_PREV_MISMATCH",
                "prev_audit_hash does not match expected predecessor audit hash",
            );
        }
        if let Some(provided_audit) = &batch.audit_hash
            && (!is_valid_mod_hot_reload_plan_digest_hex(provided_audit)
                || provided_audit != &expected_audit)
        {
            audit_chain_valid = false;
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::AuditChainBroken,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "AUDIT_HASH_MISMATCH",
                "audit_hash does not match canonical audit chain digest",
            );
        }

        // Baseline drift & revision regression
        if let Some(exp_rev) = batch.expected_base_revision
            && batch.base_revision != exp_rev
        {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::BaselineDrift,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "BASE_REVISION_DRIFT",
                format!(
                    "base_revision {} differs from expected_base_revision {exp_rev}",
                    batch.base_revision
                ),
            );
        }
        if let Some(exp_snap) = &batch.expected_base_snapshot_blake3_hex
            && &batch.base_snapshot_blake3_hex != exp_snap
        {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::BaselineDrift,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "BASE_SNAPSHOT_DRIFT",
                "base_snapshot_blake3_hex differs from expected baseline snapshot",
            );
        }
        if batch.target_revision < batch.base_revision
            && !batch.approval_policy.allow_revision_regression
        {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::RevisionRegression,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "REVISION_REGRESSION",
                format!(
                    "target_revision {} regresses below base_revision {}",
                    batch.target_revision, batch.base_revision
                ),
            );
        }

        // Batch-level cold restart downgrade check
        if batch.base_effective_strategy.requires_cold_restart()
            && !batch.target_effective_strategy.requires_cold_restart()
            && !batch.approval_policy.allow_cold_restart_downgrade
        {
            push_flag(
                &mut batch_risk_flags,
                ModHotReloadPlanRiskKind::ColdRestartDowngradeBlocked,
                ModHotReloadPlanPolicyViolationLevel::Blocking,
                "BATCH_COLD_RESTART_DOWNGRADE_BLOCKED",
                "batch attempts unauthorized cold-restart strategy downgrade",
            );
        }

        // Integrity coverage bps across the 3 integrity layers (payload, content, audit)
        let valid_layers = u32::from(payload_digest_valid)
            + u32::from(content_digest_valid)
            + u32::from(audit_chain_valid);
        let integrity_coverage_bps = if valid_layers == 3 {
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE
        } else {
            (valid_layers * MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE) / 3
        };

        let all_known_steps = collect_all_known_steps(batch);
        let mut items = BTreeMap::new();
        for raw_item in &batch.items {
            let evaluated = evaluate_item(batch, raw_item, &all_known_steps);
            items.insert(evaluated.item_id.clone(), evaluated);
        }

        let mut approval_notes = batch.approval_notes.clone();
        approval_notes.sort();

        Self {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            view_revision: 1,
            token_nonce: 0,
            patch_id: batch.patch_id.clone(),
            sequence: batch.sequence,
            workspace_id: batch.workspace_id.clone(),
            plan_id: batch.plan_id.clone(),
            base_revision: batch.base_revision,
            target_revision: batch.target_revision,
            base_effective_strategy: batch.base_effective_strategy,
            target_effective_strategy: batch.target_effective_strategy,
            author: batch.author.clone(),
            reason: batch.reason.clone(),
            payload_digest_valid,
            content_digest_valid,
            audit_chain_valid,
            integrity_coverage_bps,
            payload_blake3_hex: batch.payload_blake3_hex.clone(),
            content_blake3_hex: batch.content_blake3_hex.clone(),
            expected_payload_blake3_hex: expected_payload,
            expected_content_blake3_hex: expected_content,
            audit_hash_hex: batch.audit_hash.clone().or(Some(expected_audit)),
            approval_notes,
            batch_risk_flags,
            batch_review_status: ModHotReloadPlanReviewStatus::Pending,
            batch_pending_confirmation: None,
            batch_decision: None,
            items,
            annotations: BTreeMap::new(),
            used_confirm_tokens: BTreeSet::new(),
            filter: ModHotReloadPlanDeltaFilter::default(),
            sort_order: ModHotReloadPlanDeltaSortOrder::default(),
            pagination: ModHotReloadPlanDeltaPagination::default(),
            selected_item_id: None,
        }
    }

    /// Current optimistic-concurrency revision of the ViewModel.
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// Dispatches a UI action and returns resulting intents + updated revision.
    pub fn dispatch(
        &mut self,
        action: ModHotReloadPlanDeltaPatchAction,
    ) -> Result<ModHotReloadPlanDeltaPatchDispatchResult, ModHotReloadPlanDeltaPatchError> {
        let mut intents = Vec::new();
        match action {
            ModHotReloadPlanDeltaPatchAction::SelectItem { item_id } => {
                if let Some(ref id) = item_id
                    && !self.items.contains_key(id)
                {
                    return Err(ModHotReloadPlanDeltaPatchError::UnknownItemId {
                        item_id: id.clone(),
                    });
                }
                self.selected_item_id = item_id;
                self.view_revision += 1;
            }
            ModHotReloadPlanDeltaPatchAction::SetFilter(filter) => {
                self.filter = filter;
                self.pagination.page = 0;
                self.view_revision += 1;
            }
            ModHotReloadPlanDeltaPatchAction::ResetFilter => {
                self.filter = ModHotReloadPlanDeltaFilter::default();
                self.pagination.page = 0;
                self.view_revision += 1;
            }
            ModHotReloadPlanDeltaPatchAction::SetSortOrder(order) => {
                self.sort_order = order;
                self.view_revision += 1;
            }
            ModHotReloadPlanDeltaPatchAction::SetPagination(mut pagination) => {
                if pagination.page_size == 0 {
                    pagination.page_size = MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_PAGE_SIZE;
                }
                self.pagination = pagination;
                self.view_revision += 1;
            }
            ModHotReloadPlanDeltaPatchAction::RequestItemDecision {
                item_id,
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::EmptyActor);
                }
                let item = self.items.get(&item_id).ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::UnknownItemId {
                        item_id: item_id.clone(),
                    }
                })?;
                if verdict == ModHotReloadPlanReviewVerdict::Approve && item.is_blocking {
                    let blocking_flags = item
                        .risk_flags
                        .iter()
                        .filter(|f| f.level == ModHotReloadPlanPolicyViolationLevel::Blocking)
                        .count();
                    return Err(
                        ModHotReloadPlanDeltaPatchError::BlockingItemCannotBeApproved {
                            item_id,
                            blocking_flags,
                        },
                    );
                }
                self.token_nonce += 1;
                let token = derive_confirm_token(ConfirmTokenInput {
                    scope: "item",
                    patch_id: &self.patch_id,
                    target_id: &item_id,
                    verdict,
                    actor: &actor,
                    note: &note,
                    view_revision: self.view_revision,
                    nonce: self.token_nonce,
                });
                if let Some(mut_item) = self.items.get_mut(&item_id) {
                    if let Some(prev) = mut_item.pending_confirmation.take() {
                        self.used_confirm_tokens.insert(prev.confirm_token);
                    }
                    mut_item.pending_confirmation = Some(ModHotReloadPlanPendingConfirmation {
                        verdict,
                        actor,
                        note,
                        confirm_token: token.clone(),
                    });
                    mut_item.item_digest_blake3 = compute_item_digest(mut_item);
                }
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::ItemDecisionPending {
                    item_id,
                    verdict,
                    confirm_token: token,
                });
            }
            ModHotReloadPlanDeltaPatchAction::ConfirmItemDecision {
                item_id,
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(ModHotReloadPlanDeltaPatchError::TokenAlreadyConsumed {
                        confirm_token,
                    });
                }
                let item = self.items.get_mut(&item_id).ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::UnknownItemId {
                        item_id: item_id.clone(),
                    }
                })?;
                let pending = item.pending_confirmation.as_ref().ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::NoPendingConfirmation {
                        target: item_id.clone(),
                    }
                })?;
                if pending.confirm_token != confirm_token {
                    return Err(ModHotReloadPlanDeltaPatchError::InvalidConfirmToken {
                        target: item_id,
                    });
                }
                let committed = item.pending_confirmation.take().expect("checked pending");
                let verdict = committed.verdict;
                item.review_status = ModHotReloadPlanReviewStatus::from_verdict(verdict);
                item.decision = Some(ModHotReloadPlanReviewDecision {
                    verdict,
                    actor: committed.actor,
                    note: committed.note,
                    confirm_token: committed.confirm_token.clone(),
                });
                item.item_digest_blake3 = compute_item_digest(item);
                self.used_confirm_tokens.insert(confirm_token.clone());
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::ItemDecisionCommitted {
                    item_id,
                    verdict,
                    confirm_token,
                });
            }
            ModHotReloadPlanDeltaPatchAction::CancelItemDecision {
                item_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let item = self.items.get_mut(&item_id).ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::UnknownItemId {
                        item_id: item_id.clone(),
                    }
                })?;
                let cancelled = item.pending_confirmation.take().ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::NoPendingConfirmation {
                        target: item_id.clone(),
                    }
                })?;
                self.used_confirm_tokens.insert(cancelled.confirm_token);
                item.item_digest_blake3 = compute_item_digest(item);
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::ItemDecisionCancelled { item_id });
            }
            ModHotReloadPlanDeltaPatchAction::RequestBatchDecision {
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::EmptyActor);
                }
                if verdict == ModHotReloadPlanReviewVerdict::Approve {
                    let blocking_items =
                        self.items.values().filter(|i| i.is_blocking).count() as u32;
                    let blocking_batch_flags = self
                        .batch_risk_flags
                        .iter()
                        .filter(|f| f.level == ModHotReloadPlanPolicyViolationLevel::Blocking)
                        .count();
                    if blocking_items > 0 || blocking_batch_flags > 0 {
                        return Err(
                            ModHotReloadPlanDeltaPatchError::BlockingBatchCannotBeApproved {
                                blocking_items,
                                blocking_batch_flags,
                            },
                        );
                    }
                }
                self.token_nonce += 1;
                let token = derive_confirm_token(ConfirmTokenInput {
                    scope: "batch",
                    patch_id: &self.patch_id,
                    target_id: &self.patch_id,
                    verdict,
                    actor: &actor,
                    note: &note,
                    view_revision: self.view_revision,
                    nonce: self.token_nonce,
                });
                if let Some(prev) = self.batch_pending_confirmation.take() {
                    self.used_confirm_tokens.insert(prev.confirm_token);
                }
                self.batch_pending_confirmation = Some(ModHotReloadPlanPendingConfirmation {
                    verdict,
                    actor,
                    note,
                    confirm_token: token.clone(),
                });
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::BatchDecisionPending {
                    patch_id: self.patch_id.clone(),
                    verdict,
                    confirm_token: token,
                });
            }
            ModHotReloadPlanDeltaPatchAction::ConfirmBatchDecision {
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(ModHotReloadPlanDeltaPatchError::TokenAlreadyConsumed {
                        confirm_token,
                    });
                }
                let pending = self.batch_pending_confirmation.as_ref().ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::NoPendingConfirmation {
                        target: self.patch_id.clone(),
                    }
                })?;
                if pending.confirm_token != confirm_token {
                    return Err(ModHotReloadPlanDeltaPatchError::InvalidConfirmToken {
                        target: self.patch_id.clone(),
                    });
                }
                let committed = self
                    .batch_pending_confirmation
                    .take()
                    .expect("checked pending");
                let verdict = committed.verdict;
                self.batch_review_status = ModHotReloadPlanReviewStatus::from_verdict(verdict);
                self.batch_decision = Some(ModHotReloadPlanReviewDecision {
                    verdict,
                    actor: committed.actor,
                    note: committed.note,
                    confirm_token: committed.confirm_token.clone(),
                });
                self.used_confirm_tokens.insert(confirm_token.clone());
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::BatchDecisionCommitted {
                    patch_id: self.patch_id.clone(),
                    verdict,
                    confirm_token,
                });
            }
            ModHotReloadPlanDeltaPatchAction::CancelBatchDecision {
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let cancelled = self.batch_pending_confirmation.take().ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::NoPendingConfirmation {
                        target: self.patch_id.clone(),
                    }
                })?;
                self.used_confirm_tokens.insert(cancelled.confirm_token);
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::BatchDecisionCancelled {
                    patch_id: self.patch_id.clone(),
                });
            }
            ModHotReloadPlanDeltaPatchAction::AddAnnotation {
                input,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if input.annotation_id.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::InvalidAnnotationId);
                }
                if input.author.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::EmptyActor);
                }
                if input.body.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::EmptyAnnotationBody);
                }
                if self.annotations.contains_key(&input.annotation_id) {
                    return Err(ModHotReloadPlanDeltaPatchError::DuplicateAnnotationId {
                        annotation_id: input.annotation_id,
                    });
                }
                if let Some(ref target) = input.target_item_id
                    && !self.items.contains_key(target)
                {
                    return Err(ModHotReloadPlanDeltaPatchError::UnknownItemId {
                        item_id: target.clone(),
                    });
                }
                let id = input.annotation_id.clone();
                self.annotations.insert(
                    id.clone(),
                    ModHotReloadPlanDeltaAnnotation {
                        annotation_id: input.annotation_id,
                        target_item_id: input.target_item_id,
                        author: input.author,
                        body: input.body,
                    },
                );
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::AnnotationUpserted {
                    annotation_id: id,
                });
            }
            ModHotReloadPlanDeltaPatchAction::UpdateAnnotation {
                annotation_id,
                body,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if body.trim().is_empty() {
                    return Err(ModHotReloadPlanDeltaPatchError::EmptyAnnotationBody);
                }
                let ann = self.annotations.get_mut(&annotation_id).ok_or_else(|| {
                    ModHotReloadPlanDeltaPatchError::UnknownAnnotationId {
                        annotation_id: annotation_id.clone(),
                    }
                })?;
                ann.body = body;
                self.view_revision += 1;
                intents
                    .push(ModHotReloadPlanDeltaPatchIntent::AnnotationUpserted { annotation_id });
            }
            ModHotReloadPlanDeltaPatchAction::DeleteAnnotation {
                annotation_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.annotations.remove(&annotation_id).is_none() {
                    return Err(ModHotReloadPlanDeltaPatchError::UnknownAnnotationId {
                        annotation_id,
                    });
                }
                self.view_revision += 1;
                intents.push(ModHotReloadPlanDeltaPatchIntent::AnnotationDeleted { annotation_id });
            }
        }
        Ok(ModHotReloadPlanDeltaPatchDispatchResult {
            view_revision: self.view_revision,
            intents,
        })
    }

    fn check_revision(&self, expected: u64) -> Result<(), ModHotReloadPlanDeltaPatchError> {
        if self.view_revision != expected {
            return Err(ModHotReloadPlanDeltaPatchError::RevisionConflict {
                expected,
                actual: self.view_revision,
            });
        }
        Ok(())
    }

    /// Materializes the deterministic, filtered, sorted, paginated View snapshot.
    #[must_use]
    pub fn view(&self) -> ModHotReloadPlanDeltaPatchView {
        let mut total_item_count = 0u32;
        let mut blocking_item_count = 0u32;
        let mut warning_item_count = 0u32;
        let mut cold_restart_item_count = 0u32;
        let mut protected_item_count = 0u32;
        let mut dag_alert_item_count = 0u32;
        let mut approved_item_count = 0u32;
        let mut rejected_item_count = 0u32;
        let mut deferred_item_count = 0u32;
        let mut rolled_back_item_count = 0u32;
        let mut batch_badges = BTreeSet::new();
        let mut groups: BTreeMap<ModHotReloadPlanDeltaItemKind, ModHotReloadPlanGroupSummary> =
            BTreeMap::new();

        if !self.payload_digest_valid || !self.content_digest_valid || !self.audit_chain_valid {
            batch_badges.insert(ModHotReloadPlanStatusBadge::AuditChainAlert);
        }
        if self.target_effective_strategy.requires_cold_restart() {
            batch_badges.insert(ModHotReloadPlanStatusBadge::ColdRestartRequired);
        }

        for item in self.items.values() {
            total_item_count += 1;
            if item.is_blocking {
                blocking_item_count += 1;
            }
            if item.highest_violation_level == Some(ModHotReloadPlanPolicyViolationLevel::Warning) {
                warning_item_count += 1;
            }
            if item.requires_cold_restart {
                cold_restart_item_count += 1;
            }
            if item.touches_protected_core {
                protected_item_count += 1;
            }
            if item.has_dag_alert {
                dag_alert_item_count += 1;
            }
            match item.review_status {
                ModHotReloadPlanReviewStatus::Pending => {}
                ModHotReloadPlanReviewStatus::Approved => approved_item_count += 1,
                ModHotReloadPlanReviewStatus::Rejected => rejected_item_count += 1,
                ModHotReloadPlanReviewStatus::Deferred => deferred_item_count += 1,
                ModHotReloadPlanReviewStatus::RolledBack => rolled_back_item_count += 1,
            }
            for &b in &item.badges {
                if b != ModHotReloadPlanStatusBadge::HotReloadReady {
                    batch_badges.insert(b);
                }
            }
            let entry = groups
                .entry(item.item_kind)
                .or_insert(ModHotReloadPlanGroupSummary {
                    item_kind: item.item_kind,
                    total_items: 0,
                    blocking_items: 0,
                    warning_items: 0,
                    cold_restart_items: 0,
                    reviewed_items: 0,
                });
            entry.total_items += 1;
            if item.is_blocking {
                entry.blocking_items += 1;
            }
            if item.highest_violation_level == Some(ModHotReloadPlanPolicyViolationLevel::Warning) {
                entry.warning_items += 1;
            }
            if item.requires_cold_restart {
                entry.cold_restart_items += 1;
            }
            if item.review_status != ModHotReloadPlanReviewStatus::Pending {
                entry.reviewed_items += 1;
            }
        }

        let has_batch_blocking = self
            .batch_risk_flags
            .iter()
            .any(|f| f.level == ModHotReloadPlanPolicyViolationLevel::Blocking);
        if blocking_item_count == 0
            && !has_batch_blocking
            && cold_restart_item_count == 0
            && !self.target_effective_strategy.requires_cold_restart()
        {
            batch_badges.insert(ModHotReloadPlanStatusBadge::HotReloadReady);
        }

        let reviewed_items = approved_item_count
            + rejected_item_count
            + deferred_item_count
            + rolled_back_item_count;
        let reviewed_ratio_bps = (reviewed_items * MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE)
            .checked_div(total_item_count)
            .unwrap_or(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE);

        let batch_summary = ModHotReloadPlanBatchSummaryView {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            plan_id: self.plan_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_effective_strategy: self.base_effective_strategy,
            target_effective_strategy: self.target_effective_strategy,
            author: self.author.clone(),
            reason: self.reason.clone(),
            payload_digest_valid: self.payload_digest_valid,
            content_digest_valid: self.content_digest_valid,
            audit_chain_valid: self.audit_chain_valid,
            integrity_coverage_bps: self.integrity_coverage_bps,
            total_item_count,
            blocking_item_count,
            warning_item_count,
            cold_restart_item_count,
            protected_item_count,
            dag_alert_item_count,
            approved_item_count,
            rejected_item_count,
            deferred_item_count,
            rolled_back_item_count,
            reviewed_ratio_bps,
            batch_badges,
            batch_risk_flags: self.batch_risk_flags.clone(),
            group_summaries: groups.into_values().collect(),
            batch_review_status: self.batch_review_status,
            batch_pending_confirmation: self.batch_pending_confirmation.clone(),
            batch_decision: self.batch_decision.clone(),
            approval_notes: self.approval_notes.clone(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            expected_payload_blake3_hex: self.expected_payload_blake3_hex.clone(),
            expected_content_blake3_hex: self.expected_content_blake3_hex.clone(),
            audit_hash_hex: self.audit_hash_hex.clone(),
        };

        // Filter
        let needle = self.filter.search_query.to_ascii_lowercase();
        let mut filtered: Vec<ModHotReloadPlanDeltaItemView> = self
            .items
            .values()
            .filter(|item| self.matches_filter(item, &needle))
            .cloned()
            .collect();

        // Sort deterministically with item_id tie-breaker
        match self.sort_order {
            ModHotReloadPlanDeltaSortOrder::RiskSeverityDesc => {
                filtered.sort_by(|a, b| {
                    let ra = a.highest_violation_level.map_or(0, |l| l.severity_rank());
                    let rb = b.highest_violation_level.map_or(0, |l| l.severity_rank());
                    rb.cmp(&ra)
                        .then_with(|| {
                            b.effective_strategy
                                .severity_rank()
                                .cmp(&a.effective_strategy.severity_rank())
                        })
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            ModHotReloadPlanDeltaSortOrder::StrategySeverityDesc => {
                filtered.sort_by(|a, b| {
                    b.effective_strategy
                        .severity_rank()
                        .cmp(&a.effective_strategy.severity_rank())
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            ModHotReloadPlanDeltaSortOrder::ItemIdAsc => {
                filtered.sort_by(|a, b| a.item_id.cmp(&b.item_id));
            }
            ModHotReloadPlanDeltaSortOrder::OpKindAsc => {
                filtered.sort_by(|a, b| {
                    a.op_kind
                        .cmp(&b.op_kind)
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            ModHotReloadPlanDeltaSortOrder::ReviewStatusAsc => {
                filtered.sort_by(|a, b| {
                    a.review_status
                        .cmp(&b.review_status)
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
        }

        // Paginate with clamping
        let total_filtered_items = filtered.len() as u32;
        let page_size = self.pagination.page_size.max(1);
        let total_pages = if total_filtered_items == 0 {
            1
        } else {
            total_filtered_items.div_ceil(page_size)
        };
        let page = self.pagination.page.min(total_pages.saturating_sub(1));
        let start = (page as usize) * (page_size as usize);
        let end = (start + (page_size as usize)).min(filtered.len());
        let page_items = if start < filtered.len() {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };

        let annotations: Vec<ModHotReloadPlanDeltaAnnotation> =
            self.annotations.values().cloned().collect();

        let mut view = ModHotReloadPlanDeltaPatchView {
            schema_version: self.schema_version,
            view_revision: self.view_revision,
            batch_summary,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            page,
            page_size,
            total_filtered_items,
            total_pages,
            selected_item_id: self.selected_item_id.clone(),
            items: page_items,
            annotations,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_mod_hot_reload_plan_delta_view_digest_blake3(&view);
        view
    }

    fn matches_filter(&self, item: &ModHotReloadPlanDeltaItemView, needle_lower: &str) -> bool {
        let f = &self.filter;
        if let Some(k) = f.item_kind
            && item.item_kind != k
        {
            return false;
        }
        if let Some(op) = f.op_kind
            && item.op_kind != op
        {
            return false;
        }
        if let Some(st) = f.strategy
            && item.effective_strategy != st
        {
            return false;
        }
        if let Some(ph) = f.stage_phase
            && item.stage_phase != Some(ph)
        {
            return false;
        }
        if let Some(badge) = f.badge
            && !item.badges.contains(&badge)
        {
            return false;
        }
        if let Some(rs) = f.review_status
            && item.review_status != rs
        {
            return false;
        }
        if let Some(min_lvl) = f.min_violation_level {
            let item_rank = item
                .highest_violation_level
                .map_or(0, |l| l.severity_rank());
            if item_rank < min_lvl.severity_rank() {
                return false;
            }
        }
        if f.blocking_only && !item.is_blocking {
            return false;
        }
        if f.cold_restart_only && !item.requires_cold_restart {
            return false;
        }
        if f.protected_only && !item.touches_protected_core {
            return false;
        }
        if f.dag_alert_only && !item.has_dag_alert {
            return false;
        }
        if !needle_lower.is_empty() {
            let matches_text = item.item_id.to_ascii_lowercase().contains(needle_lower)
                || item.target_id.to_ascii_lowercase().contains(needle_lower)
                || item.reason.to_ascii_lowercase().contains(needle_lower)
                || item
                    .affected_mod_ids
                    .iter()
                    .any(|m| m.to_ascii_lowercase().contains(needle_lower))
                || item
                    .affected_stage_ids
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains(needle_lower))
                || item
                    .tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(needle_lower))
                || item
                    .badges
                    .iter()
                    .any(|b| b.as_str().contains(needle_lower))
                || item
                    .risk_flags
                    .iter()
                    .any(|rf| rf.message.to_ascii_lowercase().contains(needle_lower));
            if !matches_text {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Cross-Version Comparison & Batch Rollback Rehearsal Helpers
// ---------------------------------------------------------------------------

/// Compares two projected views across versions/patches for deterministic diff review.
#[must_use]
pub fn compare_mod_hot_reload_plan_delta_patch_views(
    base: &ModHotReloadPlanDeltaPatchView,
    target: &ModHotReloadPlanDeltaPatchView,
) -> ModHotReloadPlanViewVersionDiff {
    let base_map: BTreeMap<&str, &ModHotReloadPlanDeltaItemView> =
        base.items.iter().map(|i| (i.item_id.as_str(), i)).collect();
    let target_map: BTreeMap<&str, &ModHotReloadPlanDeltaItemView> = target
        .items
        .iter()
        .map(|i| (i.item_id.as_str(), i))
        .collect();

    let mut added_item_ids = BTreeSet::new();
    let mut removed_item_ids = BTreeSet::new();
    let mut modified_item_ids = BTreeSet::new();
    let mut unchanged_item_ids = BTreeSet::new();

    for (&id, &t_item) in &target_map {
        match base_map.get(id) {
            None => {
                added_item_ids.insert(id.to_owned());
            }
            Some(&b_item) => {
                if b_item.item_digest_blake3 == t_item.item_digest_blake3 {
                    unchanged_item_ids.insert(id.to_owned());
                } else {
                    modified_item_ids.insert(id.to_owned());
                }
            }
        }
    }
    for &id in base_map.keys() {
        if !target_map.contains_key(id) {
            removed_item_ids.insert(id.to_owned());
        }
    }

    let newly_introduced_badges: BTreeSet<ModHotReloadPlanStatusBadge> = target
        .batch_summary
        .batch_badges
        .difference(&base.batch_summary.batch_badges)
        .copied()
        .collect();
    let resolved_badges: BTreeSet<ModHotReloadPlanStatusBadge> = base
        .batch_summary
        .batch_badges
        .difference(&target.batch_summary.batch_badges)
        .copied()
        .collect();

    let strategy_changed = base.batch_summary.target_effective_strategy
        != target.batch_summary.target_effective_strategy;
    let audit_chain_continuous = base.batch_summary.audit_chain_valid
        && target.batch_summary.audit_chain_valid
        && target.batch_summary.base_revision == base.batch_summary.target_revision;
    let blocking_count_delta = i64::from(target.batch_summary.blocking_item_count)
        - i64::from(base.batch_summary.blocking_item_count);

    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_view_version_diff_v1");
    hash_str(&mut h, &base.batch_summary.patch_id);
    hash_str(&mut h, &target.batch_summary.patch_id);
    hash_u64(&mut h, base.batch_summary.target_revision);
    hash_u64(&mut h, target.batch_summary.target_revision);
    hash_bool(&mut h, strategy_changed);
    hash_bool(&mut h, audit_chain_continuous);
    hash_set_str(&mut h, &added_item_ids);
    hash_set_str(&mut h, &removed_item_ids);
    hash_set_str(&mut h, &modified_item_ids);
    hash_set_str(&mut h, &unchanged_item_ids);
    h.write_bytes(&blocking_count_delta.to_le_bytes());
    let diff_digest_blake3 = hash_to_hex(&h.finalize());

    ModHotReloadPlanViewVersionDiff {
        base_patch_id: base.batch_summary.patch_id.clone(),
        target_patch_id: target.batch_summary.patch_id.clone(),
        base_revision: base.batch_summary.target_revision,
        target_revision: target.batch_summary.target_revision,
        strategy_changed,
        base_strategy: base.batch_summary.target_effective_strategy,
        target_strategy: target.batch_summary.target_effective_strategy,
        audit_chain_continuous,
        added_item_ids,
        removed_item_ids,
        modified_item_ids,
        unchanged_item_ids,
        newly_introduced_badges,
        resolved_badges,
        blocking_count_delta,
        diff_digest_blake3,
    }
}

/// Builds a deterministic batch-level rollback rehearsal plan from a projected view.
#[must_use]
pub fn rehearse_mod_hot_reload_plan_delta_patch_rollback(
    view: &ModHotReloadPlanDeltaPatchView,
) -> ModHotReloadPlanBatchRollbackRehearsal {
    let mut requires_cold_restart = view
        .batch_summary
        .base_effective_strategy
        .requires_cold_restart()
        || view
            .batch_summary
            .target_effective_strategy
            .requires_cold_restart();
    let mut restores_atomic_checkpoint = false;
    let mut affected_mod_ids = BTreeSet::new();
    let mut affected_stage_ids = BTreeSet::new();
    let mut blocking_caveats = Vec::new();

    if !view.batch_summary.audit_chain_valid {
        blocking_caveats.push("audit chain integrity check failed".to_owned());
    }
    if !view.batch_summary.payload_digest_valid || !view.batch_summary.content_digest_valid {
        blocking_caveats.push("dual-layer BLAKE3 digest verification failed".to_owned());
    }

    // Reverse canonical order of item_ids for inverse application
    let mut ordered_items: Vec<&ModHotReloadPlanDeltaItemView> = view.items.iter().collect();
    ordered_items.sort_by(|a, b| b.item_id.cmp(&a.item_id));

    let mut steps = Vec::with_capacity(ordered_items.len());
    for (idx, item) in ordered_items.into_iter().enumerate() {
        if item.rollback_preview.requires_cold_restart {
            requires_cold_restart = true;
        }
        if item.rollback_preview.restores_atomic_checkpoint {
            restores_atomic_checkpoint = true;
        }
        affected_mod_ids.extend(item.affected_mod_ids.iter().cloned());
        affected_stage_ids.extend(item.affected_stage_ids.iter().cloned());
        if item.has_dag_alert {
            blocking_caveats.push(format!(
                "item `{}` has DAG cycle or dangling dependency alert",
                item.item_id
            ));
        }
        steps.push(ModHotReloadPlanRollbackRehearsalStep {
            order: (idx as u32) + 1,
            item_id: item.item_id.clone(),
            item_kind: item.item_kind,
            inverse_op_kind: item.rollback_preview.inverse_op_kind,
            restores_atomic_checkpoint: item.rollback_preview.restores_atomic_checkpoint,
            requires_cold_restart: item.rollback_preview.requires_cold_restart,
            preview_digest_blake3: item.rollback_preview.preview_digest_blake3.clone(),
        });
    }

    let mut h = Blake3Hasher::new();
    hash_str(&mut h, "mod_hot_reload_plan_batch_rollback_rehearsal_v1");
    hash_str(&mut h, &view.batch_summary.patch_id);
    hash_u64(&mut h, view.batch_summary.target_revision);
    hash_u64(&mut h, view.batch_summary.base_revision);
    hash_bool(&mut h, requires_cold_restart);
    hash_bool(&mut h, restores_atomic_checkpoint);
    hash_set_str(&mut h, &affected_mod_ids);
    hash_set_str(&mut h, &affected_stage_ids);
    hash_u64(&mut h, steps.len() as u64);
    for st in &steps {
        hash_u32(&mut h, st.order);
        hash_str(&mut h, &st.item_id);
        hash_str(&mut h, st.inverse_op_kind.as_str());
        hash_str(&mut h, &st.preview_digest_blake3);
    }
    let rehearsal_digest_blake3 = hash_to_hex(&h.finalize());

    ModHotReloadPlanBatchRollbackRehearsal {
        patch_id: view.batch_summary.patch_id.clone(),
        from_revision: view.batch_summary.target_revision,
        target_revision: view.batch_summary.base_revision,
        requires_cold_restart,
        restores_atomic_checkpoint,
        affected_mod_ids,
        affected_stage_ids,
        blocking_caveats,
        steps,
        rehearsal_digest_blake3,
    }
}

// ---------------------------------------------------------------------------
// Deterministic LF-Only Summary, Strict JSON & Strict RON Formatters
// ---------------------------------------------------------------------------

/// Writes a deterministic, LF-only human-readable summary into `out` (clears `out` first).
pub fn format_mod_hot_reload_plan_delta_patch_summary_into(
    view: &ModHotReloadPlanDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let bs = &view.batch_summary;
    let _ = writeln!(
        out,
        "ModHotReloadPlanDeltaPatchView schema={} rev={} patch={} seq={} plan={} ws={}",
        view.schema_version,
        view.view_revision,
        bs.patch_id,
        bs.sequence,
        bs.plan_id,
        bs.workspace_id
    );
    let _ = writeln!(
        out,
        "Revisions: {} -> {} | Strategy: {} -> {} | Review: {}",
        bs.base_revision,
        bs.target_revision,
        bs.base_effective_strategy.as_str(),
        bs.target_effective_strategy.as_str(),
        bs.batch_review_status.as_str()
    );
    let _ = writeln!(
        out,
        "Integrity: payload={} content={} audit={} coverage_bps={}",
        bs.payload_digest_valid,
        bs.content_digest_valid,
        bs.audit_chain_valid,
        bs.integrity_coverage_bps
    );
    let _ = writeln!(
        out,
        "Counts: total={} blocking={} warning={} cold_restart={} protected={} dag_alert={} reviewed_bps={}",
        bs.total_item_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.cold_restart_item_count,
        bs.protected_item_count,
        bs.dag_alert_item_count,
        bs.reviewed_ratio_bps
    );
    let _ = writeln!(
        out,
        "Page: {}/{} (page_size={}, filtered={}) | ViewDigest: {}",
        view.page + 1,
        view.total_pages,
        view.page_size,
        view.total_filtered_items,
        view.view_digest_blake3
    );
    for item in &view.items {
        let _ = writeln!(
            out,
            "- [{}] {} ({}/{}) strategy={} blocking={} review={} flags={}",
            item.item_id,
            item.target_id,
            item.item_kind.as_str(),
            item.op_kind.as_str(),
            item.effective_strategy.as_str(),
            item.is_blocking,
            item.review_status.as_str(),
            item.risk_flags.len()
        );
    }
}

/// Allocates and returns the deterministic LF-only summary string.
#[must_use]
pub fn format_mod_hot_reload_plan_delta_patch_summary(
    view: &ModHotReloadPlanDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_hot_reload_plan_delta_patch_summary_into(view, &mut out);
    out
}

fn push_escaped_str(out: &mut String, s: &str) {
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

fn write_json_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => push_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_str_list<'a, I: IntoIterator<Item = &'a str>>(out: &mut String, iter: I) {
    out.push('[');
    for (i, s) in iter.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_escaped_str(out, s);
    }
    out.push(']');
}

fn write_json_risk_flags(out: &mut String, flags: &[ModHotReloadPlanRiskFlag]) {
    out.push('[');
    for (i, f) in flags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        push_escaped_str(out, f.kind.as_str());
        out.push_str(",\"level\":");
        push_escaped_str(out, f.level.as_str());
        out.push_str(",\"code\":");
        push_escaped_str(out, &f.code);
        out.push_str(",\"message\":");
        push_escaped_str(out, &f.message);
        out.push('}');
    }
    out.push(']');
}

fn write_json_diff_lines(out: &mut String, lines: &[ModHotReloadPlanDiffLine]) {
    out.push('[');
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        push_escaped_str(out, l.kind.as_str());
        out.push_str(",\"field_path\":");
        push_escaped_str(out, &l.field_path);
        out.push_str(",\"before_value\":");
        push_escaped_str(out, &l.before_value);
        out.push_str(",\"after_value\":");
        push_escaped_str(out, &l.after_value);
        out.push('}');
    }
    out.push(']');
}

fn write_json_pending(out: &mut String, p: Option<&ModHotReloadPlanPendingConfirmation>) {
    match p {
        None => out.push_str("null"),
        Some(p) => {
            out.push_str("{\"verdict\":");
            push_escaped_str(out, p.verdict.as_str());
            out.push_str(",\"actor\":");
            push_escaped_str(out, &p.actor);
            out.push_str(",\"note\":");
            push_escaped_str(out, &p.note);
            out.push_str(",\"confirm_token\":");
            push_escaped_str(out, &p.confirm_token);
            out.push('}');
        }
    }
}

fn write_json_decision(out: &mut String, d: Option<&ModHotReloadPlanReviewDecision>) {
    match d {
        None => out.push_str("null"),
        Some(d) => {
            out.push_str("{\"verdict\":");
            push_escaped_str(out, d.verdict.as_str());
            out.push_str(",\"actor\":");
            push_escaped_str(out, &d.actor);
            out.push_str(",\"note\":");
            push_escaped_str(out, &d.note);
            out.push_str(",\"confirm_token\":");
            push_escaped_str(out, &d.confirm_token);
            out.push('}');
        }
    }
}

/// Writes deterministic strict JSON (LF-terminated) into `out` (clears `out` first).
pub fn format_mod_hot_reload_plan_delta_patch_view_json_into(
    view: &ModHotReloadPlanDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let bs = &view.batch_summary;
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"batch_summary\":{{\"patch_id\":",
        view.schema_version, view.view_revision
    );
    push_escaped_str(out, &bs.patch_id);
    let _ = write!(out, ",\"sequence\":{},\"workspace_id\":", bs.sequence);
    push_escaped_str(out, &bs.workspace_id);
    out.push_str(",\"plan_id\":");
    push_escaped_str(out, &bs.plan_id);
    let _ = write!(
        out,
        ",\"base_revision\":{},\"target_revision\":{},\"base_effective_strategy\":",
        bs.base_revision, bs.target_revision
    );
    push_escaped_str(out, bs.base_effective_strategy.as_str());
    out.push_str(",\"target_effective_strategy\":");
    push_escaped_str(out, bs.target_effective_strategy.as_str());
    out.push_str(",\"author\":");
    push_escaped_str(out, &bs.author);
    out.push_str(",\"reason\":");
    push_escaped_str(out, &bs.reason);
    let _ = write!(
        out,
        ",\"payload_digest_valid\":{},\"content_digest_valid\":{},\"audit_chain_valid\":{},\"integrity_coverage_bps\":{},\"total_item_count\":{},\"blocking_item_count\":{},\"warning_item_count\":{},\"cold_restart_item_count\":{},\"protected_item_count\":{},\"dag_alert_item_count\":{},\"approved_item_count\":{},\"rejected_item_count\":{},\"deferred_item_count\":{},\"rolled_back_item_count\":{},\"reviewed_ratio_bps\":{},\"batch_badges\":",
        bs.payload_digest_valid,
        bs.content_digest_valid,
        bs.audit_chain_valid,
        bs.integrity_coverage_bps,
        bs.total_item_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.cold_restart_item_count,
        bs.protected_item_count,
        bs.dag_alert_item_count,
        bs.approved_item_count,
        bs.rejected_item_count,
        bs.deferred_item_count,
        bs.rolled_back_item_count,
        bs.reviewed_ratio_bps
    );
    write_json_str_list(out, bs.batch_badges.iter().map(|b| b.as_str()));
    out.push_str(",\"batch_risk_flags\":");
    write_json_risk_flags(out, &bs.batch_risk_flags);
    out.push_str(",\"group_summaries\":[");
    for (i, g) in bs.group_summaries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"item_kind\":");
        push_escaped_str(out, g.item_kind.as_str());
        let _ = write!(
            out,
            ",\"total_items\":{},\"blocking_items\":{},\"warning_items\":{},\"cold_restart_items\":{},\"reviewed_items\":{}}}",
            g.total_items,
            g.blocking_items,
            g.warning_items,
            g.cold_restart_items,
            g.reviewed_items
        );
    }
    out.push_str("],\"batch_review_status\":");
    push_escaped_str(out, bs.batch_review_status.as_str());
    out.push_str(",\"batch_pending_confirmation\":");
    write_json_pending(out, bs.batch_pending_confirmation.as_ref());
    out.push_str(",\"batch_decision\":");
    write_json_decision(out, bs.batch_decision.as_ref());
    out.push_str(",\"approval_notes\":");
    write_json_str_list(out, bs.approval_notes.iter().map(String::as_str));
    out.push_str(",\"payload_blake3_hex\":");
    push_escaped_str(out, &bs.payload_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    push_escaped_str(out, &bs.content_blake3_hex);
    out.push_str(",\"expected_payload_blake3_hex\":");
    push_escaped_str(out, &bs.expected_payload_blake3_hex);
    out.push_str(",\"expected_content_blake3_hex\":");
    push_escaped_str(out, &bs.expected_content_blake3_hex);
    out.push_str(",\"audit_hash_hex\":");
    write_json_opt_str(out, bs.audit_hash_hex.as_deref());
    out.push('}');

    // filter
    let flt = &view.filter;
    out.push_str(",\"filter\":{\"item_kind\":");
    write_json_opt_str(out, flt.item_kind.map(|v| v.as_str()));
    out.push_str(",\"op_kind\":");
    write_json_opt_str(out, flt.op_kind.map(|v| v.as_str()));
    out.push_str(",\"strategy\":");
    write_json_opt_str(out, flt.strategy.map(|v| v.as_str()));
    out.push_str(",\"stage_phase\":");
    write_json_opt_str(out, flt.stage_phase.map(|v| v.as_str()));
    out.push_str(",\"badge\":");
    write_json_opt_str(out, flt.badge.map(|v| v.as_str()));
    out.push_str(",\"review_status\":");
    write_json_opt_str(out, flt.review_status.map(|v| v.as_str()));
    out.push_str(",\"min_violation_level\":");
    write_json_opt_str(out, flt.min_violation_level.map(|v| v.as_str()));
    let _ = write!(
        out,
        ",\"blocking_only\":{},\"cold_restart_only\":{},\"protected_only\":{},\"dag_alert_only\":{},\"search_query\":",
        flt.blocking_only, flt.cold_restart_only, flt.protected_only, flt.dag_alert_only
    );
    push_escaped_str(out, &flt.search_query);
    out.push('}');

    out.push_str(",\"sort_order\":");
    push_escaped_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",\"page\":{},\"page_size\":{},\"total_filtered_items\":{},\"total_pages\":{},\"selected_item_id\":",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    write_json_opt_str(out, view.selected_item_id.as_deref());

    out.push_str(",\"items\":[");
    for (i, item) in view.items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"item_id\":");
        push_escaped_str(out, &item.item_id);
        out.push_str(",\"item_kind\":");
        push_escaped_str(out, item.item_kind.as_str());
        out.push_str(",\"op_kind\":");
        push_escaped_str(out, item.op_kind.as_str());
        out.push_str(",\"target_id\":");
        push_escaped_str(out, &item.target_id);
        out.push_str(",\"effective_strategy\":");
        push_escaped_str(out, item.effective_strategy.as_str());
        out.push_str(",\"stage_phase\":");
        write_json_opt_str(out, item.stage_phase.map(|p| p.as_str()));
        out.push_str(",\"affected_mod_ids\":");
        write_json_str_list(out, item.affected_mod_ids.iter().map(String::as_str));
        out.push_str(",\"affected_stage_ids\":");
        write_json_str_list(out, item.affected_stage_ids.iter().map(String::as_str));
        out.push_str(",\"tags\":");
        write_json_str_list(out, item.tags.iter().map(String::as_str));
        out.push_str(",\"badges\":");
        write_json_str_list(out, item.badges.iter().map(|b| b.as_str()));
        out.push_str(",\"highest_violation_level\":");
        write_json_opt_str(out, item.highest_violation_level.map(|l| l.as_str()));
        let _ = write!(
            out,
            ",\"is_blocking\":{},\"requires_cold_restart\":{},\"touches_protected_core\":{},\"has_dag_alert\":{},\"reason\":",
            item.is_blocking,
            item.requires_cold_restart,
            item.touches_protected_core,
            item.has_dag_alert
        );
        push_escaped_str(out, &item.reason);
        out.push_str(",\"risk_flags\":");
        write_json_risk_flags(out, &item.risk_flags);
        out.push_str(",\"forward_diff\":");
        write_json_diff_lines(out, &item.forward_diff);
        out.push_str(",\"rollback_preview\":{\"inverse_op_kind\":");
        push_escaped_str(out, item.rollback_preview.inverse_op_kind.as_str());
        let _ = write!(
            out,
            ",\"target_revision\":{},\"restores_atomic_checkpoint\":{},\"requires_cold_restart\":{},\"diff_lines\":",
            item.rollback_preview.target_revision,
            item.rollback_preview.restores_atomic_checkpoint,
            item.rollback_preview.requires_cold_restart
        );
        write_json_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",\"preview_digest_blake3\":");
        push_escaped_str(out, &item.rollback_preview.preview_digest_blake3);
        out.push_str("},\"review_status\":");
        push_escaped_str(out, item.review_status.as_str());
        out.push_str(",\"pending_confirmation\":");
        write_json_pending(out, item.pending_confirmation.as_ref());
        out.push_str(",\"decision\":");
        write_json_decision(out, item.decision.as_ref());
        out.push_str(",\"item_digest_blake3\":");
        push_escaped_str(out, &item.item_digest_blake3);
        out.push('}');
    }
    out.push_str("],\"annotations\":[");
    for (i, ann) in view.annotations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        push_escaped_str(out, &ann.annotation_id);
        out.push_str(",\"target_item_id\":");
        write_json_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",\"author\":");
        push_escaped_str(out, &ann.author);
        out.push_str(",\"body\":");
        push_escaped_str(out, &ann.body);
        out.push('}');
    }
    out.push_str("],\"view_digest_blake3\":");
    push_escaped_str(out, &view.view_digest_blake3);
    out.push_str("}\n");
}

/// Allocates and returns deterministic strict JSON (LF-terminated).
#[must_use]
pub fn format_mod_hot_reload_plan_delta_patch_view_json(
    view: &ModHotReloadPlanDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_hot_reload_plan_delta_patch_view_json_into(view, &mut out);
    out
}

fn write_ron_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            push_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_risk_flags(out: &mut String, flags: &[ModHotReloadPlanRiskFlag]) {
    out.push('[');
    for (i, f) in flags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        push_escaped_str(out, f.kind.as_str());
        out.push_str(",level:");
        push_escaped_str(out, f.level.as_str());
        out.push_str(",code:");
        push_escaped_str(out, &f.code);
        out.push_str(",message:");
        push_escaped_str(out, &f.message);
        out.push(')');
    }
    out.push(']');
}

fn write_ron_diff_lines(out: &mut String, lines: &[ModHotReloadPlanDiffLine]) {
    out.push('[');
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        push_escaped_str(out, l.kind.as_str());
        out.push_str(",field_path:");
        push_escaped_str(out, &l.field_path);
        out.push_str(",before_value:");
        push_escaped_str(out, &l.before_value);
        out.push_str(",after_value:");
        push_escaped_str(out, &l.after_value);
        out.push(')');
    }
    out.push(']');
}

fn write_ron_pending(out: &mut String, p: Option<&ModHotReloadPlanPendingConfirmation>) {
    match p {
        None => out.push_str("None"),
        Some(p) => {
            out.push_str("Some((verdict:");
            push_escaped_str(out, p.verdict.as_str());
            out.push_str(",actor:");
            push_escaped_str(out, &p.actor);
            out.push_str(",note:");
            push_escaped_str(out, &p.note);
            out.push_str(",confirm_token:");
            push_escaped_str(out, &p.confirm_token);
            out.push_str("))");
        }
    }
}

fn write_ron_decision(out: &mut String, d: Option<&ModHotReloadPlanReviewDecision>) {
    match d {
        None => out.push_str("None"),
        Some(d) => {
            out.push_str("Some((verdict:");
            push_escaped_str(out, d.verdict.as_str());
            out.push_str(",actor:");
            push_escaped_str(out, &d.actor);
            out.push_str(",note:");
            push_escaped_str(out, &d.note);
            out.push_str(",confirm_token:");
            push_escaped_str(out, &d.confirm_token);
            out.push_str("))");
        }
    }
}

/// Writes deterministic strict RON (LF-terminated) into `out` (clears `out` first).
pub fn format_mod_hot_reload_plan_delta_patch_view_ron_into(
    view: &ModHotReloadPlanDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let bs = &view.batch_summary;
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},batch_summary:(patch_id:",
        view.schema_version, view.view_revision
    );
    push_escaped_str(out, &bs.patch_id);
    let _ = write!(out, ",sequence:{},workspace_id:", bs.sequence);
    push_escaped_str(out, &bs.workspace_id);
    out.push_str(",plan_id:");
    push_escaped_str(out, &bs.plan_id);
    let _ = write!(
        out,
        ",base_revision:{},target_revision:{},base_effective_strategy:",
        bs.base_revision, bs.target_revision
    );
    push_escaped_str(out, bs.base_effective_strategy.as_str());
    out.push_str(",target_effective_strategy:");
    push_escaped_str(out, bs.target_effective_strategy.as_str());
    out.push_str(",author:");
    push_escaped_str(out, &bs.author);
    out.push_str(",reason:");
    push_escaped_str(out, &bs.reason);
    let _ = write!(
        out,
        ",payload_digest_valid:{},content_digest_valid:{},audit_chain_valid:{},integrity_coverage_bps:{},total_item_count:{},blocking_item_count:{},warning_item_count:{},cold_restart_item_count:{},protected_item_count:{},dag_alert_item_count:{},approved_item_count:{},rejected_item_count:{},deferred_item_count:{},rolled_back_item_count:{},reviewed_ratio_bps:{},batch_badges:",
        bs.payload_digest_valid,
        bs.content_digest_valid,
        bs.audit_chain_valid,
        bs.integrity_coverage_bps,
        bs.total_item_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.cold_restart_item_count,
        bs.protected_item_count,
        bs.dag_alert_item_count,
        bs.approved_item_count,
        bs.rejected_item_count,
        bs.deferred_item_count,
        bs.rolled_back_item_count,
        bs.reviewed_ratio_bps
    );
    write_json_str_list(out, bs.batch_badges.iter().map(|b| b.as_str()));
    out.push_str(",batch_risk_flags:");
    write_ron_risk_flags(out, &bs.batch_risk_flags);
    out.push_str(",group_summaries:[");
    for (i, g) in bs.group_summaries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(item_kind:");
        push_escaped_str(out, g.item_kind.as_str());
        let _ = write!(
            out,
            ",total_items:{},blocking_items:{},warning_items:{},cold_restart_items:{},reviewed_items:{})",
            g.total_items,
            g.blocking_items,
            g.warning_items,
            g.cold_restart_items,
            g.reviewed_items
        );
    }
    out.push_str("],batch_review_status:");
    push_escaped_str(out, bs.batch_review_status.as_str());
    out.push_str(",batch_pending_confirmation:");
    write_ron_pending(out, bs.batch_pending_confirmation.as_ref());
    out.push_str(",batch_decision:");
    write_ron_decision(out, bs.batch_decision.as_ref());
    out.push_str(",approval_notes:");
    write_json_str_list(out, bs.approval_notes.iter().map(String::as_str));
    out.push_str(",payload_blake3_hex:");
    push_escaped_str(out, &bs.payload_blake3_hex);
    out.push_str(",content_blake3_hex:");
    push_escaped_str(out, &bs.content_blake3_hex);
    out.push_str(",expected_payload_blake3_hex:");
    push_escaped_str(out, &bs.expected_payload_blake3_hex);
    out.push_str(",expected_content_blake3_hex:");
    push_escaped_str(out, &bs.expected_content_blake3_hex);
    out.push_str(",audit_hash_hex:");
    write_ron_opt_str(out, bs.audit_hash_hex.as_deref());
    out.push(')');

    let flt = &view.filter;
    out.push_str(",filter:(item_kind:");
    write_ron_opt_str(out, flt.item_kind.map(|v| v.as_str()));
    out.push_str(",op_kind:");
    write_ron_opt_str(out, flt.op_kind.map(|v| v.as_str()));
    out.push_str(",strategy:");
    write_ron_opt_str(out, flt.strategy.map(|v| v.as_str()));
    out.push_str(",stage_phase:");
    write_ron_opt_str(out, flt.stage_phase.map(|v| v.as_str()));
    out.push_str(",badge:");
    write_ron_opt_str(out, flt.badge.map(|v| v.as_str()));
    out.push_str(",review_status:");
    write_ron_opt_str(out, flt.review_status.map(|v| v.as_str()));
    out.push_str(",min_violation_level:");
    write_ron_opt_str(out, flt.min_violation_level.map(|v| v.as_str()));
    let _ = write!(
        out,
        ",blocking_only:{},cold_restart_only:{},protected_only:{},dag_alert_only:{},search_query:",
        flt.blocking_only, flt.cold_restart_only, flt.protected_only, flt.dag_alert_only
    );
    push_escaped_str(out, &flt.search_query);
    out.push(')');

    out.push_str(",sort_order:");
    push_escaped_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",page:{},page_size:{},total_filtered_items:{},total_pages:{},selected_item_id:",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    write_ron_opt_str(out, view.selected_item_id.as_deref());

    out.push_str(",items:[");
    for (i, item) in view.items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(item_id:");
        push_escaped_str(out, &item.item_id);
        out.push_str(",item_kind:");
        push_escaped_str(out, item.item_kind.as_str());
        out.push_str(",op_kind:");
        push_escaped_str(out, item.op_kind.as_str());
        out.push_str(",target_id:");
        push_escaped_str(out, &item.target_id);
        out.push_str(",effective_strategy:");
        push_escaped_str(out, item.effective_strategy.as_str());
        out.push_str(",stage_phase:");
        write_ron_opt_str(out, item.stage_phase.map(|p| p.as_str()));
        out.push_str(",affected_mod_ids:");
        write_json_str_list(out, item.affected_mod_ids.iter().map(String::as_str));
        out.push_str(",affected_stage_ids:");
        write_json_str_list(out, item.affected_stage_ids.iter().map(String::as_str));
        out.push_str(",tags:");
        write_json_str_list(out, item.tags.iter().map(String::as_str));
        out.push_str(",badges:");
        write_json_str_list(out, item.badges.iter().map(|b| b.as_str()));
        out.push_str(",highest_violation_level:");
        write_ron_opt_str(out, item.highest_violation_level.map(|l| l.as_str()));
        let _ = write!(
            out,
            ",is_blocking:{},requires_cold_restart:{},touches_protected_core:{},has_dag_alert:{},reason:",
            item.is_blocking,
            item.requires_cold_restart,
            item.touches_protected_core,
            item.has_dag_alert
        );
        push_escaped_str(out, &item.reason);
        out.push_str(",risk_flags:");
        write_ron_risk_flags(out, &item.risk_flags);
        out.push_str(",forward_diff:");
        write_ron_diff_lines(out, &item.forward_diff);
        out.push_str(",rollback_preview:(inverse_op_kind:");
        push_escaped_str(out, item.rollback_preview.inverse_op_kind.as_str());
        let _ = write!(
            out,
            ",target_revision:{},restores_atomic_checkpoint:{},requires_cold_restart:{},diff_lines:",
            item.rollback_preview.target_revision,
            item.rollback_preview.restores_atomic_checkpoint,
            item.rollback_preview.requires_cold_restart
        );
        write_ron_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",preview_digest_blake3:");
        push_escaped_str(out, &item.rollback_preview.preview_digest_blake3);
        out.push_str("),review_status:");
        push_escaped_str(out, item.review_status.as_str());
        out.push_str(",pending_confirmation:");
        write_ron_pending(out, item.pending_confirmation.as_ref());
        out.push_str(",decision:");
        write_ron_decision(out, item.decision.as_ref());
        out.push_str(",item_digest_blake3:");
        push_escaped_str(out, &item.item_digest_blake3);
        out.push(')');
    }
    out.push_str("],annotations:[");
    for (i, ann) in view.annotations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        push_escaped_str(out, &ann.annotation_id);
        out.push_str(",target_item_id:");
        write_ron_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",author:");
        push_escaped_str(out, &ann.author);
        out.push_str(",body:");
        push_escaped_str(out, &ann.body);
        out.push(')');
    }
    out.push_str("],view_digest_blake3:");
    push_escaped_str(out, &view.view_digest_blake3);
    out.push_str(")\n");
}

/// Allocates and returns deterministic strict RON (LF-terminated).
#[must_use]
pub fn format_mod_hot_reload_plan_delta_patch_view_ron(
    view: &ModHotReloadPlanDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_hot_reload_plan_delta_patch_view_ron_into(view, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Zero-Dependency Strict JSON & Strict RON Parsers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum DynVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Arr(Vec<DynVal>),
    Obj(BTreeMap<String, DynVal>),
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    is_ron: bool,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a str, is_ron: bool) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            is_ron,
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

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn starts_with(&self, s: &str) -> bool {
        self.bytes[self.pos..].starts_with(s.as_bytes())
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModHotReloadPlanDeltaPatchCodecError> {
        self.skip_ws();
        match self.bump() {
            Some(b) if b == expected => Ok(()),
            _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: self.pos,
                message: format!("expected `{}`", expected as char),
            }),
        }
    }

    fn parse_string(&mut self) -> Result<String, ModHotReloadPlanDeltaPatchCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump().ok_or_else(|| {
                        ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                            offset: self.pos,
                            message: "unterminated escape".to_owned(),
                        }
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                                    offset: self.pos,
                                    message: "incomplete unicode escape".to_owned(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                                    offset: self.pos,
                                    message: "invalid utf-8 in unicode escape".to_owned(),
                                })?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                                    offset: self.pos,
                                    message: "invalid hex in unicode escape".to_owned(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                                    offset: self.pos,
                                    message: "invalid unicode scalar".to_owned(),
                                }
                            })?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                                offset: self.pos,
                                message: "unsupported escape sequence".to_owned(),
                            });
                        }
                    }
                }
                _ => {
                    // Preserve UTF-8 multibyte sequences safely
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                            offset: self.pos,
                            message: "invalid utf-8 in string".to_owned(),
                        }
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                            offset: self.pos,
                            message: "unexpected EOF".to_owned(),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: self.pos,
            message: "unterminated string literal".to_owned(),
        })
    }

    fn parse_ident(&mut self) -> Result<String, ModHotReloadPlanDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: self.pos,
                message: "expected identifier".to_owned(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: start,
                message: "invalid identifier".to_owned(),
            }
        })?;
        Ok(s.to_owned())
    }

    fn parse_number(&mut self) -> Result<u64, ModHotReloadPlanDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: start,
                message: "negative integer not supported for unsigned field".to_owned(),
            });
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(
                    ModHotReloadPlanDeltaPatchCodecError::FloatingPointForbidden {
                        offset: self.pos,
                    },
                );
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: start,
                message: "expected unsigned integer".to_owned(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: start,
                message: "invalid number".to_owned(),
            }
        })?;
        s.parse::<u64>()
            .map_err(|_| ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: start,
                message: format!("invalid u64 `{s}`"),
            })
    }

    fn parse_value(
        &mut self,
        container: &str,
    ) -> Result<DynVal, ModHotReloadPlanDeltaPatchCodecError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: self.pos,
                message: "unexpected EOF".to_owned(),
            })?;
        if b == b'"' {
            return Ok(DynVal::Str(self.parse_string()?));
        }
        if b == b'[' {
            self.pos += 1;
            let mut arr = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(DynVal::Arr(arr));
            }
            loop {
                arr.push(self.parse_value(container)?);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                        self.skip_ws();
                        if self.is_ron && self.peek() == Some(b']') {
                            self.pos += 1;
                            return Ok(DynVal::Arr(arr));
                        }
                    }
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(DynVal::Arr(arr));
                    }
                    _ => {
                        return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                            offset: self.pos,
                            message: "expected `,` or `]`".to_owned(),
                        });
                    }
                }
            }
        }
        if (!self.is_ron && b == b'{') || (self.is_ron && b == b'(') {
            let close = if self.is_ron { b')' } else { b'}' };
            self.pos += 1;
            let mut map = BTreeMap::new();
            self.skip_ws();
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(DynVal::Obj(map));
            }
            loop {
                self.skip_ws();
                let key = if self.is_ron {
                    self.parse_ident()?
                } else {
                    self.parse_string()?
                };
                self.expect_byte(b':')?;
                let val = self.parse_value(&key)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(ModHotReloadPlanDeltaPatchCodecError::DuplicateField {
                        container: container.to_owned(),
                        field: key,
                    });
                }
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                        self.skip_ws();
                        if self.is_ron && self.peek() == Some(close) {
                            self.pos += 1;
                            return Ok(DynVal::Obj(map));
                        }
                    }
                    Some(c) if c == close => {
                        self.pos += 1;
                        return Ok(DynVal::Obj(map));
                    }
                    _ => {
                        return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                            offset: self.pos,
                            message: format!("expected `,` or `{}`", close as char),
                        });
                    }
                }
            }
        }
        if self.starts_with("true") {
            self.pos += 4;
            return Ok(DynVal::Bool(true));
        }
        if self.starts_with("false") {
            self.pos += 5;
            return Ok(DynVal::Bool(false));
        }
        if !self.is_ron && self.starts_with("null") {
            self.pos += 4;
            return Ok(DynVal::Null);
        }
        if self.is_ron && self.starts_with("None") {
            self.pos += 4;
            return Ok(DynVal::Null);
        }
        if self.is_ron && self.starts_with("Some(") {
            self.pos += 5;
            let inner = self.parse_value(container)?;
            self.expect_byte(b')')?;
            return Ok(inner);
        }
        if b.is_ascii_digit() || b == b'-' {
            return Ok(DynVal::U64(self.parse_number()?));
        }
        Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: self.pos,
            message: format!("unexpected token `{}`", b as char),
        })
    }
}

fn expect_obj(
    val: DynVal,
    container: &str,
) -> Result<BTreeMap<String, DynVal>, ModHotReloadPlanDeltaPatchCodecError> {
    match val {
        DynVal::Obj(m) => Ok(m),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected object for `{container}`"),
        }),
    }
}

fn ensure_no_extra_fields(
    map: &BTreeMap<String, DynVal>,
    container: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchCodecError> {
    if let Some(first) = map.keys().next() {
        return Err(ModHotReloadPlanDeltaPatchCodecError::UnknownField {
            container: container.to_owned(),
            field: first.clone(),
        });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<DynVal, ModHotReloadPlanDeltaPatchCodecError> {
    map.remove(field)
        .ok_or_else(|| ModHotReloadPlanDeltaPatchCodecError::MissingField {
            container: container.to_owned(),
            field: field.to_owned(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<String, ModHotReloadPlanDeltaPatchCodecError> {
    match take_field(map, container, field)? {
        DynVal::Str(s) => Ok(s),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected string for `{container}.{field}`"),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<Option<String>, ModHotReloadPlanDeltaPatchCodecError> {
    match take_field(map, container, field)? {
        DynVal::Null => Ok(None),
        DynVal::Str(s) => Ok(Some(s)),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected optional string for `{container}.{field}`"),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<bool, ModHotReloadPlanDeltaPatchCodecError> {
    match take_field(map, container, field)? {
        DynVal::Bool(b) => Ok(b),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected bool for `{container}.{field}`"),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<u64, ModHotReloadPlanDeltaPatchCodecError> {
    match take_field(map, container, field)? {
        DynVal::U64(v) => Ok(v),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected u64 for `{container}.{field}`"),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<u32, ModHotReloadPlanDeltaPatchCodecError> {
    let v = take_u64(map, container, field)?;
    u32::try_from(v).map_err(|_| ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
        offset: 0,
        message: format!("u32 overflow for `{container}.{field}`"),
    })
}

fn take_arr(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<Vec<DynVal>, ModHotReloadPlanDeltaPatchCodecError> {
    match take_field(map, container, field)? {
        DynVal::Arr(a) => Ok(a),
        _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: 0,
            message: format!("expected array for `{container}.{field}`"),
        }),
    }
}

fn take_str_vec(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<Vec<String>, ModHotReloadPlanDeltaPatchCodecError> {
    take_arr(map, container, field)?
        .into_iter()
        .map(|v| match v {
            DynVal::Str(s) => Ok(s),
            _ => Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                offset: 0,
                message: format!("expected string element in `{container}.{field}`"),
            }),
        })
        .collect()
}

fn take_str_set(
    map: &mut BTreeMap<String, DynVal>,
    container: &str,
    field: &str,
) -> Result<BTreeSet<String>, ModHotReloadPlanDeltaPatchCodecError> {
    Ok(take_str_vec(map, container, field)?.into_iter().collect())
}

fn parse_enum<T>(
    field: &str,
    raw: &str,
    parser: fn(&str) -> Option<T>,
) -> Result<T, ModHotReloadPlanDeltaPatchCodecError> {
    parser(raw).ok_or_else(|| ModHotReloadPlanDeltaPatchCodecError::InvalidEnumValue {
        field: field.to_owned(),
        value: raw.to_owned(),
    })
}

fn parse_opt_enum<T>(
    field: &str,
    raw: Option<String>,
    parser: fn(&str) -> Option<T>,
) -> Result<Option<T>, ModHotReloadPlanDeltaPatchCodecError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_enum(field, &s, parser)?)),
    }
}

fn decode_risk_flags(
    arr: Vec<DynVal>,
) -> Result<Vec<ModHotReloadPlanRiskFlag>, ModHotReloadPlanDeltaPatchCodecError> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let mut m = expect_obj(v, "risk_flag")?;
        let kind = parse_enum(
            "kind",
            &take_str(&mut m, "risk_flag", "kind")?,
            ModHotReloadPlanRiskKind::parse_str,
        )?;
        let level = parse_enum(
            "level",
            &take_str(&mut m, "risk_flag", "level")?,
            ModHotReloadPlanPolicyViolationLevel::parse_str,
        )?;
        let code = take_str(&mut m, "risk_flag", "code")?;
        let message = take_str(&mut m, "risk_flag", "message")?;
        ensure_no_extra_fields(&m, "risk_flag")?;
        out.push(ModHotReloadPlanRiskFlag {
            kind,
            level,
            code,
            message,
        });
    }
    Ok(out)
}

fn decode_diff_lines(
    arr: Vec<DynVal>,
) -> Result<Vec<ModHotReloadPlanDiffLine>, ModHotReloadPlanDeltaPatchCodecError> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let mut m = expect_obj(v, "diff_line")?;
        let kind = parse_enum(
            "kind",
            &take_str(&mut m, "diff_line", "kind")?,
            ModHotReloadPlanDiffLineKind::parse_str,
        )?;
        let field_path = take_str(&mut m, "diff_line", "field_path")?;
        let before_value = take_str(&mut m, "diff_line", "before_value")?;
        let after_value = take_str(&mut m, "diff_line", "after_value")?;
        ensure_no_extra_fields(&m, "diff_line")?;
        out.push(ModHotReloadPlanDiffLine {
            kind,
            field_path,
            before_value,
            after_value,
        });
    }
    Ok(out)
}

fn decode_pending(
    v: DynVal,
) -> Result<Option<ModHotReloadPlanPendingConfirmation>, ModHotReloadPlanDeltaPatchCodecError> {
    match v {
        DynVal::Null => Ok(None),
        other => {
            let mut m = expect_obj(other, "pending_confirmation")?;
            let verdict = parse_enum(
                "verdict",
                &take_str(&mut m, "pending_confirmation", "verdict")?,
                ModHotReloadPlanReviewVerdict::parse_str,
            )?;
            let actor = take_str(&mut m, "pending_confirmation", "actor")?;
            let note = take_str(&mut m, "pending_confirmation", "note")?;
            let confirm_token = take_str(&mut m, "pending_confirmation", "confirm_token")?;
            ensure_no_extra_fields(&m, "pending_confirmation")?;
            Ok(Some(ModHotReloadPlanPendingConfirmation {
                verdict,
                actor,
                note,
                confirm_token,
            }))
        }
    }
}

fn decode_decision(
    v: DynVal,
) -> Result<Option<ModHotReloadPlanReviewDecision>, ModHotReloadPlanDeltaPatchCodecError> {
    match v {
        DynVal::Null => Ok(None),
        other => {
            let mut m = expect_obj(other, "decision")?;
            let verdict = parse_enum(
                "verdict",
                &take_str(&mut m, "decision", "verdict")?,
                ModHotReloadPlanReviewVerdict::parse_str,
            )?;
            let actor = take_str(&mut m, "decision", "actor")?;
            let note = take_str(&mut m, "decision", "note")?;
            let confirm_token = take_str(&mut m, "decision", "confirm_token")?;
            ensure_no_extra_fields(&m, "decision")?;
            Ok(Some(ModHotReloadPlanReviewDecision {
                verdict,
                actor,
                note,
                confirm_token,
            }))
        }
    }
}

fn decode_badges(
    arr: Vec<DynVal>,
    field: &str,
) -> Result<BTreeSet<ModHotReloadPlanStatusBadge>, ModHotReloadPlanDeltaPatchCodecError> {
    let mut out = BTreeSet::new();
    for v in arr {
        match v {
            DynVal::Str(s) => {
                out.insert(parse_enum(
                    field,
                    &s,
                    ModHotReloadPlanStatusBadge::parse_str,
                )?);
            }
            _ => {
                return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
                    offset: 0,
                    message: format!("expected badge string in `{field}`"),
                });
            }
        }
    }
    Ok(out)
}

fn decode_view_root(
    val: DynVal,
) -> Result<ModHotReloadPlanDeltaPatchView, ModHotReloadPlanDeltaPatchCodecError> {
    let mut root = expect_obj(val, "view")?;
    let schema_version = take_u32(&mut root, "view", "schema_version")?;
    if schema_version != MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION {
        return Err(
            ModHotReloadPlanDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION,
                actual: schema_version,
            },
        );
    }
    let view_revision = take_u64(&mut root, "view", "view_revision")?;

    let mut bs_map = expect_obj(
        take_field(&mut root, "view", "batch_summary")?,
        "batch_summary",
    )?;
    let mut group_summaries = Vec::new();
    for gv in take_arr(&mut bs_map, "batch_summary", "group_summaries")? {
        let mut gm = expect_obj(gv, "group_summary")?;
        let item_kind = parse_enum(
            "item_kind",
            &take_str(&mut gm, "group_summary", "item_kind")?,
            ModHotReloadPlanDeltaItemKind::parse_str,
        )?;
        let g = ModHotReloadPlanGroupSummary {
            item_kind,
            total_items: take_u32(&mut gm, "group_summary", "total_items")?,
            blocking_items: take_u32(&mut gm, "group_summary", "blocking_items")?,
            warning_items: take_u32(&mut gm, "group_summary", "warning_items")?,
            cold_restart_items: take_u32(&mut gm, "group_summary", "cold_restart_items")?,
            reviewed_items: take_u32(&mut gm, "group_summary", "reviewed_items")?,
        };
        ensure_no_extra_fields(&gm, "group_summary")?;
        group_summaries.push(g);
    }

    let batch_summary = ModHotReloadPlanBatchSummaryView {
        patch_id: take_str(&mut bs_map, "batch_summary", "patch_id")?,
        sequence: take_u64(&mut bs_map, "batch_summary", "sequence")?,
        workspace_id: take_str(&mut bs_map, "batch_summary", "workspace_id")?,
        plan_id: take_str(&mut bs_map, "batch_summary", "plan_id")?,
        base_revision: take_u64(&mut bs_map, "batch_summary", "base_revision")?,
        target_revision: take_u64(&mut bs_map, "batch_summary", "target_revision")?,
        base_effective_strategy: parse_enum(
            "base_effective_strategy",
            &take_str(&mut bs_map, "batch_summary", "base_effective_strategy")?,
            ModHotReloadPlanDeltaStrategy::parse_str,
        )?,
        target_effective_strategy: parse_enum(
            "target_effective_strategy",
            &take_str(&mut bs_map, "batch_summary", "target_effective_strategy")?,
            ModHotReloadPlanDeltaStrategy::parse_str,
        )?,
        author: take_str(&mut bs_map, "batch_summary", "author")?,
        reason: take_str(&mut bs_map, "batch_summary", "reason")?,
        payload_digest_valid: take_bool(&mut bs_map, "batch_summary", "payload_digest_valid")?,
        content_digest_valid: take_bool(&mut bs_map, "batch_summary", "content_digest_valid")?,
        audit_chain_valid: take_bool(&mut bs_map, "batch_summary", "audit_chain_valid")?,
        integrity_coverage_bps: take_u32(&mut bs_map, "batch_summary", "integrity_coverage_bps")?,
        total_item_count: take_u32(&mut bs_map, "batch_summary", "total_item_count")?,
        blocking_item_count: take_u32(&mut bs_map, "batch_summary", "blocking_item_count")?,
        warning_item_count: take_u32(&mut bs_map, "batch_summary", "warning_item_count")?,
        cold_restart_item_count: take_u32(&mut bs_map, "batch_summary", "cold_restart_item_count")?,
        protected_item_count: take_u32(&mut bs_map, "batch_summary", "protected_item_count")?,
        dag_alert_item_count: take_u32(&mut bs_map, "batch_summary", "dag_alert_item_count")?,
        approved_item_count: take_u32(&mut bs_map, "batch_summary", "approved_item_count")?,
        rejected_item_count: take_u32(&mut bs_map, "batch_summary", "rejected_item_count")?,
        deferred_item_count: take_u32(&mut bs_map, "batch_summary", "deferred_item_count")?,
        rolled_back_item_count: take_u32(&mut bs_map, "batch_summary", "rolled_back_item_count")?,
        reviewed_ratio_bps: take_u32(&mut bs_map, "batch_summary", "reviewed_ratio_bps")?,
        batch_badges: decode_badges(
            take_arr(&mut bs_map, "batch_summary", "batch_badges")?,
            "batch_badges",
        )?,
        batch_risk_flags: decode_risk_flags(take_arr(
            &mut bs_map,
            "batch_summary",
            "batch_risk_flags",
        )?)?,
        group_summaries,
        batch_review_status: parse_enum(
            "batch_review_status",
            &take_str(&mut bs_map, "batch_summary", "batch_review_status")?,
            ModHotReloadPlanReviewStatus::parse_str,
        )?,
        batch_pending_confirmation: decode_pending(take_field(
            &mut bs_map,
            "batch_summary",
            "batch_pending_confirmation",
        )?)?,
        batch_decision: decode_decision(take_field(
            &mut bs_map,
            "batch_summary",
            "batch_decision",
        )?)?,
        approval_notes: take_str_vec(&mut bs_map, "batch_summary", "approval_notes")?,
        payload_blake3_hex: take_str(&mut bs_map, "batch_summary", "payload_blake3_hex")?,
        content_blake3_hex: take_str(&mut bs_map, "batch_summary", "content_blake3_hex")?,
        expected_payload_blake3_hex: take_str(
            &mut bs_map,
            "batch_summary",
            "expected_payload_blake3_hex",
        )?,
        expected_content_blake3_hex: take_str(
            &mut bs_map,
            "batch_summary",
            "expected_content_blake3_hex",
        )?,
        audit_hash_hex: take_opt_str(&mut bs_map, "batch_summary", "audit_hash_hex")?,
    };
    ensure_no_extra_fields(&bs_map, "batch_summary")?;

    let mut fm = expect_obj(take_field(&mut root, "view", "filter")?, "filter")?;
    let filter = ModHotReloadPlanDeltaFilter {
        item_kind: parse_opt_enum(
            "item_kind",
            take_opt_str(&mut fm, "filter", "item_kind")?,
            ModHotReloadPlanDeltaItemKind::parse_str,
        )?,
        op_kind: parse_opt_enum(
            "op_kind",
            take_opt_str(&mut fm, "filter", "op_kind")?,
            ModHotReloadPlanDeltaOpKind::parse_str,
        )?,
        strategy: parse_opt_enum(
            "strategy",
            take_opt_str(&mut fm, "filter", "strategy")?,
            ModHotReloadPlanDeltaStrategy::parse_str,
        )?,
        stage_phase: parse_opt_enum(
            "stage_phase",
            take_opt_str(&mut fm, "filter", "stage_phase")?,
            ModHotReloadPlanStagePhase::parse_str,
        )?,
        badge: parse_opt_enum(
            "badge",
            take_opt_str(&mut fm, "filter", "badge")?,
            ModHotReloadPlanStatusBadge::parse_str,
        )?,
        review_status: parse_opt_enum(
            "review_status",
            take_opt_str(&mut fm, "filter", "review_status")?,
            ModHotReloadPlanReviewStatus::parse_str,
        )?,
        min_violation_level: parse_opt_enum(
            "min_violation_level",
            take_opt_str(&mut fm, "filter", "min_violation_level")?,
            ModHotReloadPlanPolicyViolationLevel::parse_str,
        )?,
        blocking_only: take_bool(&mut fm, "filter", "blocking_only")?,
        cold_restart_only: take_bool(&mut fm, "filter", "cold_restart_only")?,
        protected_only: take_bool(&mut fm, "filter", "protected_only")?,
        dag_alert_only: take_bool(&mut fm, "filter", "dag_alert_only")?,
        search_query: take_str(&mut fm, "filter", "search_query")?,
    };
    ensure_no_extra_fields(&fm, "filter")?;

    let sort_order = parse_enum(
        "sort_order",
        &take_str(&mut root, "view", "sort_order")?,
        ModHotReloadPlanDeltaSortOrder::parse_str,
    )?;
    let page = take_u32(&mut root, "view", "page")?;
    let page_size = take_u32(&mut root, "view", "page_size")?;
    let total_filtered_items = take_u32(&mut root, "view", "total_filtered_items")?;
    let total_pages = take_u32(&mut root, "view", "total_pages")?;
    let selected_item_id = take_opt_str(&mut root, "view", "selected_item_id")?;

    let mut items = Vec::new();
    for iv in take_arr(&mut root, "view", "items")? {
        let mut im = expect_obj(iv, "item")?;
        let mut rm = expect_obj(
            take_field(&mut im, "item", "rollback_preview")?,
            "rollback_preview",
        )?;
        let rollback_preview = ModHotReloadPlanRollbackPreview {
            inverse_op_kind: parse_enum(
                "inverse_op_kind",
                &take_str(&mut rm, "rollback_preview", "inverse_op_kind")?,
                ModHotReloadPlanDeltaOpKind::parse_str,
            )?,
            target_revision: take_u64(&mut rm, "rollback_preview", "target_revision")?,
            restores_atomic_checkpoint: take_bool(
                &mut rm,
                "rollback_preview",
                "restores_atomic_checkpoint",
            )?,
            requires_cold_restart: take_bool(&mut rm, "rollback_preview", "requires_cold_restart")?,
            diff_lines: decode_diff_lines(take_arr(&mut rm, "rollback_preview", "diff_lines")?)?,
            preview_digest_blake3: take_str(&mut rm, "rollback_preview", "preview_digest_blake3")?,
        };
        ensure_no_extra_fields(&rm, "rollback_preview")?;

        let item = ModHotReloadPlanDeltaItemView {
            item_id: take_str(&mut im, "item", "item_id")?,
            item_kind: parse_enum(
                "item_kind",
                &take_str(&mut im, "item", "item_kind")?,
                ModHotReloadPlanDeltaItemKind::parse_str,
            )?,
            op_kind: parse_enum(
                "op_kind",
                &take_str(&mut im, "item", "op_kind")?,
                ModHotReloadPlanDeltaOpKind::parse_str,
            )?,
            target_id: take_str(&mut im, "item", "target_id")?,
            effective_strategy: parse_enum(
                "effective_strategy",
                &take_str(&mut im, "item", "effective_strategy")?,
                ModHotReloadPlanDeltaStrategy::parse_str,
            )?,
            stage_phase: parse_opt_enum(
                "stage_phase",
                take_opt_str(&mut im, "item", "stage_phase")?,
                ModHotReloadPlanStagePhase::parse_str,
            )?,
            affected_mod_ids: take_str_set(&mut im, "item", "affected_mod_ids")?,
            affected_stage_ids: take_str_set(&mut im, "item", "affected_stage_ids")?,
            tags: take_str_set(&mut im, "item", "tags")?,
            badges: decode_badges(take_arr(&mut im, "item", "badges")?, "badges")?,
            highest_violation_level: parse_opt_enum(
                "highest_violation_level",
                take_opt_str(&mut im, "item", "highest_violation_level")?,
                ModHotReloadPlanPolicyViolationLevel::parse_str,
            )?,
            is_blocking: take_bool(&mut im, "item", "is_blocking")?,
            requires_cold_restart: take_bool(&mut im, "item", "requires_cold_restart")?,
            touches_protected_core: take_bool(&mut im, "item", "touches_protected_core")?,
            has_dag_alert: take_bool(&mut im, "item", "has_dag_alert")?,
            reason: take_str(&mut im, "item", "reason")?,
            risk_flags: decode_risk_flags(take_arr(&mut im, "item", "risk_flags")?)?,
            forward_diff: decode_diff_lines(take_arr(&mut im, "item", "forward_diff")?)?,
            rollback_preview,
            review_status: parse_enum(
                "review_status",
                &take_str(&mut im, "item", "review_status")?,
                ModHotReloadPlanReviewStatus::parse_str,
            )?,
            pending_confirmation: decode_pending(take_field(
                &mut im,
                "item",
                "pending_confirmation",
            )?)?,
            decision: decode_decision(take_field(&mut im, "item", "decision")?)?,
            item_digest_blake3: take_str(&mut im, "item", "item_digest_blake3")?,
        };
        ensure_no_extra_fields(&im, "item")?;
        items.push(item);
    }

    let mut annotations = Vec::new();
    for av in take_arr(&mut root, "view", "annotations")? {
        let mut am = expect_obj(av, "annotation")?;
        let ann = ModHotReloadPlanDeltaAnnotation {
            annotation_id: take_str(&mut am, "annotation", "annotation_id")?,
            target_item_id: take_opt_str(&mut am, "annotation", "target_item_id")?,
            author: take_str(&mut am, "annotation", "author")?,
            body: take_str(&mut am, "annotation", "body")?,
        };
        ensure_no_extra_fields(&am, "annotation")?;
        annotations.push(ann);
    }

    let view_digest_blake3 = take_str(&mut root, "view", "view_digest_blake3")?;
    ensure_no_extra_fields(&root, "view")?;

    let view = ModHotReloadPlanDeltaPatchView {
        schema_version,
        view_revision,
        batch_summary,
        filter,
        sort_order,
        page,
        page_size,
        total_filtered_items,
        total_pages,
        selected_item_id,
        items,
        annotations,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_mod_hot_reload_plan_delta_view_digest_blake3(&view);
    if expected_digest != view_digest_blake3 {
        return Err(ModHotReloadPlanDeltaPatchCodecError::ViewDigestMismatch {
            expected: expected_digest,
            actual: view_digest_blake3,
        });
    }
    Ok(view)
}

/// Strictly parses a canonical JSON representation of `ModHotReloadPlanDeltaPatchView`.
pub fn parse_mod_hot_reload_plan_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModHotReloadPlanDeltaPatchView, ModHotReloadPlanDeltaPatchCodecError> {
    let mut cursor = Cursor::new(input, false);
    let val = cursor.parse_value("view")?;
    cursor.skip_ws();
    if cursor.pos != cursor.bytes.len() {
        return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: cursor.pos,
            message: "trailing characters after JSON root".to_owned(),
        });
    }
    decode_view_root(val)
}

/// Strictly parses a canonical RON representation of `ModHotReloadPlanDeltaPatchView`.
pub fn parse_mod_hot_reload_plan_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModHotReloadPlanDeltaPatchView, ModHotReloadPlanDeltaPatchCodecError> {
    let mut cursor = Cursor::new(input, true);
    let val = cursor.parse_value("view")?;
    cursor.skip_ws();
    if cursor.pos != cursor.bytes.len() {
        return Err(ModHotReloadPlanDeltaPatchCodecError::SyntaxError {
            offset: cursor.pos,
            message: "trailing characters after RON root".to_owned(),
        });
    }
    decode_view_root(val)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN).collect()
    }

    fn make_step(
        step_id: &str,
        stage_id: &str,
        mod_id: &str,
        depends_on: &[&str],
        strategy: ModHotReloadPlanDeltaStrategy,
        protected: bool,
    ) -> ModHotReloadPlanStepState {
        ModHotReloadPlanStepState {
            step_id: step_id.to_owned(),
            stage_id: stage_id.to_owned(),
            mod_id: mod_id.to_owned(),
            kind: ModHotReloadPlanStepKind::RemountModLayer,
            strategy,
            depends_on_steps: depends_on.iter().map(|s| (*s).to_owned()).collect(),
            asset_paths: BTreeSet::from([format!("mods/{mod_id}/assets.pak")]),
            rollback_checkpoint_required: true,
            protected,
            tags: BTreeSet::from(["hotreload".to_owned()]),
            metadata: BTreeMap::new(),
        }
    }

    fn make_stage(
        stage_id: &str,
        phase: ModHotReloadPlanStagePhase,
        strategy: ModHotReloadPlanDeltaStrategy,
        barrier: bool,
        protected: bool,
        steps: Vec<ModHotReloadPlanStepState>,
    ) -> ModHotReloadPlanStageState {
        let mut step_map = BTreeMap::new();
        for s in steps {
            step_map.insert(s.step_id.clone(), s);
        }
        ModHotReloadPlanStageState {
            stage_id: stage_id.to_owned(),
            phase,
            order_index: 1,
            strategy,
            atomic_checkpoint_barrier: barrier,
            protected,
            steps: step_map,
            tags: BTreeSet::from(["stage-tag".to_owned()]),
            metadata: BTreeMap::new(),
        }
    }

    fn seal(
        mut batch: ModHotReloadPlanDeltaPatchBatchInput,
    ) -> ModHotReloadPlanDeltaPatchBatchInput {
        let payload = compute_mod_hot_reload_plan_delta_payload_blake3_hex(&batch);
        let content = compute_mod_hot_reload_plan_delta_content_blake3_hex(&batch, &payload);
        let audit = compute_mod_hot_reload_plan_delta_audit_hash_hex(&batch, &content);
        batch.payload_blake3_hex = payload;
        batch.content_blake3_hex = content;
        batch.audit_hash = Some(audit);
        batch
    }

    fn clean_batch() -> ModHotReloadPlanDeltaPatchBatchInput {
        let stage = make_stage(
            "stage.remount",
            ModHotReloadPlanStagePhase::ModRemount,
            ModHotReloadPlanDeltaStrategy::HotSwap,
            true,
            false,
            vec![
                make_step(
                    "step.a",
                    "stage.remount",
                    "mod.flora",
                    &[],
                    ModHotReloadPlanDeltaStrategy::HotSwap,
                    false,
                ),
                make_step(
                    "step.b",
                    "stage.remount",
                    "mod.flora",
                    &["step.a"],
                    ModHotReloadPlanDeltaStrategy::HotSwap,
                    false,
                ),
            ],
        );
        seal(ModHotReloadPlanDeltaPatchBatchInput {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            patch_id: "mhrp-001".to_owned(),
            sequence: 1,
            workspace_id: "ws-mod".to_owned(),
            plan_id: "plan-main".to_owned(),
            base_revision: 10,
            target_revision: 11,
            expected_base_revision: Some(10),
            base_effective_strategy: ModHotReloadPlanDeltaStrategy::HotSwap,
            target_effective_strategy: ModHotReloadPlanDeltaStrategy::HotSwap,
            base_snapshot_blake3_hex: hex64('a'),
            expected_base_snapshot_blake3_hex: Some(hex64('a')),
            target_snapshot_blake3_hex: hex64('b'),
            prev_audit_hash: Some(hex64('0')),
            expected_prev_audit_hash: Some(hex64('0')),
            audit_hash: None,
            author: "mod-ops".to_owned(),
            reason: "add flora hot-swap stage".to_owned(),
            approval_token: Some("tok-valid-001".to_owned()),
            approval_notes: vec!["checked-by-qa".to_owned()],
            approval_policy: ModHotReloadPlanDeltaApprovalPolicy {
                protected_mod_ids: BTreeSet::from(["mod.core".to_owned()]),
                protected_stage_ids: BTreeSet::from(["stage.core".to_owned()]),
                ..ModHotReloadPlanDeltaApprovalPolicy::default()
            },
            concurrent_conflict_item_ids: BTreeSet::new(),
            items: vec![ModHotReloadPlanDeltaItemInput {
                item_id: "stage:stage.remount".to_owned(),
                item_kind: ModHotReloadPlanDeltaItemKind::StageSpec,
                op_kind: ModHotReloadPlanDeltaOpKind::Add,
                target_id: "stage.remount".to_owned(),
                before_strategy: None,
                after_strategy: None,
                before_checkpoint: None,
                after_checkpoint: None,
                before_stage: None,
                after_stage: Some(stage),
                before_mount_edge: None,
                after_mount_edge: None,
                before_value: None,
                after_value: None,
                override_approved: false,
                requires_approval_token: false,
                approval_token: None,
                reason: "hot reload flora textures".to_owned(),
            }],
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        })
    }

    #[test]
    fn unit_dag_cycle_and_dangling_dependency_detection() {
        let mut batch = clean_batch();
        let cyclic_stage = make_stage(
            "stage.cyclic",
            ModHotReloadPlanStagePhase::ScriptRebind,
            ModHotReloadPlanDeltaStrategy::StageRestart,
            false,
            false,
            vec![
                make_step(
                    "s1",
                    "stage.cyclic",
                    "mod.x",
                    &["s2", "missing.step"],
                    ModHotReloadPlanDeltaStrategy::StageRestart,
                    false,
                ),
                make_step(
                    "s2",
                    "stage.cyclic",
                    "mod.x",
                    &["s1"],
                    ModHotReloadPlanDeltaStrategy::StageRestart,
                    false,
                ),
            ],
        );
        batch.items.push(ModHotReloadPlanDeltaItemInput {
            item_id: "stage:stage.cyclic".to_owned(),
            item_kind: ModHotReloadPlanDeltaItemKind::StageSpec,
            op_kind: ModHotReloadPlanDeltaOpKind::Add,
            target_id: "stage.cyclic".to_owned(),
            before_strategy: None,
            after_strategy: None,
            before_checkpoint: None,
            after_checkpoint: None,
            before_stage: None,
            after_stage: Some(cyclic_stage),
            before_mount_edge: None,
            after_mount_edge: None,
            before_value: None,
            after_value: None,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "introduce cyclic steps".to_owned(),
        });
        batch = seal(batch);

        let view = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch).view();
        assert_eq!(view.batch_summary.dag_alert_item_count, 1);
        let item = view
            .items
            .iter()
            .find(|i| i.item_id == "stage:stage.cyclic")
            .expect("cyclic item");
        assert!(item.has_dag_alert);
        assert!(item.is_blocking);
        assert!(
            item.badges
                .contains(&ModHotReloadPlanStatusBadge::DagCycleAlert)
        );
        assert!(
            item.badges
                .contains(&ModHotReloadPlanStatusBadge::DanglingDependencyAlert)
        );
        assert!(
            item.risk_flags
                .iter()
                .any(|f| f.kind == ModHotReloadPlanRiskKind::StepDependencyCycle)
        );
        assert!(
            item.risk_flags
                .iter()
                .any(|f| f.kind == ModHotReloadPlanRiskKind::DanglingStepDependency)
        );
    }

    #[test]
    fn unit_version_diff_and_batch_rollback_rehearsal() {
        let b1 = clean_batch();
        let v1 = ModHotReloadPlanDeltaPatchViewModel::from_batch(&b1).view();

        let mut b2 = clean_batch();
        b2.patch_id = "mhrp-002".to_owned();
        b2.sequence = 2;
        b2.base_revision = 11;
        b2.target_revision = 12;
        b2.expected_base_revision = Some(11);
        b2.target_effective_strategy = ModHotReloadPlanDeltaStrategy::ColdRestartRequired;
        b2.items.push(ModHotReloadPlanDeltaItemInput {
            item_id: "strategy:root".to_owned(),
            item_kind: ModHotReloadPlanDeltaItemKind::ExecutionStrategy,
            op_kind: ModHotReloadPlanDeltaOpKind::Update,
            target_id: "plan-main".to_owned(),
            before_strategy: Some(ModHotReloadPlanDeltaStrategy::HotSwap),
            after_strategy: Some(ModHotReloadPlanDeltaStrategy::ColdRestartRequired),
            before_checkpoint: None,
            after_checkpoint: None,
            before_stage: None,
            after_stage: None,
            before_mount_edge: None,
            after_mount_edge: None,
            before_value: None,
            after_value: None,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "escalate to cold restart".to_owned(),
        });
        b2 = seal(b2);
        let v2 = ModHotReloadPlanDeltaPatchViewModel::from_batch(&b2).view();

        let diff = compare_mod_hot_reload_plan_delta_patch_views(&v1, &v2);
        assert!(diff.strategy_changed);
        assert!(diff.audit_chain_continuous);
        assert!(diff.added_item_ids.contains("strategy:root"));
        assert!(
            diff.newly_introduced_badges
                .contains(&ModHotReloadPlanStatusBadge::ColdRestartRequired)
        );
        assert!(is_valid_mod_hot_reload_plan_digest_hex(
            &diff.diff_digest_blake3
        ));

        let rehearsal = rehearse_mod_hot_reload_plan_delta_patch_rollback(&v2);
        assert_eq!(rehearsal.from_revision, 12);
        assert_eq!(rehearsal.target_revision, 11);
        assert!(rehearsal.requires_cold_restart);
        assert_eq!(rehearsal.steps.len(), 2);
        assert!(is_valid_mod_hot_reload_plan_digest_hex(
            &rehearsal.rehearsal_digest_blake3
        ));
    }

    #[test]
    fn unit_strict_json_and_ron_roundtrip() {
        let view = ModHotReloadPlanDeltaPatchViewModel::from_batch(&clean_batch()).view();
        let json = format_mod_hot_reload_plan_delta_patch_view_json(&view);
        let ron = format_mod_hot_reload_plan_delta_patch_view_ron(&view);
        assert_eq!(
            parse_mod_hot_reload_plan_delta_patch_view_json_strict(&json).expect("json"),
            view
        );
        assert_eq!(
            parse_mod_hot_reload_plan_delta_patch_view_ron_strict(&ron).expect("ron"),
            view
        );
    }
}
