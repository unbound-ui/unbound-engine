//! Narrative Quest Delta Patch review UI view model (Spec #297).
//!
//! Provides a deterministic, pure-Rust UI view model for reviewing, filtering,
//! grouping, annotating, approving, rejecting, deferring, and rolling back
//! narrative quest delta patches. Enforces:
//! - Dual-layer BLAKE3 integrity verification (`payload_blake3_hex` + `content_blake3_hex`)
//!   and tamper detection.
//! - Quest graph topology, protection policy (`Standard` / `Locked` / `MainlineCore`),
//!   protected milestone stage, and `protected_mainline_quest_ids` security gates.
//! - Two-phase confirmation token gates with optimistic concurrency (`view_revision`)
//!   and single-use replay rejection for item and batch decisions (including Apply/Approve
//!   and Rollback).
//! - Review annotations CRUD, forward diff & inverse rollback preview state machine.
//! - Canonical LF-only text summary, strict JSON, and strict RON serialization
//!   (`*_into` buffer-reuse APIs) and strict roundtrip parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// Schema version for [`NarrativeQuestDeltaPatchView`] serialization.
pub const NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION: u32 = 1;
/// Basis-point scale (`10_000` = `100.00%`) used for all integer ratio metrics.
pub const NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE: u16 = 10_000;
/// Canonical lowercase hex digest length for 256-bit BLAKE3 hashes.
pub const NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN: usize = 64;
/// Default pagination page size.
pub const NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_PAGE_SIZE: usize = 20;
/// Maximum allowed pagination page size.
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_PAGE_SIZE: usize = 200;
/// Maximum number of review annotations per patch view.
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_ANNOTATIONS: usize = 128;

/// Domain separation tag for inner business payload BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.payload.v1";
/// Domain separation tag for outer snapshot content BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.content.v1";
/// Domain separation tag for view model mutable state BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_STATE_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.state.v1";
/// Domain separation tag for serialized view snapshot BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_VIEW_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.view.v1";
/// Domain separation tag for individual delta item BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_ITEM_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.item.v1";
/// Domain separation tag for normalized batch BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_BATCH_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.batch.v1";
/// Domain separation tag for diff / rollback preview BLAKE3 digest.
pub const NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.diff.v1";
/// Domain separation tag for single-item two-phase confirmation token.
pub const NARRATIVE_QUEST_DELTA_PATCH_TOKEN_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.token.v1";
/// Domain separation tag for batch-level two-phase confirmation token.
pub const NARRATIVE_QUEST_DELTA_PATCH_BATCH_TOKEN_DOMAIN: &str =
    "unbound.ui.narrative_quest_delta_patch.batch_token.v1";

/// Protection policy level for a narrative quest record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestProtectionPolicy {
    /// Standard mutable quest.
    Standard,
    /// Locked quest requiring explicit approval to mutate or downgrade.
    Locked,
    /// Mainline core quest with highest protection level.
    MainlineCore,
}

impl NarrativeQuestProtectionPolicy {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Standard" => Some(Self::Standard),
            "Locked" => Some(Self::Locked),
            "MainlineCore" => Some(Self::MainlineCore),
            _ => None,
        }
    }

    /// Returns whether this policy requires explicit protection approval.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    /// Returns numeric protection rank (`Standard = 1`, `Locked = 2`, `MainlineCore = 3`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }
}

/// Kind of a stage node inside a narrative quest graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaStageKind {
    /// Initial entry stage.
    Start,
    /// Normal active progression stage.
    Active,
    /// Saveable milestone checkpoint stage.
    Checkpoint,
    /// Branching decision stage.
    Branch,
    /// Terminal completed stage.
    Completed,
    /// Terminal failed stage.
    Failed,
    /// Terminal abandoned stage.
    Abandoned,
}

impl NarrativeQuestDeltaStageKind {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Active => "Active",
            Self::Checkpoint => "Checkpoint",
            Self::Branch => "Branch",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Abandoned => "Abandoned",
        }
    }

    /// Returns whether this stage kind is a terminal end state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Abandoned)
    }
}

/// Category of an item inside a narrative quest delta patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaItemKind {
    /// Quest graph record addition, update, or removal.
    QuestRecord,
    /// Mutation of the `protected_mainline_quest_ids` policy set.
    ProtectedMainlinePolicy,
    /// Mutation of the batch default locale.
    DefaultLocale,
}

impl NarrativeQuestDeltaItemKind {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuestRecord => "QuestRecord",
            Self::ProtectedMainlinePolicy => "ProtectedMainlinePolicy",
            Self::DefaultLocale => "DefaultLocale",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "QuestRecord" => Some(Self::QuestRecord),
            "ProtectedMainlinePolicy" => Some(Self::ProtectedMainlinePolicy),
            "DefaultLocale" => Some(Self::DefaultLocale),
            _ => None,
        }
    }
}

/// Delta operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaOpKind {
    /// Adds a new entity or policy entry.
    Add,
    /// Updates an existing entity or policy entry.
    Update,
    /// Removes an existing entity or policy entry.
    Remove,
}

impl NarrativeQuestDeltaOpKind {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }

    /// Returns the inverse operation required to roll back this delta.
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Add => Self::Remove,
            Self::Update => Self::Update,
            Self::Remove => Self::Add,
        }
    }
}

/// Severity level for a narrative quest delta risk or policy finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestPolicyViolationLevel {
    /// Informational notice.
    Info,
    /// Non-blocking warning requiring reviewer attention.
    Warning,
    /// Blocking gate preventing approval until resolved.
    Blocking,
}

impl NarrativeQuestPolicyViolationLevel {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }

    /// Returns numeric rank for severity comparisons.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }
}

/// Structured risk category detected during preflight inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestRiskKind {
    /// A required BLAKE3 digest is not 64 lowercase hex characters.
    InvalidDigestFormat,
    /// Inner payload BLAKE3 digest does not match computed canonical payload.
    PayloadDigestMismatch,
    /// Outer content BLAKE3 digest does not match computed envelope digest.
    ContentDigestMismatch,
    /// Expected base snapshot digest or revision does not match actual base.
    BaselineDrift,
    /// Target revision fails monotonic revision progression requirements.
    RevisionRegression,
    /// Locked or MainlineCore quest mutated without policy or override approval.
    UnauthorizedLockedQuestMutation,
    /// Quest protection policy downgraded without authorization.
    UnauthorizedProtectionDowngrade,
    /// Protected stage removed or downgraded without authorization.
    UnauthorizedProtectedStageMutation,
    /// `protected_mainline_quest_ids` policy modified without authorization.
    UnauthorizedMainlinePolicyChange,
    /// Prerequisite quest reference is missing from known quests.
    DanglingPrerequisiteQuestRef,
    /// Stage transition points to a non-existent stage ID.
    DanglingStageTransitionTarget,
    /// Quest entry stage ID is missing from `stages`.
    MissingEntryStage,
    /// One or more stages are unreachable from the entry stage.
    UnreachableStageDetected,
    /// A stage requires and forbids the same flag simultaneously.
    ContradictoryFlagGuard,
    /// Approval token is required by the item or batch policy but missing.
    MissingApprovalToken,
    /// Update delta produces no effective change.
    NoopDelta,
    /// Mainline core quest is being modified (advisory warning when authorized).
    MainlineQuestModified,
    /// Terminal stage was added or modified (informational).
    TerminalStageAddedOrModified,
}

impl NarrativeQuestRiskKind {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "InvalidDigestFormat",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::ContentDigestMismatch => "ContentDigestMismatch",
            Self::BaselineDrift => "BaselineDrift",
            Self::RevisionRegression => "RevisionRegression",
            Self::UnauthorizedLockedQuestMutation => "UnauthorizedLockedQuestMutation",
            Self::UnauthorizedProtectionDowngrade => "UnauthorizedProtectionDowngrade",
            Self::UnauthorizedProtectedStageMutation => "UnauthorizedProtectedStageMutation",
            Self::UnauthorizedMainlinePolicyChange => "UnauthorizedMainlinePolicyChange",
            Self::DanglingPrerequisiteQuestRef => "DanglingPrerequisiteQuestRef",
            Self::DanglingStageTransitionTarget => "DanglingStageTransitionTarget",
            Self::MissingEntryStage => "MissingEntryStage",
            Self::UnreachableStageDetected => "UnreachableStageDetected",
            Self::ContradictoryFlagGuard => "ContradictoryFlagGuard",
            Self::MissingApprovalToken => "MissingApprovalToken",
            Self::NoopDelta => "NoopDelta",
            Self::MainlineQuestModified => "MainlineQuestModified",
            Self::TerminalStageAddedOrModified => "TerminalStageAddedOrModified",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "InvalidDigestFormat" => Some(Self::InvalidDigestFormat),
            "PayloadDigestMismatch" => Some(Self::PayloadDigestMismatch),
            "ContentDigestMismatch" => Some(Self::ContentDigestMismatch),
            "BaselineDrift" => Some(Self::BaselineDrift),
            "RevisionRegression" => Some(Self::RevisionRegression),
            "UnauthorizedLockedQuestMutation" => Some(Self::UnauthorizedLockedQuestMutation),
            "UnauthorizedProtectionDowngrade" => Some(Self::UnauthorizedProtectionDowngrade),
            "UnauthorizedProtectedStageMutation" => Some(Self::UnauthorizedProtectedStageMutation),
            "UnauthorizedMainlinePolicyChange" => Some(Self::UnauthorizedMainlinePolicyChange),
            "DanglingPrerequisiteQuestRef" => Some(Self::DanglingPrerequisiteQuestRef),
            "DanglingStageTransitionTarget" => Some(Self::DanglingStageTransitionTarget),
            "MissingEntryStage" => Some(Self::MissingEntryStage),
            "UnreachableStageDetected" => Some(Self::UnreachableStageDetected),
            "ContradictoryFlagGuard" => Some(Self::ContradictoryFlagGuard),
            "MissingApprovalToken" => Some(Self::MissingApprovalToken),
            "NoopDelta" => Some(Self::NoopDelta),
            "MainlineQuestModified" => Some(Self::MainlineQuestModified),
            "TerminalStageAddedOrModified" => Some(Self::TerminalStageAddedOrModified),
            _ => None,
        }
    }
}

/// Review status of a delta item or batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestReviewStatus {
    /// No decision has been committed yet.
    Pending,
    /// Delta has been approved for application.
    Approved,
    /// Delta has been rejected.
    Rejected,
    /// Delta decision has been deferred.
    Deferred,
    /// Delta rollback has been confirmed.
    RolledBack,
}

impl NarrativeQuestReviewStatus {
    /// Returns the canonical wire string.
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

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Pending" => Some(Self::Pending),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Two-phase confirmation state machine phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestReviewPhase {
    /// No pending confirmation token is active.
    Idle,
    /// A confirmation token has been issued and is awaiting confirmation.
    AwaitingConfirmation,
    /// A decision has been committed.
    Committed,
}

impl NarrativeQuestReviewPhase {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::AwaitingConfirmation => "AwaitingConfirmation",
            Self::Committed => "Committed",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Idle" => Some(Self::Idle),
            "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "Committed" => Some(Self::Committed),
            _ => None,
        }
    }
}

/// Verdict requested or committed through the two-phase confirmation gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestReviewVerdict {
    /// Approve and apply the delta patch.
    Approve,
    /// Reject the delta patch.
    Reject,
    /// Defer the decision for later review.
    Defer,
    /// Execute a guarded rollback of the delta patch.
    Rollback,
}

impl NarrativeQuestReviewVerdict {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Defer => "Defer",
            Self::Rollback => "Rollback",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Defer" => Some(Self::Defer),
            "Rollback" => Some(Self::Rollback),
            _ => None,
        }
    }

    /// Maps a committed verdict to its resulting review status.
    #[must_use]
    pub const fn to_status(self) -> NarrativeQuestReviewStatus {
        match self {
            Self::Approve => NarrativeQuestReviewStatus::Approved,
            Self::Reject => NarrativeQuestReviewStatus::Rejected,
            Self::Defer => NarrativeQuestReviewStatus::Deferred,
            Self::Rollback => NarrativeQuestReviewStatus::RolledBack,
        }
    }
}

/// Deterministic sort order for delta items in the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeQuestDeltaSortOrder {
    /// Highest risk severity first, then protection rank descending, then `item_id`.
    #[default]
    RiskSeverityDesc,
    /// Lexicographical ascending by `item_id`.
    ItemIdAsc,
    /// Lexicographical ascending by `quest_id`, then `item_id`.
    QuestIdAsc,
    /// Highest protection policy first, then `item_id`.
    ProtectionDesc,
    /// Operation kind ascending (`Add`, `Update`, `Remove`), then `item_id`.
    OpKindAsc,
    /// Review status ascending, then `item_id`.
    ReviewStatusAsc,
}

impl NarrativeQuestDeltaSortOrder {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskSeverityDesc => "RiskSeverityDesc",
            Self::ItemIdAsc => "ItemIdAsc",
            Self::QuestIdAsc => "QuestIdAsc",
            Self::ProtectionDesc => "ProtectionDesc",
            Self::OpKindAsc => "OpKindAsc",
            Self::ReviewStatusAsc => "ReviewStatusAsc",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "RiskSeverityDesc" => Some(Self::RiskSeverityDesc),
            "ItemIdAsc" => Some(Self::ItemIdAsc),
            "QuestIdAsc" => Some(Self::QuestIdAsc),
            "ProtectionDesc" => Some(Self::ProtectionDesc),
            "OpKindAsc" => Some(Self::OpKindAsc),
            "ReviewStatusAsc" => Some(Self::ReviewStatusAsc),
            _ => None,
        }
    }
}

/// Diff line change classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDiffLineKind {
    /// Field or stage was added.
    Added,
    /// Field or stage was removed.
    Removed,
    /// Field or stage value was modified.
    Modified,
    /// Field or stage remained unchanged.
    Unchanged,
}

impl NarrativeQuestDiffLineKind {
    /// Returns the canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
            Self::Unchanged => "Unchanged",
        }
    }

    /// Parses a strict canonical variant name.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Added" => Some(Self::Added),
            "Removed" => Some(Self::Removed),
            "Modified" => Some(Self::Modified),
            "Unchanged" => Some(Self::Unchanged),
            _ => None,
        }
    }

    /// Returns the inverse diff line kind for rollback previews.
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Added => Self::Removed,
            Self::Removed => Self::Added,
            Self::Modified => Self::Modified,
            Self::Unchanged => Self::Unchanged,
        }
    }
}

/// Snapshot of a single stage inside a narrative quest graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestStageState {
    /// Stable stage identifier.
    pub stage_id: String,
    /// Stage structural kind.
    pub kind: NarrativeQuestDeltaStageKind,
    /// Localization key for stage title.
    pub title_loc_key: String,
    /// Localization key for journal description.
    pub journal_loc_key: String,
    /// Number of objectives attached to this stage.
    pub objective_count: u32,
    /// Target stage IDs reachable from outgoing transitions.
    pub transition_targets: BTreeSet<String>,
    /// Narrative flags required to enter or complete this stage.
    pub required_flags: BTreeSet<String>,
    /// Narrative flags forbidden on this stage.
    pub forbidden_flags: BTreeSet<String>,
    /// Whether this stage is marked as a protected milestone.
    pub protected_milestone: bool,
    /// Arbitrary deterministic tags.
    pub tags: BTreeSet<String>,
}

/// Snapshot of a narrative quest graph record before or after a delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestRecordState {
    /// Unique quest identifier.
    pub quest_id: String,
    /// Localization key for quest title.
    pub title_loc_key: String,
    /// Localization key for quest summary.
    pub summary_loc_key: String,
    /// Protection policy governing mutations.
    pub protection: NarrativeQuestProtectionPolicy,
    /// Entry stage identifier.
    pub entry_stage_id: String,
    /// Explicitly protected stage IDs.
    pub protected_stage_ids: BTreeSet<String>,
    /// Prerequisite quest IDs required before starting this quest.
    pub prerequisite_quest_ids: BTreeSet<String>,
    /// Reward tags associated with this quest.
    pub reward_tags: BTreeSet<String>,
    /// Arbitrary deterministic tags.
    pub tags: BTreeSet<String>,
    /// Deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Deterministic map of stage ID to stage state.
    pub stages: BTreeMap<String, NarrativeQuestStageState>,
}

impl NarrativeQuestRecordState {
    /// Computes the effective set of protected stage IDs.
    ///
    /// Aligns with upstream `QuestGraphRecord`: explicit `protected_stage_ids`
    /// unioned with `entry_stage_id` (when protection is `Locked` or `MainlineCore`)
    /// unioned with any stage where `protected_milestone` is `true`.
    #[must_use]
    pub fn effective_protected_stage_ids(&self) -> BTreeSet<String> {
        let mut set = self.protected_stage_ids.clone();
        if self.protection.is_protected() && !self.entry_stage_id.is_empty() {
            set.insert(self.entry_stage_id.clone());
        }
        for (stage_id, stage) in &self.stages {
            if stage.protected_milestone {
                set.insert(stage_id.clone());
            }
        }
        set
    }
}

/// Approval policy and known-reference context governing preflight validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaApprovalPolicy {
    /// Whether locked/mainline quest mutations are globally permitted.
    pub allow_locked_quest_mutation: bool,
    /// Whether protected stage removals or downgrades are globally permitted.
    pub allow_protected_stage_mutation: bool,
    /// Whether `protected_mainline_quest_ids` policy changes are permitted.
    pub allow_protected_mainline_policy_change: bool,
    /// Whether no-op deltas are allowed without warning.
    pub allow_noop_patch: bool,
    /// Whether `target_revision` must be strictly greater than `base_revision`.
    pub require_strictly_increasing_revision: bool,
    /// Quest IDs protected as mainline quests at baseline.
    pub protected_mainline_quest_ids: BTreeSet<String>,
    /// Known quest IDs valid as prerequisite references.
    pub known_quest_ids: BTreeSet<String>,
    /// Explicitly pre-approved locked quest IDs.
    pub approved_locked_quest_ids: BTreeSet<String>,
    /// Explicitly pre-approved protected stage IDs (`quest_id::stage_id` or `stage_id`).
    pub approved_protected_stage_ids: BTreeSet<String>,
}

impl Default for NarrativeQuestDeltaApprovalPolicy {
    fn default() -> Self {
        Self {
            allow_locked_quest_mutation: false,
            allow_protected_stage_mutation: false,
            allow_protected_mainline_policy_change: false,
            allow_noop_patch: false,
            require_strictly_increasing_revision: true,
            protected_mainline_quest_ids: BTreeSet::new(),
            known_quest_ids: BTreeSet::new(),
            approved_locked_quest_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
        }
    }
}

/// Input descriptor for one delta item inside a narrative quest patch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaItemInput {
    /// Unique item identifier within the batch.
    pub item_id: String,
    /// Category of the delta item.
    pub item_kind: NarrativeQuestDeltaItemKind,
    /// Delta operation kind.
    pub op_kind: NarrativeQuestDeltaOpKind,
    /// Target quest ID (or `"__locale__"` for `DefaultLocale`).
    pub quest_id: String,
    /// Quest record state before the delta (for `QuestRecord`).
    pub before_quest: Option<NarrativeQuestRecordState>,
    /// Quest record state after the delta (for `QuestRecord`).
    pub after_quest: Option<NarrativeQuestRecordState>,
    /// Scalar value before the delta (for policy or locale changes).
    pub before_value: Option<String>,
    /// Scalar value after the delta (for policy or locale changes).
    pub after_value: Option<String>,
    /// Whether an explicit operator override was granted for this item.
    pub override_approved: bool,
    /// Whether this item requires a non-empty approval token.
    pub requires_approval_token: bool,
    /// Optional item-level approval token.
    pub approval_token: Option<String>,
    /// Human-readable reason for the change.
    pub reason: String,
}

/// Input descriptor for a complete narrative quest delta patch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchBatchInput {
    /// Schema version (must equal [`NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique patch identifier.
    pub patch_id: String,
    /// Monotonic sequence number in the delta patch stream.
    pub sequence: u64,
    /// Workspace or project identifier.
    pub workspace_id: String,
    /// Baseline quest set revision.
    pub base_revision: u64,
    /// Target quest set revision after applying the patch.
    pub target_revision: u64,
    /// Optional expected baseline revision for drift detection.
    pub expected_base_revision: Option<u64>,
    /// Baseline default locale tag.
    pub base_default_locale: String,
    /// Target default locale tag.
    pub target_default_locale: String,
    /// Baseline snapshot BLAKE3 hex digest.
    pub base_snapshot_blake3_hex: String,
    /// Optional expected baseline snapshot BLAKE3 hex digest for drift detection.
    pub expected_base_snapshot_blake3_hex: Option<String>,
    /// Target snapshot BLAKE3 hex digest.
    pub target_snapshot_blake3_hex: String,
    /// Optional previous patch snapshot BLAKE3 hex digest for chain continuity.
    pub previous_snapshot_blake3_hex: Option<String>,
    /// Patch author identifier.
    pub author: String,
    /// Patch-level change summary.
    pub reason: String,
    /// Optional batch-level approval token.
    pub approval_token: Option<String>,
    /// Free-form approval notes (canonicalized in sorted order).
    pub approval_notes: Vec<String>,
    /// Policy options governing preflight validation.
    pub approval_policy: NarrativeQuestDeltaApprovalPolicy,
    /// Delta items included in the batch.
    pub items: Vec<NarrativeQuestDeltaItemInput>,
    /// Inner business payload BLAKE3 hex digest (layer 1).
    pub payload_blake3_hex: String,
    /// Outer snapshot content BLAKE3 hex digest (layer 2).
    pub content_blake3_hex: String,
}

/// Risk finding attached to an item or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestRiskFlagView {
    /// Structured risk category.
    pub kind: NarrativeQuestRiskKind,
    /// Severity level.
    pub level: NarrativeQuestPolicyViolationLevel,
    /// Human-readable diagnostic detail.
    pub detail: String,
}

/// One deterministic diff line for forward diff or rollback preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDiffLineView {
    /// Line change classification.
    pub kind: NarrativeQuestDiffLineKind,
    /// Canonical dotted field path.
    pub field_path: String,
    /// Value before the operation (empty if added).
    pub before_value: String,
    /// Value after the operation (empty if removed).
    pub after_value: String,
}

/// Inverse rollback preview for a single delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestRollbackPreviewView {
    /// Inverse operation that restores the baseline state.
    pub inverse_op_kind: NarrativeQuestDeltaOpKind,
    /// Deterministic inverse diff lines.
    pub diff_lines: Vec<NarrativeQuestDiffLineView>,
    /// BLAKE3 digest of the rollback preview.
    pub diff_digest_blake3: String,
}

/// Two-phase decision state for an item or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaDecisionStateView {
    /// Current committed review status.
    pub status: NarrativeQuestReviewStatus,
    /// Current two-phase confirmation phase.
    pub phase: NarrativeQuestReviewPhase,
    /// Pending verdict awaiting confirmation.
    pub pending_verdict: Option<NarrativeQuestReviewVerdict>,
    /// Actor who requested the pending verdict.
    pub pending_actor: Option<String>,
    /// Note attached to the pending verdict.
    pub pending_note: Option<String>,
    /// Active single-use confirmation token.
    pub pending_confirm_token: Option<String>,
    /// Last committed verdict.
    pub committed_verdict: Option<NarrativeQuestReviewVerdict>,
    /// Actor who committed the last verdict.
    pub committed_actor: Option<String>,
    /// Note attached to the last committed verdict.
    pub committed_note: Option<String>,
    /// View revision when the last verdict was committed.
    pub committed_revision: Option<u64>,
}

impl Default for NarrativeQuestDeltaDecisionStateView {
    fn default() -> Self {
        Self {
            status: NarrativeQuestReviewStatus::Pending,
            phase: NarrativeQuestReviewPhase::Idle,
            pending_verdict: None,
            pending_actor: None,
            pending_note: None,
            pending_confirm_token: None,
            committed_verdict: None,
            committed_actor: None,
            committed_note: None,
            committed_revision: None,
        }
    }
}

/// Input payload for creating a review annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaAnnotationInput {
    /// Unique annotation identifier.
    pub annotation_id: String,
    /// Optional target delta item ID (`None` for batch-level note).
    pub target_item_id: Option<String>,
    /// Annotation author identifier.
    pub author: String,
    /// Annotation body text.
    pub body: String,
}

/// Read-only view of a review annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaAnnotationView {
    /// Unique annotation identifier.
    pub annotation_id: String,
    /// Optional target delta item ID.
    pub target_item_id: Option<String>,
    /// Annotation author identifier.
    pub author: String,
    /// Annotation body text.
    pub body: String,
    /// View revision when this annotation was created.
    pub created_revision: u64,
    /// View revision when this annotation was last updated.
    pub updated_revision: u64,
}

/// Grouped aggregation metrics for a category of delta items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaGroupSummaryView {
    /// Group key (e.g. `"kind:QuestRecord"`, `"protection:MainlineCore"`).
    pub group_key: String,
    /// Total items in this group.
    pub total_count: u32,
    /// Blocking items in this group.
    pub blocking_count: u32,
    /// Warning items in this group.
    pub warning_count: u32,
    /// Approved items in this group.
    pub approved_count: u32,
    /// Rejected items in this group.
    pub rejected_count: u32,
    /// Rolled-back items in this group.
    pub rolled_back_count: u32,
    /// Reviewed coverage ratio in basis points (`0..=10_000`).
    pub reviewed_ratio_bps: u16,
}

/// Read-only view of a single delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaItemView {
    /// Unique item identifier.
    pub item_id: String,
    /// Category of the delta item.
    pub item_kind: NarrativeQuestDeltaItemKind,
    /// Operation kind.
    pub op_kind: NarrativeQuestDeltaOpKind,
    /// Target quest ID.
    pub quest_id: String,
    /// Effective protection policy of the quest.
    pub protection: NarrativeQuestProtectionPolicy,
    /// Stage count before the delta.
    pub stage_count_before: u32,
    /// Stage count after the delta.
    pub stage_count_after: u32,
    /// Effective protected stage count before the delta.
    pub protected_stage_count_before: u32,
    /// Effective protected stage count after the delta.
    pub protected_stage_count_after: u32,
    /// Human-readable change reason.
    pub reason: String,
    /// Highest risk violation level on this item.
    pub highest_violation_level: Option<NarrativeQuestPolicyViolationLevel>,
    /// Deterministic sorted list of risk flags.
    pub risk_flags: Vec<NarrativeQuestRiskFlagView>,
    /// Forward diff lines from baseline to target.
    pub forward_diff: Vec<NarrativeQuestDiffLineView>,
    /// Inverse rollback preview.
    pub rollback_preview: NarrativeQuestRollbackPreviewView,
    /// Two-phase decision state.
    pub decision: NarrativeQuestDeltaDecisionStateView,
    /// Canonical BLAKE3 digest of this item.
    pub item_digest_blake3: String,
}

/// Batch-level summary and integrity verification status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaBatchSummaryView {
    /// Unique patch identifier.
    pub patch_id: String,
    /// Sequence number.
    pub sequence: u64,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Baseline revision.
    pub base_revision: u64,
    /// Target revision.
    pub target_revision: u64,
    /// Baseline default locale.
    pub base_default_locale: String,
    /// Target default locale.
    pub target_default_locale: String,
    /// Patch author.
    pub author: String,
    /// Patch reason.
    pub reason: String,
    /// Claimed inner payload BLAKE3 hex digest.
    pub payload_blake3_hex: String,
    /// Claimed outer content BLAKE3 hex digest.
    pub content_blake3_hex: String,
    /// Whether layer-1 payload BLAKE3 verification passed.
    pub payload_digest_valid: bool,
    /// Whether layer-2 content BLAKE3 verification passed.
    pub content_digest_valid: bool,
    /// Canonical BLAKE3 digest of the normalized batch.
    pub batch_digest_blake3: String,
    /// Total number of delta items.
    pub total_item_count: u32,
    /// Number of `QuestRecord` items.
    pub quest_record_count: u32,
    /// Number of `ProtectedMainlinePolicy` items.
    pub policy_change_count: u32,
    /// Number of `DefaultLocale` items.
    pub locale_change_count: u32,
    /// Number of items with at least one `Blocking` risk flag.
    pub blocking_item_count: u32,
    /// Number of items whose highest risk flag is `Warning`.
    pub warning_item_count: u32,
    /// Number of items with no blocking or warning flags.
    pub clean_item_count: u32,
    /// Number of items currently in `Pending` review status.
    pub pending_item_count: u32,
    /// Number of items currently in `Approved` review status.
    pub approved_item_count: u32,
    /// Number of items currently in `Rejected` review status.
    pub rejected_item_count: u32,
    /// Number of items currently in `Deferred` review status.
    pub deferred_item_count: u32,
    /// Number of items currently in `RolledBack` review status.
    pub rolled_back_item_count: u32,
    /// Blocking item ratio in basis points (`0..=10_000`).
    pub blocking_ratio_bps: u16,
    /// Warning item ratio in basis points (`0..=10_000`).
    pub warning_ratio_bps: u16,
    /// Reviewed item ratio in basis points (`0..=10_000`).
    pub reviewed_ratio_bps: u16,
    /// Dual-layer integrity score in basis points (`0`, `5_000`, or `10_000`).
    pub integrity_coverage_bps: u16,
    /// Current batch-level review status.
    pub batch_review_status: NarrativeQuestReviewStatus,
    /// Batch-level two-phase decision state.
    pub batch_decision: NarrativeQuestDeltaDecisionStateView,
    /// Batch-level risk flags (integrity, drift, revision regression, token).
    pub batch_risk_flags: Vec<NarrativeQuestRiskFlagView>,
    /// Grouped aggregation summaries by item kind and protection policy.
    pub group_summaries: Vec<NarrativeQuestDeltaGroupSummaryView>,
    /// Canonical sorted approval notes.
    pub approval_notes: Vec<String>,
}

/// Multi-dimensional filter criteria for delta items.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeQuestDeltaFilter {
    /// Optional filter by item kind.
    pub item_kind: Option<NarrativeQuestDeltaItemKind>,
    /// Optional filter by operation kind.
    pub op_kind: Option<NarrativeQuestDeltaOpKind>,
    /// Optional filter by protection policy.
    pub protection: Option<NarrativeQuestProtectionPolicy>,
    /// Optional filter by review status.
    pub review_status: Option<NarrativeQuestReviewStatus>,
    /// Optional minimum violation severity filter.
    pub min_violation_level: Option<NarrativeQuestPolicyViolationLevel>,
    /// Only include items with blocking risks.
    pub only_blocking: bool,
    /// Only include items with at least one risk flag.
    pub only_with_risks: bool,
    /// Case-insensitive substring search across IDs, quest fields, tags, and risk details.
    pub search_query: String,
}

/// Pagination configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPagination {
    /// Zero-based page index.
    pub page: usize,
    /// Items per page (clamped to `1..=NARRATIVE_QUEST_DELTA_PATCH_MAX_PAGE_SIZE`).
    pub page_size: usize,
}

impl Default for NarrativeQuestDeltaPagination {
    fn default() -> Self {
        Self {
            page: 0,
            page_size: NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_PAGE_SIZE,
        }
    }
}

/// Complete read-only view snapshot produced by [`NarrativeQuestDeltaPatchViewModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchView {
    /// View schema version.
    pub schema_version: u32,
    /// Monotonic view revision incremented on every state-mutating action.
    pub view_revision: u64,
    /// BLAKE3 digest of the view model's mutable state.
    pub state_digest_blake3: String,
    /// BLAKE3 digest covering the full serialized view snapshot.
    pub view_digest_blake3: String,
    /// Batch summary and integrity status.
    pub batch_summary: NarrativeQuestDeltaBatchSummaryView,
    /// Active filter configuration.
    pub filter: NarrativeQuestDeltaFilter,
    /// Active sort order.
    pub sort_order: NarrativeQuestDeltaSortOrder,
    /// Clamped zero-based page index.
    pub page: usize,
    /// Clamped page size.
    pub page_size: usize,
    /// Total number of items matching the active filter.
    pub total_filtered_items: usize,
    /// Total number of pages for the filtered item set.
    pub total_pages: usize,
    /// Currently selected item ID, if any.
    pub selected_item_id: Option<String>,
    /// Visible items on the current page.
    pub items: Vec<NarrativeQuestDeltaItemView>,
    /// Sorted list of review annotations.
    pub annotations: Vec<NarrativeQuestDeltaAnnotationView>,
}

/// User or automation actions dispatched into [`NarrativeQuestDeltaPatchViewModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchAction {
    /// Selects or clears the currently focused item.
    SelectItem {
        /// Target item ID, or `None` to clear selection.
        item_id: Option<String>,
    },
    /// Replaces the active filter and resets page to `0`.
    SetFilter(NarrativeQuestDeltaFilter),
    /// Resets the filter to default and resets page to `0`.
    ResetFilter,
    /// Updates the deterministic item sort order.
    SetSortOrder(NarrativeQuestDeltaSortOrder),
    /// Updates pagination parameters.
    SetPagination(NarrativeQuestDeltaPagination),
    /// Phase 1: requests a single-use confirmation token for an item verdict.
    RequestItemDecision {
        /// Target delta item ID.
        item_id: String,
        /// Verdict to request (`Approve`, `Reject`, `Defer`, `Rollback`).
        verdict: NarrativeQuestReviewVerdict,
        /// Non-empty reviewer actor identifier.
        actor: String,
        /// Review rationale note.
        note: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Phase 2: confirms a pending item decision using the issued token.
    ConfirmItemDecision {
        /// Target delta item ID.
        item_id: String,
        /// Exact confirmation token returned in phase 1.
        confirm_token: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Cancels a pending item decision and invalidates its token.
    CancelItemDecision {
        /// Target delta item ID.
        item_id: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Phase 1: requests a single-use confirmation token for a batch verdict.
    RequestBatchDecision {
        /// Verdict to request (`Approve`, `Reject`, `Defer`, `Rollback`).
        verdict: NarrativeQuestReviewVerdict,
        /// Non-empty reviewer actor identifier.
        actor: String,
        /// Review rationale note.
        note: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Phase 2: confirms a pending batch decision using the issued token.
    ConfirmBatchDecision {
        /// Exact confirmation token returned in phase 1.
        confirm_token: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Cancels a pending batch decision and invalidates its token.
    CancelBatchDecision {
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Creates a new review annotation.
    AddAnnotation {
        /// Annotation input payload.
        input: NarrativeQuestDeltaAnnotationInput,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Updates an existing review annotation body.
    UpdateAnnotation {
        /// Annotation identifier to update.
        annotation_id: String,
        /// Replacement body text (non-empty).
        body: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
    /// Deletes an existing review annotation.
    DeleteAnnotation {
        /// Annotation identifier to delete.
        annotation_id: String,
        /// Expected current `view_revision` for optimistic concurrency.
        expected_view_revision: u64,
    },
}

/// Side-effect intents emitted by [`NarrativeQuestDeltaPatchViewModel::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchIntent {
    /// Emitted when phase 1 issues an item confirmation token.
    ItemDecisionPending {
        /// Target item ID.
        item_id: String,
        /// Requested verdict.
        verdict: NarrativeQuestReviewVerdict,
        /// Issued single-use confirmation token.
        confirm_token: String,
    },
    /// Emitted when phase 2 commits an item verdict.
    ItemDecisionCommitted {
        /// Target item ID.
        item_id: String,
        /// Committed verdict.
        verdict: NarrativeQuestReviewVerdict,
        /// View revision at commit time.
        view_revision: u64,
    },
    /// Emitted when a pending item decision is cancelled.
    ItemDecisionCancelled {
        /// Target item ID.
        item_id: String,
    },
    /// Emitted when phase 1 issues a batch confirmation token.
    BatchDecisionPending {
        /// Target patch ID.
        patch_id: String,
        /// Requested verdict.
        verdict: NarrativeQuestReviewVerdict,
        /// Issued single-use confirmation token.
        confirm_token: String,
    },
    /// Emitted when phase 2 commits a batch verdict.
    BatchDecisionCommitted {
        /// Target patch ID.
        patch_id: String,
        /// Committed verdict.
        verdict: NarrativeQuestReviewVerdict,
        /// View revision at commit time.
        view_revision: u64,
    },
    /// Emitted when a pending batch decision is cancelled.
    BatchDecisionCancelled {
        /// Target patch ID.
        patch_id: String,
    },
    /// Emitted when a review annotation is added, updated, or deleted.
    AnnotationMutated {
        /// Affected annotation ID.
        annotation_id: String,
        /// Action kind (`"Added"`, `"Updated"`, `"Deleted"`).
        operation: String,
    },
}

/// Result returned by a successful action dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchActionOutcome {
    /// Updated view revision.
    pub view_revision: u64,
    /// Emitted intents in deterministic order.
    pub intents: Vec<NarrativeQuestDeltaPatchIntent>,
}

/// Errors returned by [`NarrativeQuestDeltaPatchViewModel::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchError {
    /// Target item ID does not exist in the batch.
    ItemNotFound {
        /// Missing item ID.
        item_id: String,
    },
    /// Optimistic concurrency revision mismatch.
    RevisionConflict {
        /// Revision supplied by the caller.
        expected: u64,
        /// Actual current view revision.
        actual: u64,
    },
    /// Actor identifier was empty or whitespace.
    EmptyActor,
    /// Blocking risk flags prevent approving this item.
    BlockingItemCannotBeApproved {
        /// Blocked item ID.
        item_id: String,
    },
    /// Blocking batch or item risks prevent approving the batch.
    BlockingBatchCannotBeApproved {
        /// Blocked patch ID.
        patch_id: String,
    },
    /// Confirm or cancel was called when no pending decision exists.
    NoPendingDecision {
        /// Target item or patch ID.
        target_id: String,
    },
    /// Confirmation token did not match the active pending token.
    InvalidConfirmToken {
        /// Target item or patch ID.
        target_id: String,
    },
    /// Confirmation token was already consumed or invalidated (replay attempt).
    TokenAlreadyConsumed {
        /// Target item or patch ID.
        target_id: String,
    },
    /// Maximum annotation count limit was reached.
    AnnotationLimitReached {
        /// Configured limit.
        limit: usize,
    },
    /// Annotation ID already exists.
    DuplicateAnnotationId {
        /// Conflicting annotation ID.
        annotation_id: String,
    },
    /// Annotation ID was not found.
    AnnotationNotFound {
        /// Missing annotation ID.
        annotation_id: String,
    },
    /// Required annotation field was empty or whitespace.
    EmptyAnnotationField {
        /// Field name.
        field: &'static str,
    },
}

impl fmt::Display for NarrativeQuestDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ItemNotFound { item_id } => write!(f, "delta item not found: {item_id}"),
            Self::RevisionConflict { expected, actual } => {
                write!(
                    f,
                    "view revision conflict: expected {expected}, actual {actual}"
                )
            }
            Self::EmptyActor => write!(f, "reviewer actor must not be empty"),
            Self::BlockingItemCannotBeApproved { item_id } => {
                write!(f, "blocking item cannot be approved: {item_id}")
            }
            Self::BlockingBatchCannotBeApproved { patch_id } => {
                write!(f, "blocking batch cannot be approved: {patch_id}")
            }
            Self::NoPendingDecision { target_id } => {
                write!(f, "no pending decision for target: {target_id}")
            }
            Self::InvalidConfirmToken { target_id } => {
                write!(f, "invalid confirmation token for target: {target_id}")
            }
            Self::TokenAlreadyConsumed { target_id } => {
                write!(
                    f,
                    "confirmation token already consumed for target: {target_id}"
                )
            }
            Self::AnnotationLimitReached { limit } => {
                write!(f, "annotation limit reached ({limit})")
            }
            Self::DuplicateAnnotationId { annotation_id } => {
                write!(f, "duplicate annotation id: {annotation_id}")
            }
            Self::AnnotationNotFound { annotation_id } => {
                write!(f, "annotation not found: {annotation_id}")
            }
            Self::EmptyAnnotationField { field } => {
                write!(f, "annotation field must not be empty: {field}")
            }
        }
    }
}

impl std::error::Error for NarrativeQuestDeltaPatchError {}

/// Errors returned by strict JSON / RON parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchCodecError {
    /// Syntax error at byte offset.
    Syntax {
        /// Byte offset where parsing failed.
        offset: usize,
        /// Human-readable reason.
        message: String,
    },
    /// Unexpected end of input.
    UnexpectedEof,
    /// Unknown field encountered in strict mode.
    UnknownField {
        /// Unknown field name.
        field: String,
    },
    /// Duplicate field encountered in strict mode.
    DuplicateField {
        /// Duplicate field name.
        field: String,
    },
    /// Required field missing in strict mode.
    MissingField {
        /// Missing field name.
        field: &'static str,
    },
    /// Floating-point literal encountered (strictly forbidden).
    FloatingPointForbidden {
        /// Byte offset of floating-point literal.
        offset: usize,
    },
    /// Unknown enum variant string.
    InvalidEnumVariant {
        /// Enum type label.
        enum_name: &'static str,
        /// Invalid variant value.
        value: String,
    },
    /// Unsupported schema version.
    UnsupportedSchemaVersion {
        /// Expected schema version.
        expected: u32,
        /// Actual schema version encountered.
        actual: u32,
    },
    /// Computed view digest does not match embedded `view_digest_blake3`.
    ViewDigestMismatch {
        /// Embedded digest in payload.
        claimed: String,
        /// Recomputed digest.
        computed: String,
    },
}

impl fmt::Display for NarrativeQuestDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => write!(f, "syntax error at {offset}: {message}"),
            Self::UnexpectedEof => write!(f, "unexpected end of input"),
            Self::UnknownField { field } => write!(f, "unknown field: {field}"),
            Self::DuplicateField { field } => write!(f, "duplicate field: {field}"),
            Self::MissingField { field } => write!(f, "missing required field: {field}"),
            Self::FloatingPointForbidden { offset } => {
                write!(f, "floating-point number forbidden at offset {offset}")
            }
            Self::InvalidEnumVariant { enum_name, value } => {
                write!(f, "invalid {enum_name} variant: {value}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported schema version: expected {expected}, got {actual}"
                )
            }
            Self::ViewDigestMismatch { claimed, computed } => {
                write!(
                    f,
                    "view digest mismatch: claimed {claimed}, computed {computed}"
                )
            }
        }
    }
}

impl std::error::Error for NarrativeQuestDeltaPatchCodecError {}

/// Validates that a string is a canonical 64-character lowercase hex BLAKE3 digest.
#[must_use]
pub fn is_valid_narrative_quest_digest_hex(value: &str) -> bool {
    value.len() == NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ratio_bps(numerator: u32, denominator: u32) -> u16 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u64::from(numerator) * u64::from(NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE))
        / u64::from(denominator);
    u16::try_from(scaled.min(u64::from(NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE)))
        .unwrap_or(NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE)
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    let len = u64::try_from(s.len()).unwrap_or(u64::MAX);
    h.write_bytes(&len.to_le_bytes());
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.write_bytes(&[1]);
            hash_str(h, v);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_bool(h: &mut Blake3Hasher, v: bool) {
    h.write_bytes(&[u8::from(v)]);
}

fn hash_u32(h: &mut Blake3Hasher, v: u32) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_u64(h: &mut Blake3Hasher, v: u64) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_str_set(h: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_u64(h, u64::try_from(set.len()).unwrap_or(u64::MAX));
    for item in set {
        hash_str(h, item);
    }
}

fn hash_str_map(h: &mut Blake3Hasher, map: &BTreeMap<String, String>) {
    hash_u64(h, u64::try_from(map.len()).unwrap_or(u64::MAX));
    for (k, v) in map {
        hash_str(h, k);
        hash_str(h, v);
    }
}

fn hash_stage_state(h: &mut Blake3Hasher, stage: &NarrativeQuestStageState) {
    hash_str(h, &stage.stage_id);
    hash_str(h, stage.kind.as_str());
    hash_str(h, &stage.title_loc_key);
    hash_str(h, &stage.journal_loc_key);
    hash_u32(h, stage.objective_count);
    hash_str_set(h, &stage.transition_targets);
    hash_str_set(h, &stage.required_flags);
    hash_str_set(h, &stage.forbidden_flags);
    hash_bool(h, stage.protected_milestone);
    hash_str_set(h, &stage.tags);
}

fn hash_quest_state(h: &mut Blake3Hasher, q: &NarrativeQuestRecordState) {
    hash_str(h, &q.quest_id);
    hash_str(h, &q.title_loc_key);
    hash_str(h, &q.summary_loc_key);
    hash_str(h, q.protection.as_str());
    hash_str(h, &q.entry_stage_id);
    hash_str_set(h, &q.protected_stage_ids);
    hash_str_set(h, &q.prerequisite_quest_ids);
    hash_str_set(h, &q.reward_tags);
    hash_str_set(h, &q.tags);
    hash_str_map(h, &q.metadata);
    hash_u64(h, u64::try_from(q.stages.len()).unwrap_or(u64::MAX));
    for (stage_id, stage) in &q.stages {
        hash_str(h, stage_id);
        hash_stage_state(h, stage);
    }
}

fn hash_opt_quest(h: &mut Blake3Hasher, q: Option<&NarrativeQuestRecordState>) {
    match q {
        Some(v) => {
            h.write_bytes(&[1]);
            hash_quest_state(h, v);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_item_input(h: &mut Blake3Hasher, item: &NarrativeQuestDeltaItemInput) {
    hash_str(h, &item.item_id);
    hash_str(h, item.item_kind.as_str());
    hash_str(h, item.op_kind.as_str());
    hash_str(h, &item.quest_id);
    hash_opt_quest(h, item.before_quest.as_ref());
    hash_opt_quest(h, item.after_quest.as_ref());
    hash_opt_str(h, item.before_value.as_deref());
    hash_opt_str(h, item.after_value.as_deref());
    hash_bool(h, item.override_approved);
    hash_bool(h, item.requires_approval_token);
    hash_opt_str(h, item.approval_token.as_deref());
    hash_str(h, &item.reason);
}

/// Computes the canonical layer-1 inner business payload BLAKE3 hex digest.
///
/// Permutation-invariant with respect to `items` and `approval_notes` order.
#[must_use]
pub fn compute_narrative_quest_delta_payload_blake3_hex(
    batch: &NarrativeQuestDeltaPatchBatchInput,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
    hash_u32(&mut h, batch.schema_version);
    hash_str(&mut h, &batch.workspace_id);
    hash_u64(&mut h, batch.base_revision);
    hash_u64(&mut h, batch.target_revision);
    hash_str(&mut h, &batch.base_default_locale);
    hash_str(&mut h, &batch.target_default_locale);
    hash_str(&mut h, &batch.base_snapshot_blake3_hex);
    hash_str(&mut h, &batch.target_snapshot_blake3_hex);

    let mut sorted_items: Vec<&NarrativeQuestDeltaItemInput> = batch.items.iter().collect();
    sorted_items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    hash_u64(
        &mut h,
        u64::try_from(sorted_items.len()).unwrap_or(u64::MAX),
    );
    for item in sorted_items {
        hash_item_input(&mut h, item);
    }

    let mut sorted_notes: Vec<&str> = batch.approval_notes.iter().map(String::as_str).collect();
    sorted_notes.sort_unstable();
    hash_u64(
        &mut h,
        u64::try_from(sorted_notes.len()).unwrap_or(u64::MAX),
    );
    for note in sorted_notes {
        hash_str(&mut h, note);
    }

    hash_to_hex(&h.finalize())
}

/// Computes the canonical layer-2 outer snapshot content BLAKE3 hex digest.
#[must_use]
pub fn compute_narrative_quest_delta_content_blake3_hex(
    batch: &NarrativeQuestDeltaPatchBatchInput,
    payload_blake3_hex: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_CONTENT_DIGEST_DOMAIN);
    hash_u32(&mut h, batch.schema_version);
    hash_str(&mut h, &batch.patch_id);
    hash_u64(&mut h, batch.sequence);
    hash_str(&mut h, &batch.workspace_id);
    hash_opt_str(&mut h, batch.previous_snapshot_blake3_hex.as_deref());
    hash_str(&mut h, &batch.author);
    hash_str(&mut h, &batch.reason);
    hash_opt_str(&mut h, batch.approval_token.as_deref());
    hash_str(&mut h, payload_blake3_hex);
    hash_to_hex(&h.finalize())
}

/// Computes a deterministic single-item two-phase confirmation token.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_narrative_quest_delta_decision_token(
    patch_id: &str,
    item_id: &str,
    item_digest_blake3: &str,
    verdict: NarrativeQuestReviewVerdict,
    actor: &str,
    note: &str,
    view_revision: u64,
    token_nonce: u64,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_TOKEN_DOMAIN);
    hash_str(&mut h, patch_id);
    hash_str(&mut h, item_id);
    hash_str(&mut h, item_digest_blake3);
    hash_str(&mut h, verdict.as_str());
    hash_str(&mut h, actor);
    hash_str(&mut h, note);
    hash_u64(&mut h, view_revision);
    hash_u64(&mut h, token_nonce);
    hash_to_hex(&h.finalize())
}

/// Computes a deterministic batch-level two-phase confirmation token.
#[must_use]
pub fn compute_narrative_quest_delta_batch_token(
    patch_id: &str,
    batch_digest_blake3: &str,
    verdict: NarrativeQuestReviewVerdict,
    actor: &str,
    note: &str,
    view_revision: u64,
    token_nonce: u64,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_BATCH_TOKEN_DOMAIN);
    hash_str(&mut h, patch_id);
    hash_str(&mut h, batch_digest_blake3);
    hash_str(&mut h, verdict.as_str());
    hash_str(&mut h, actor);
    hash_str(&mut h, note);
    hash_u64(&mut h, view_revision);
    hash_u64(&mut h, token_nonce);
    hash_to_hex(&h.finalize())
}

fn compute_diff_digest(
    inverse_op: NarrativeQuestDeltaOpKind,
    lines: &[NarrativeQuestDiffLineView],
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut h, inverse_op.as_str());
    hash_u64(&mut h, u64::try_from(lines.len()).unwrap_or(u64::MAX));
    for line in lines {
        hash_str(&mut h, line.kind.as_str());
        hash_str(&mut h, &line.field_path);
        hash_str(&mut h, &line.before_value);
        hash_str(&mut h, &line.after_value);
    }
    hash_to_hex(&h.finalize())
}

fn compute_item_digest(
    item: &NarrativeQuestDeltaItemInput,
    risk_flags: &[NarrativeQuestRiskFlagView],
    forward_diff: &[NarrativeQuestDiffLineView],
    rollback_digest: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_ITEM_DIGEST_DOMAIN);
    hash_item_input(&mut h, item);
    hash_u64(&mut h, u64::try_from(risk_flags.len()).unwrap_or(u64::MAX));
    for flag in risk_flags {
        hash_str(&mut h, flag.kind.as_str());
        hash_str(&mut h, flag.level.as_str());
        hash_str(&mut h, &flag.detail);
    }
    hash_u64(
        &mut h,
        u64::try_from(forward_diff.len()).unwrap_or(u64::MAX),
    );
    for line in forward_diff {
        hash_str(&mut h, line.kind.as_str());
        hash_str(&mut h, &line.field_path);
        hash_str(&mut h, &line.before_value);
        hash_str(&mut h, &line.after_value);
    }
    hash_str(&mut h, rollback_digest);
    hash_to_hex(&h.finalize())
}

fn join_set(set: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out
}

fn format_stage_summary(stage: &NarrativeQuestStageState) -> String {
    format!(
        "kind={},title={},objectives={},transitions=[{}],protected={}",
        stage.kind.as_str(),
        stage.title_loc_key,
        stage.objective_count,
        join_set(&stage.transition_targets),
        stage.protected_milestone
    )
}

fn push_field_diff(
    lines: &mut Vec<NarrativeQuestDiffLineView>,
    field_path: &str,
    before: Option<String>,
    after: Option<String>,
) {
    match (before, after) {
        (None, Some(a)) => lines.push(NarrativeQuestDiffLineView {
            kind: NarrativeQuestDiffLineKind::Added,
            field_path: field_path.to_owned(),
            before_value: String::new(),
            after_value: a,
        }),
        (Some(b), None) => lines.push(NarrativeQuestDiffLineView {
            kind: NarrativeQuestDiffLineKind::Removed,
            field_path: field_path.to_owned(),
            before_value: b,
            after_value: String::new(),
        }),
        (Some(b), Some(a)) if b != a => lines.push(NarrativeQuestDiffLineView {
            kind: NarrativeQuestDiffLineKind::Modified,
            field_path: field_path.to_owned(),
            before_value: b,
            after_value: a,
        }),
        _ => {}
    }
}

fn build_forward_diff(item: &NarrativeQuestDeltaItemInput) -> Vec<NarrativeQuestDiffLineView> {
    let mut lines = Vec::new();
    match item.item_kind {
        NarrativeQuestDeltaItemKind::QuestRecord => {
            let b = item.before_quest.as_ref();
            let a = item.after_quest.as_ref();
            push_field_diff(
                &mut lines,
                "quest.title_loc_key",
                b.map(|q| q.title_loc_key.clone()),
                a.map(|q| q.title_loc_key.clone()),
            );
            push_field_diff(
                &mut lines,
                "quest.summary_loc_key",
                b.map(|q| q.summary_loc_key.clone()),
                a.map(|q| q.summary_loc_key.clone()),
            );
            push_field_diff(
                &mut lines,
                "quest.protection",
                b.map(|q| q.protection.as_str().to_owned()),
                a.map(|q| q.protection.as_str().to_owned()),
            );
            push_field_diff(
                &mut lines,
                "quest.entry_stage_id",
                b.map(|q| q.entry_stage_id.clone()),
                a.map(|q| q.entry_stage_id.clone()),
            );
            push_field_diff(
                &mut lines,
                "quest.protected_stage_ids",
                b.map(|q| join_set(&q.protected_stage_ids)),
                a.map(|q| join_set(&q.protected_stage_ids)),
            );
            push_field_diff(
                &mut lines,
                "quest.prerequisite_quest_ids",
                b.map(|q| join_set(&q.prerequisite_quest_ids)),
                a.map(|q| join_set(&q.prerequisite_quest_ids)),
            );
            push_field_diff(
                &mut lines,
                "quest.reward_tags",
                b.map(|q| join_set(&q.reward_tags)),
                a.map(|q| join_set(&q.reward_tags)),
            );
            push_field_diff(
                &mut lines,
                "quest.tags",
                b.map(|q| join_set(&q.tags)),
                a.map(|q| join_set(&q.tags)),
            );

            let mut all_stage_ids = BTreeSet::new();
            if let Some(bq) = b {
                all_stage_ids.extend(bq.stages.keys().cloned());
            }
            if let Some(aq) = a {
                all_stage_ids.extend(aq.stages.keys().cloned());
            }
            for stage_id in all_stage_ids {
                let bs = b.and_then(|q| q.stages.get(&stage_id));
                let as_ = a.and_then(|q| q.stages.get(&stage_id));
                let path = format!("quest.stages.{stage_id}");
                push_field_diff(
                    &mut lines,
                    &path,
                    bs.map(format_stage_summary),
                    as_.map(format_stage_summary),
                );
            }
        }
        NarrativeQuestDeltaItemKind::ProtectedMainlinePolicy => {
            push_field_diff(
                &mut lines,
                "policy.protected_mainline_quest_id",
                item.before_value.clone(),
                item.after_value.clone(),
            );
        }
        NarrativeQuestDeltaItemKind::DefaultLocale => {
            push_field_diff(
                &mut lines,
                "snapshot.default_locale",
                item.before_value.clone(),
                item.after_value.clone(),
            );
        }
    }
    lines
}

fn build_rollback_preview(
    op_kind: NarrativeQuestDeltaOpKind,
    forward_diff: &[NarrativeQuestDiffLineView],
) -> NarrativeQuestRollbackPreviewView {
    let inverse_op_kind = op_kind.inverse();
    let diff_lines: Vec<NarrativeQuestDiffLineView> = forward_diff
        .iter()
        .map(|line| NarrativeQuestDiffLineView {
            kind: line.kind.inverse(),
            field_path: line.field_path.clone(),
            before_value: line.after_value.clone(),
            after_value: line.before_value.clone(),
        })
        .collect();
    let diff_digest_blake3 = compute_diff_digest(inverse_op_kind, &diff_lines);
    NarrativeQuestRollbackPreviewView {
        inverse_op_kind,
        diff_lines,
        diff_digest_blake3,
    }
}

fn evaluate_stage_topology(
    quest: &NarrativeQuestRecordState,
    risks: &mut Vec<NarrativeQuestRiskFlagView>,
) {
    if !quest.stages.contains_key(&quest.entry_stage_id) {
        risks.push(NarrativeQuestRiskFlagView {
            kind: NarrativeQuestRiskKind::MissingEntryStage,
            level: NarrativeQuestPolicyViolationLevel::Blocking,
            detail: format!(
                "quest {} entry stage '{}' missing from stages",
                quest.quest_id, quest.entry_stage_id
            ),
        });
    } else {
        let mut visited = BTreeSet::new();
        let mut stack = vec![quest.entry_stage_id.clone()];
        while let Some(curr) = stack.pop() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            if let Some(stage) = quest.stages.get(&curr) {
                for target in &stage.transition_targets {
                    if quest.stages.contains_key(target) && !visited.contains(target) {
                        stack.push(target.clone());
                    }
                }
            }
        }
        for stage_id in quest.stages.keys() {
            if !visited.contains(stage_id) {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::UnreachableStageDetected,
                    level: NarrativeQuestPolicyViolationLevel::Warning,
                    detail: format!(
                        "stage '{}' is unreachable from entry '{}'",
                        stage_id, quest.entry_stage_id
                    ),
                });
            }
        }
    }

    for (stage_id, stage) in &quest.stages {
        for target in &stage.transition_targets {
            if !quest.stages.contains_key(target) {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::DanglingStageTransitionTarget,
                    level: NarrativeQuestPolicyViolationLevel::Blocking,
                    detail: format!(
                        "stage '{stage_id}' transition targets unknown stage '{target}'"
                    ),
                });
            }
        }
        for flag in &stage.required_flags {
            if stage.forbidden_flags.contains(flag) {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::ContradictoryFlagGuard,
                    level: NarrativeQuestPolicyViolationLevel::Blocking,
                    detail: format!("stage '{stage_id}' both requires and forbids flag '{flag}'"),
                });
            }
        }
    }
}

fn evaluate_item_risks(
    item: &NarrativeQuestDeltaItemInput,
    policy: &NarrativeQuestDeltaApprovalPolicy,
    batch_approval_token: Option<&str>,
    forward_diff: &[NarrativeQuestDiffLineView],
) -> Vec<NarrativeQuestRiskFlagView> {
    let mut risks = Vec::new();

    if item.requires_approval_token {
        let has_item_tok = item
            .approval_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        let has_batch_tok = batch_approval_token.is_some_and(|t| !t.trim().is_empty());
        if !has_item_tok && !has_batch_tok {
            risks.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::MissingApprovalToken,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "item '{}' requires a non-empty approval token",
                    item.item_id
                ),
            });
        }
    }

    if item.op_kind == NarrativeQuestDeltaOpKind::Update
        && forward_diff.is_empty()
        && !policy.allow_noop_patch
    {
        risks.push(NarrativeQuestRiskFlagView {
            kind: NarrativeQuestRiskKind::NoopDelta,
            level: NarrativeQuestPolicyViolationLevel::Warning,
            detail: format!(
                "item '{}' update produces no effective change",
                item.item_id
            ),
        });
    }

    match item.item_kind {
        NarrativeQuestDeltaItemKind::QuestRecord => {
            let before = item.before_quest.as_ref();
            let after = item.after_quest.as_ref();
            let before_protected = before.is_some_and(|q| {
                q.protection.is_protected()
                    || policy.protected_mainline_quest_ids.contains(&q.quest_id)
            });
            let quest_approved = item.override_approved
                || policy.allow_locked_quest_mutation
                || policy.approved_locked_quest_ids.contains(&item.quest_id);

            if before_protected && !quest_approved {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::UnauthorizedLockedQuestMutation,
                    level: NarrativeQuestPolicyViolationLevel::Blocking,
                    detail: format!(
                        "protected quest '{}' mutated without authorization",
                        item.quest_id
                    ),
                });
            } else if before_protected {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::MainlineQuestModified,
                    level: NarrativeQuestPolicyViolationLevel::Warning,
                    detail: format!(
                        "protected quest '{}' modified with explicit approval",
                        item.quest_id
                    ),
                });
            }

            if let (Some(bq), Some(aq)) = (before, after) {
                if aq.protection.rank() < bq.protection.rank() && !quest_approved {
                    risks.push(NarrativeQuestRiskFlagView {
                        kind: NarrativeQuestRiskKind::UnauthorizedProtectionDowngrade,
                        level: NarrativeQuestPolicyViolationLevel::Blocking,
                        detail: format!(
                            "quest '{}' protection downgraded from {} to {}",
                            bq.quest_id,
                            bq.protection.as_str(),
                            aq.protection.as_str()
                        ),
                    });
                }

                let before_prot_stages = bq.effective_protected_stage_ids();
                let after_prot_stages = aq.effective_protected_stage_ids();
                for stage_id in &before_prot_stages {
                    let removed_or_downgraded =
                        !aq.stages.contains_key(stage_id) || !after_prot_stages.contains(stage_id);
                    if removed_or_downgraded {
                        let qualified = format!("{}::{stage_id}", bq.quest_id);
                        let stage_ok = item.override_approved
                            || policy.allow_protected_stage_mutation
                            || policy.approved_protected_stage_ids.contains(stage_id)
                            || policy.approved_protected_stage_ids.contains(&qualified);
                        if !stage_ok {
                            risks.push(NarrativeQuestRiskFlagView {
                                kind: NarrativeQuestRiskKind::UnauthorizedProtectedStageMutation,
                                level: NarrativeQuestPolicyViolationLevel::Blocking,
                                detail: format!(
                                    "protected stage '{stage_id}' in quest '{}' removed or downgraded",
                                    bq.quest_id
                                ),
                            });
                        }
                    }
                }
            }

            if let Some(aq) = after {
                for prereq in &aq.prerequisite_quest_ids {
                    if !policy.known_quest_ids.is_empty()
                        && !policy.known_quest_ids.contains(prereq)
                        && prereq != &aq.quest_id
                    {
                        risks.push(NarrativeQuestRiskFlagView {
                            kind: NarrativeQuestRiskKind::DanglingPrerequisiteQuestRef,
                            level: NarrativeQuestPolicyViolationLevel::Blocking,
                            detail: format!(
                                "quest '{}' references unknown prerequisite '{}'",
                                aq.quest_id, prereq
                            ),
                        });
                    }
                }
                evaluate_stage_topology(aq, &mut risks);
                let terminal_touched = aq.stages.iter().any(|(sid, st)| {
                    st.kind.is_terminal()
                        && before
                            .and_then(|bq| bq.stages.get(sid))
                            .is_none_or(|prev| prev != st)
                });
                if terminal_touched {
                    risks.push(NarrativeQuestRiskFlagView {
                        kind: NarrativeQuestRiskKind::TerminalStageAddedOrModified,
                        level: NarrativeQuestPolicyViolationLevel::Info,
                        detail: format!(
                            "quest '{}' adds or modifies a terminal stage",
                            aq.quest_id
                        ),
                    });
                }
            }
        }
        NarrativeQuestDeltaItemKind::ProtectedMainlinePolicy => {
            if !policy.allow_protected_mainline_policy_change && !item.override_approved {
                risks.push(NarrativeQuestRiskFlagView {
                    kind: NarrativeQuestRiskKind::UnauthorizedMainlinePolicyChange,
                    level: NarrativeQuestPolicyViolationLevel::Blocking,
                    detail: format!(
                        "protected mainline policy change on '{}' requires explicit authorization",
                        item.quest_id
                    ),
                });
            }
        }
        NarrativeQuestDeltaItemKind::DefaultLocale => {}
    }

    risks.sort_by(|a, b| {
        b.level
            .rank()
            .cmp(&a.level.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    risks
}

#[derive(Debug, Clone)]
struct StoredItemRecord {
    item_id: String,
    item_kind: NarrativeQuestDeltaItemKind,
    op_kind: NarrativeQuestDeltaOpKind,
    quest_id: String,
    protection: NarrativeQuestProtectionPolicy,
    stage_count_before: u32,
    stage_count_after: u32,
    protected_stage_count_before: u32,
    protected_stage_count_after: u32,
    reason: String,
    highest_violation_level: Option<NarrativeQuestPolicyViolationLevel>,
    risk_flags: Vec<NarrativeQuestRiskFlagView>,
    forward_diff: Vec<NarrativeQuestDiffLineView>,
    rollback_preview: NarrativeQuestRollbackPreviewView,
    decision: NarrativeQuestDeltaDecisionStateView,
    item_digest_blake3: String,
    searchable_blob_lower: String,
}

impl StoredItemRecord {
    fn to_view(&self) -> NarrativeQuestDeltaItemView {
        NarrativeQuestDeltaItemView {
            item_id: self.item_id.clone(),
            item_kind: self.item_kind,
            op_kind: self.op_kind,
            quest_id: self.quest_id.clone(),
            protection: self.protection,
            stage_count_before: self.stage_count_before,
            stage_count_after: self.stage_count_after,
            protected_stage_count_before: self.protected_stage_count_before,
            protected_stage_count_after: self.protected_stage_count_after,
            reason: self.reason.clone(),
            highest_violation_level: self.highest_violation_level,
            risk_flags: self.risk_flags.clone(),
            forward_diff: self.forward_diff.clone(),
            rollback_preview: self.rollback_preview.clone(),
            decision: self.decision.clone(),
            item_digest_blake3: self.item_digest_blake3.clone(),
        }
    }

    fn is_blocking(&self) -> bool {
        self.highest_violation_level == Some(NarrativeQuestPolicyViolationLevel::Blocking)
    }
}

/// Stateful deterministic UI view model for reviewing narrative quest delta patches.
#[derive(Debug, Clone)]
pub struct NarrativeQuestDeltaPatchViewModel {
    patch_id: String,
    sequence: u64,
    workspace_id: String,
    base_revision: u64,
    target_revision: u64,
    base_default_locale: String,
    target_default_locale: String,
    author: String,
    reason: String,
    payload_blake3_hex: String,
    content_blake3_hex: String,
    payload_digest_valid: bool,
    content_digest_valid: bool,
    batch_digest_blake3: String,
    batch_risk_flags: Vec<NarrativeQuestRiskFlagView>,
    approval_notes: Vec<String>,
    items: BTreeMap<String, StoredItemRecord>,
    batch_decision: NarrativeQuestDeltaDecisionStateView,
    annotations: BTreeMap<String, NarrativeQuestDeltaAnnotationView>,
    used_confirm_tokens: BTreeSet<String>,
    filter: NarrativeQuestDeltaFilter,
    sort_order: NarrativeQuestDeltaSortOrder,
    pagination: NarrativeQuestDeltaPagination,
    selected_item_id: Option<String>,
    view_revision: u64,
    token_nonce: u64,
}

impl NarrativeQuestDeltaPatchViewModel {
    /// Constructs a deterministic view model from a patch batch input.
    #[must_use]
    pub fn from_batch(batch: &NarrativeQuestDeltaPatchBatchInput) -> Self {
        let computed_payload = compute_narrative_quest_delta_payload_blake3_hex(batch);
        let computed_content =
            compute_narrative_quest_delta_content_blake3_hex(batch, &computed_payload);

        let payload_format_ok = is_valid_narrative_quest_digest_hex(&batch.payload_blake3_hex);
        let content_format_ok = is_valid_narrative_quest_digest_hex(&batch.content_blake3_hex);
        let payload_digest_valid =
            payload_format_ok && batch.payload_blake3_hex == computed_payload;
        let content_digest_valid = content_format_ok
            && payload_digest_valid
            && batch.content_blake3_hex == computed_content;

        let mut batch_risk_flags = Vec::new();
        if !payload_format_ok {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::InvalidDigestFormat,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: "payload_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
            });
        } else if !payload_digest_valid {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::PayloadDigestMismatch,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "payload digest mismatch: claimed {}, computed {}",
                    batch.payload_blake3_hex, computed_payload
                ),
            });
        }

        if !content_format_ok {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::InvalidDigestFormat,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: "content_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
            });
        } else if !content_digest_valid {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::ContentDigestMismatch,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "content digest mismatch: claimed {}, computed {}",
                    batch.content_blake3_hex, computed_content
                ),
            });
        }

        if !is_valid_narrative_quest_digest_hex(&batch.base_snapshot_blake3_hex)
            || !is_valid_narrative_quest_digest_hex(&batch.target_snapshot_blake3_hex)
        {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::InvalidDigestFormat,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: "base or target snapshot BLAKE3 digest has invalid hex format".to_owned(),
            });
        }

        if let Some(expected_base_rev) = batch.expected_base_revision
            && expected_base_rev != batch.base_revision
        {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::BaselineDrift,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "expected base revision {expected_base_rev}, got {}",
                    batch.base_revision
                ),
            });
        }

        if let Some(expected_base_hash) = batch.expected_base_snapshot_blake3_hex.as_deref()
            && expected_base_hash != batch.base_snapshot_blake3_hex
        {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::BaselineDrift,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "expected base snapshot digest {expected_base_hash}, got {}",
                    batch.base_snapshot_blake3_hex
                ),
            });
        }

        if batch.approval_policy.require_strictly_increasing_revision
            && batch.target_revision <= batch.base_revision
        {
            batch_risk_flags.push(NarrativeQuestRiskFlagView {
                kind: NarrativeQuestRiskKind::RevisionRegression,
                level: NarrativeQuestPolicyViolationLevel::Blocking,
                detail: format!(
                    "target revision {} must exceed base revision {}",
                    batch.target_revision, batch.base_revision
                ),
            });
        }

        batch_risk_flags.sort_by(|a, b| {
            b.level
                .rank()
                .cmp(&a.level.rank())
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });

        let mut items = BTreeMap::new();
        for item in &batch.items {
            let forward_diff = build_forward_diff(item);
            let rollback_preview = build_rollback_preview(item.op_kind, &forward_diff);
            let risk_flags = evaluate_item_risks(
                item,
                &batch.approval_policy,
                batch.approval_token.as_deref(),
                &forward_diff,
            );
            let highest_violation_level =
                risk_flags.iter().map(|r| r.level).max_by_key(|l| l.rank());
            let item_digest_blake3 = compute_item_digest(
                item,
                &risk_flags,
                &forward_diff,
                &rollback_preview.diff_digest_blake3,
            );

            let protection = item
                .after_quest
                .as_ref()
                .or(item.before_quest.as_ref())
                .map_or(NarrativeQuestProtectionPolicy::Standard, |q| q.protection);
            let stage_count_before = item
                .before_quest
                .as_ref()
                .map_or(0, |q| u32::try_from(q.stages.len()).unwrap_or(u32::MAX));
            let stage_count_after = item
                .after_quest
                .as_ref()
                .map_or(0, |q| u32::try_from(q.stages.len()).unwrap_or(u32::MAX));
            let protected_stage_count_before = item.before_quest.as_ref().map_or(0, |q| {
                u32::try_from(q.effective_protected_stage_ids().len()).unwrap_or(u32::MAX)
            });
            let protected_stage_count_after = item.after_quest.as_ref().map_or(0, |q| {
                u32::try_from(q.effective_protected_stage_ids().len()).unwrap_or(u32::MAX)
            });

            let mut blob = String::new();
            blob.push_str(&item.item_id);
            blob.push(' ');
            blob.push_str(&item.quest_id);
            blob.push(' ');
            blob.push_str(&item.reason);
            blob.push(' ');
            blob.push_str(protection.as_str());
            if let Some(bq) = &item.before_quest {
                blob.push(' ');
                blob.push_str(&bq.title_loc_key);
                for tag in &bq.tags {
                    blob.push(' ');
                    blob.push_str(tag);
                }
            }
            if let Some(aq) = &item.after_quest {
                blob.push(' ');
                blob.push_str(&aq.title_loc_key);
                for tag in &aq.tags {
                    blob.push(' ');
                    blob.push_str(tag);
                }
            }
            for rf in &risk_flags {
                blob.push(' ');
                blob.push_str(&rf.detail);
            }

            items.insert(
                item.item_id.clone(),
                StoredItemRecord {
                    item_id: item.item_id.clone(),
                    item_kind: item.item_kind,
                    op_kind: item.op_kind,
                    quest_id: item.quest_id.clone(),
                    protection,
                    stage_count_before,
                    stage_count_after,
                    protected_stage_count_before,
                    protected_stage_count_after,
                    reason: item.reason.clone(),
                    highest_violation_level,
                    risk_flags,
                    forward_diff,
                    rollback_preview,
                    decision: NarrativeQuestDeltaDecisionStateView::default(),
                    item_digest_blake3,
                    searchable_blob_lower: blob.to_ascii_lowercase(),
                },
            );
        }

        let mut approval_notes = batch.approval_notes.clone();
        approval_notes.sort();

        let mut bh = Blake3Hasher::new();
        hash_str(&mut bh, NARRATIVE_QUEST_DELTA_PATCH_BATCH_DIGEST_DOMAIN);
        hash_str(&mut bh, &batch.patch_id);
        hash_u64(&mut bh, batch.sequence);
        hash_str(&mut bh, &batch.workspace_id);
        hash_str(&mut bh, &computed_payload);
        hash_str(&mut bh, &computed_content);
        hash_u64(&mut bh, u64::try_from(items.len()).unwrap_or(u64::MAX));
        for rec in items.values() {
            hash_str(&mut bh, &rec.item_digest_blake3);
        }
        let batch_digest_blake3 = hash_to_hex(&bh.finalize());

        Self {
            patch_id: batch.patch_id.clone(),
            sequence: batch.sequence,
            workspace_id: batch.workspace_id.clone(),
            base_revision: batch.base_revision,
            target_revision: batch.target_revision,
            base_default_locale: batch.base_default_locale.clone(),
            target_default_locale: batch.target_default_locale.clone(),
            author: batch.author.clone(),
            reason: batch.reason.clone(),
            payload_blake3_hex: batch.payload_blake3_hex.clone(),
            content_blake3_hex: batch.content_blake3_hex.clone(),
            payload_digest_valid,
            content_digest_valid,
            batch_digest_blake3,
            batch_risk_flags,
            approval_notes,
            items,
            batch_decision: NarrativeQuestDeltaDecisionStateView::default(),
            annotations: BTreeMap::new(),
            used_confirm_tokens: BTreeSet::new(),
            filter: NarrativeQuestDeltaFilter::default(),
            sort_order: NarrativeQuestDeltaSortOrder::default(),
            pagination: NarrativeQuestDeltaPagination::default(),
            selected_item_id: None,
            view_revision: 1,
            token_nonce: 0,
        }
    }

    /// Returns the current monotonic view revision.
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    fn has_batch_blocking_risk(&self) -> bool {
        self.batch_risk_flags
            .iter()
            .any(|f| f.level == NarrativeQuestPolicyViolationLevel::Blocking)
            || self.items.values().any(StoredItemRecord::is_blocking)
    }

    fn check_revision(&self, expected: u64) -> Result<(), NarrativeQuestDeltaPatchError> {
        if expected != self.view_revision {
            return Err(NarrativeQuestDeltaPatchError::RevisionConflict {
                expected,
                actual: self.view_revision,
            });
        }
        Ok(())
    }

    /// Dispatches an action against the view model and returns the resulting intents.
    pub fn dispatch(
        &mut self,
        action: NarrativeQuestDeltaPatchAction,
    ) -> Result<NarrativeQuestDeltaPatchActionOutcome, NarrativeQuestDeltaPatchError> {
        let mut intents = Vec::new();
        match action {
            NarrativeQuestDeltaPatchAction::SelectItem { item_id } => {
                if let Some(ref id) = item_id
                    && !self.items.contains_key(id)
                {
                    return Err(NarrativeQuestDeltaPatchError::ItemNotFound {
                        item_id: id.clone(),
                    });
                }
                self.selected_item_id = item_id;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            NarrativeQuestDeltaPatchAction::SetFilter(filter) => {
                self.filter = filter;
                self.pagination.page = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            NarrativeQuestDeltaPatchAction::ResetFilter => {
                self.filter = NarrativeQuestDeltaFilter::default();
                self.pagination.page = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            NarrativeQuestDeltaPatchAction::SetSortOrder(order) => {
                self.sort_order = order;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            NarrativeQuestDeltaPatchAction::SetPagination(pag) => {
                self.pagination = NarrativeQuestDeltaPagination {
                    page: pag.page,
                    page_size: pag
                        .page_size
                        .clamp(1, NARRATIVE_QUEST_DELTA_PATCH_MAX_PAGE_SIZE),
                };
                self.view_revision = self.view_revision.saturating_add(1);
            }
            NarrativeQuestDeltaPatchAction::RequestItemDecision {
                item_id,
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyActor);
                }
                let item = self.items.get(&item_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if verdict == NarrativeQuestReviewVerdict::Approve
                    && (item.is_blocking()
                        || !self.payload_digest_valid
                        || !self.content_digest_valid)
                {
                    return Err(
                        NarrativeQuestDeltaPatchError::BlockingItemCannotBeApproved { item_id },
                    );
                }
                self.token_nonce = self.token_nonce.saturating_add(1);
                let token = compute_narrative_quest_delta_decision_token(
                    &self.patch_id,
                    &item.item_id,
                    &item.item_digest_blake3,
                    verdict,
                    &actor,
                    &note,
                    self.view_revision,
                    self.token_nonce,
                );
                if let Some(rec) = self.items.get_mut(&item_id) {
                    if let Some(old_tok) = rec.decision.pending_confirm_token.take() {
                        self.used_confirm_tokens.insert(old_tok);
                    }
                    rec.decision.phase = NarrativeQuestReviewPhase::AwaitingConfirmation;
                    rec.decision.pending_verdict = Some(verdict);
                    rec.decision.pending_actor = Some(actor);
                    rec.decision.pending_note = Some(note);
                    rec.decision.pending_confirm_token = Some(token.clone());
                }
                self.view_revision = self.view_revision.saturating_add(1);
                intents.push(NarrativeQuestDeltaPatchIntent::ItemDecisionPending {
                    item_id,
                    verdict,
                    confirm_token: token,
                });
            }
            NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
                item_id,
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(NarrativeQuestDeltaPatchError::TokenAlreadyConsumed {
                        target_id: item_id,
                    });
                }
                let rec = self.items.get_mut(&item_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if rec.decision.phase != NarrativeQuestReviewPhase::AwaitingConfirmation {
                    return Err(NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: item_id,
                    });
                }
                if rec.decision.pending_confirm_token.as_deref() != Some(confirm_token.as_str()) {
                    return Err(NarrativeQuestDeltaPatchError::InvalidConfirmToken {
                        target_id: item_id,
                    });
                }
                let verdict = rec.decision.pending_verdict.ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: item_id.clone(),
                    }
                })?;
                self.used_confirm_tokens.insert(confirm_token);
                let next_rev = self.view_revision.saturating_add(1);
                rec.decision.status = verdict.to_status();
                rec.decision.phase = NarrativeQuestReviewPhase::Committed;
                rec.decision.committed_verdict = Some(verdict);
                rec.decision.committed_actor = rec.decision.pending_actor.take();
                rec.decision.committed_note = rec.decision.pending_note.take();
                rec.decision.committed_revision = Some(next_rev);
                rec.decision.pending_verdict = None;
                rec.decision.pending_confirm_token = None;
                self.view_revision = next_rev;
                intents.push(NarrativeQuestDeltaPatchIntent::ItemDecisionCommitted {
                    item_id,
                    verdict,
                    view_revision: next_rev,
                });
            }
            NarrativeQuestDeltaPatchAction::CancelItemDecision {
                item_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let rec = self.items.get_mut(&item_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if rec.decision.phase != NarrativeQuestReviewPhase::AwaitingConfirmation {
                    return Err(NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: item_id,
                    });
                }
                if let Some(old_tok) = rec.decision.pending_confirm_token.take() {
                    self.used_confirm_tokens.insert(old_tok);
                }
                rec.decision.phase = if rec.decision.committed_verdict.is_some() {
                    NarrativeQuestReviewPhase::Committed
                } else {
                    NarrativeQuestReviewPhase::Idle
                };
                rec.decision.pending_verdict = None;
                rec.decision.pending_actor = None;
                rec.decision.pending_note = None;
                self.view_revision = self.view_revision.saturating_add(1);
                intents.push(NarrativeQuestDeltaPatchIntent::ItemDecisionCancelled { item_id });
            }
            NarrativeQuestDeltaPatchAction::RequestBatchDecision {
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyActor);
                }
                if verdict == NarrativeQuestReviewVerdict::Approve && self.has_batch_blocking_risk()
                {
                    return Err(
                        NarrativeQuestDeltaPatchError::BlockingBatchCannotBeApproved {
                            patch_id: self.patch_id.clone(),
                        },
                    );
                }
                self.token_nonce = self.token_nonce.saturating_add(1);
                let token = compute_narrative_quest_delta_batch_token(
                    &self.patch_id,
                    &self.batch_digest_blake3,
                    verdict,
                    &actor,
                    &note,
                    self.view_revision,
                    self.token_nonce,
                );
                if let Some(old_tok) = self.batch_decision.pending_confirm_token.take() {
                    self.used_confirm_tokens.insert(old_tok);
                }
                self.batch_decision.phase = NarrativeQuestReviewPhase::AwaitingConfirmation;
                self.batch_decision.pending_verdict = Some(verdict);
                self.batch_decision.pending_actor = Some(actor);
                self.batch_decision.pending_note = Some(note);
                self.batch_decision.pending_confirm_token = Some(token.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                intents.push(NarrativeQuestDeltaPatchIntent::BatchDecisionPending {
                    patch_id: self.patch_id.clone(),
                    verdict,
                    confirm_token: token,
                });
            }
            NarrativeQuestDeltaPatchAction::ConfirmBatchDecision {
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(NarrativeQuestDeltaPatchError::TokenAlreadyConsumed {
                        target_id: self.patch_id.clone(),
                    });
                }
                if self.batch_decision.phase != NarrativeQuestReviewPhase::AwaitingConfirmation {
                    return Err(NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: self.patch_id.clone(),
                    });
                }
                if self.batch_decision.pending_confirm_token.as_deref()
                    != Some(confirm_token.as_str())
                {
                    return Err(NarrativeQuestDeltaPatchError::InvalidConfirmToken {
                        target_id: self.patch_id.clone(),
                    });
                }
                let verdict = self.batch_decision.pending_verdict.ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: self.patch_id.clone(),
                    }
                })?;
                self.used_confirm_tokens.insert(confirm_token);
                let next_rev = self.view_revision.saturating_add(1);
                self.batch_decision.status = verdict.to_status();
                self.batch_decision.phase = NarrativeQuestReviewPhase::Committed;
                self.batch_decision.committed_verdict = Some(verdict);
                self.batch_decision.committed_actor = self.batch_decision.pending_actor.take();
                self.batch_decision.committed_note = self.batch_decision.pending_note.take();
                self.batch_decision.committed_revision = Some(next_rev);
                self.batch_decision.pending_verdict = None;
                self.batch_decision.pending_confirm_token = None;
                self.view_revision = next_rev;
                intents.push(NarrativeQuestDeltaPatchIntent::BatchDecisionCommitted {
                    patch_id: self.patch_id.clone(),
                    verdict,
                    view_revision: next_rev,
                });
            }
            NarrativeQuestDeltaPatchAction::CancelBatchDecision {
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.batch_decision.phase != NarrativeQuestReviewPhase::AwaitingConfirmation {
                    return Err(NarrativeQuestDeltaPatchError::NoPendingDecision {
                        target_id: self.patch_id.clone(),
                    });
                }
                if let Some(old_tok) = self.batch_decision.pending_confirm_token.take() {
                    self.used_confirm_tokens.insert(old_tok);
                }
                self.batch_decision.phase = if self.batch_decision.committed_verdict.is_some() {
                    NarrativeQuestReviewPhase::Committed
                } else {
                    NarrativeQuestReviewPhase::Idle
                };
                self.batch_decision.pending_verdict = None;
                self.batch_decision.pending_actor = None;
                self.batch_decision.pending_note = None;
                self.view_revision = self.view_revision.saturating_add(1);
                intents.push(NarrativeQuestDeltaPatchIntent::BatchDecisionCancelled {
                    patch_id: self.patch_id.clone(),
                });
            }
            NarrativeQuestDeltaPatchAction::AddAnnotation {
                input,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if input.annotation_id.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyAnnotationField {
                        field: "annotation_id",
                    });
                }
                if input.author.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyAnnotationField {
                        field: "author",
                    });
                }
                if input.body.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyAnnotationField {
                        field: "body",
                    });
                }
                if self.annotations.len() >= NARRATIVE_QUEST_DELTA_PATCH_MAX_ANNOTATIONS {
                    return Err(NarrativeQuestDeltaPatchError::AnnotationLimitReached {
                        limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_ANNOTATIONS,
                    });
                }
                if self.annotations.contains_key(&input.annotation_id) {
                    return Err(NarrativeQuestDeltaPatchError::DuplicateAnnotationId {
                        annotation_id: input.annotation_id,
                    });
                }
                if let Some(ref target) = input.target_item_id
                    && !self.items.contains_key(target)
                {
                    return Err(NarrativeQuestDeltaPatchError::ItemNotFound {
                        item_id: target.clone(),
                    });
                }
                let next_rev = self.view_revision.saturating_add(1);
                let ann_id = input.annotation_id.clone();
                self.annotations.insert(
                    ann_id.clone(),
                    NarrativeQuestDeltaAnnotationView {
                        annotation_id: input.annotation_id,
                        target_item_id: input.target_item_id,
                        author: input.author,
                        body: input.body,
                        created_revision: next_rev,
                        updated_revision: next_rev,
                    },
                );
                self.view_revision = next_rev;
                intents.push(NarrativeQuestDeltaPatchIntent::AnnotationMutated {
                    annotation_id: ann_id,
                    operation: "Added".to_owned(),
                });
            }
            NarrativeQuestDeltaPatchAction::UpdateAnnotation {
                annotation_id,
                body,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if body.trim().is_empty() {
                    return Err(NarrativeQuestDeltaPatchError::EmptyAnnotationField {
                        field: "body",
                    });
                }
                let ann = self.annotations.get_mut(&annotation_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchError::AnnotationNotFound {
                        annotation_id: annotation_id.clone(),
                    }
                })?;
                let next_rev = self.view_revision.saturating_add(1);
                ann.body = body;
                ann.updated_revision = next_rev;
                self.view_revision = next_rev;
                intents.push(NarrativeQuestDeltaPatchIntent::AnnotationMutated {
                    annotation_id,
                    operation: "Updated".to_owned(),
                });
            }
            NarrativeQuestDeltaPatchAction::DeleteAnnotation {
                annotation_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.annotations.remove(&annotation_id).is_none() {
                    return Err(NarrativeQuestDeltaPatchError::AnnotationNotFound {
                        annotation_id,
                    });
                }
                self.view_revision = self.view_revision.saturating_add(1);
                intents.push(NarrativeQuestDeltaPatchIntent::AnnotationMutated {
                    annotation_id,
                    operation: "Deleted".to_owned(),
                });
            }
        }

        Ok(NarrativeQuestDeltaPatchActionOutcome {
            view_revision: self.view_revision,
            intents,
        })
    }

    fn matches_filter(&self, item: &StoredItemRecord, query_lower: &str) -> bool {
        if let Some(kind) = self.filter.item_kind
            && item.item_kind != kind
        {
            return false;
        }
        if let Some(op) = self.filter.op_kind
            && item.op_kind != op
        {
            return false;
        }
        if let Some(prot) = self.filter.protection
            && item.protection != prot
        {
            return false;
        }
        if let Some(st) = self.filter.review_status
            && item.decision.status != st
        {
            return false;
        }
        if let Some(min_lvl) = self.filter.min_violation_level {
            let ok = item
                .highest_violation_level
                .is_some_and(|lvl| lvl.rank() >= min_lvl.rank());
            if !ok {
                return false;
            }
        }
        if self.filter.only_blocking && !item.is_blocking() {
            return false;
        }
        if self.filter.only_with_risks && item.risk_flags.is_empty() {
            return false;
        }
        if !query_lower.is_empty() && !item.searchable_blob_lower.contains(query_lower) {
            return false;
        }
        true
    }

    fn compute_group_summaries(&self) -> Vec<NarrativeQuestDeltaGroupSummaryView> {
        #[derive(Default)]
        struct GroupBucket {
            total: u32,
            blocking: u32,
            warning: u32,
            approved: u32,
            rejected: u32,
            rolled_back: u32,
            reviewed: u32,
        }
        let mut buckets: BTreeMap<String, GroupBucket> = BTreeMap::new();
        for item in self.items.values() {
            let keys = [
                format!("kind:{}", item.item_kind.as_str()),
                format!("protection:{}", item.protection.as_str()),
            ];
            for key in keys {
                let entry = buckets.entry(key).or_default();
                entry.total = entry.total.saturating_add(1);
                match item.highest_violation_level {
                    Some(NarrativeQuestPolicyViolationLevel::Blocking) => {
                        entry.blocking = entry.blocking.saturating_add(1);
                    }
                    Some(NarrativeQuestPolicyViolationLevel::Warning) => {
                        entry.warning = entry.warning.saturating_add(1);
                    }
                    _ => {}
                }
                match item.decision.status {
                    NarrativeQuestReviewStatus::Approved => {
                        entry.approved = entry.approved.saturating_add(1);
                        entry.reviewed = entry.reviewed.saturating_add(1);
                    }
                    NarrativeQuestReviewStatus::Rejected => {
                        entry.rejected = entry.rejected.saturating_add(1);
                        entry.reviewed = entry.reviewed.saturating_add(1);
                    }
                    NarrativeQuestReviewStatus::RolledBack => {
                        entry.rolled_back = entry.rolled_back.saturating_add(1);
                        entry.reviewed = entry.reviewed.saturating_add(1);
                    }
                    NarrativeQuestReviewStatus::Deferred => {
                        entry.reviewed = entry.reviewed.saturating_add(1);
                    }
                    NarrativeQuestReviewStatus::Pending => {}
                }
            }
        }

        buckets
            .into_iter()
            .map(|(group_key, b)| NarrativeQuestDeltaGroupSummaryView {
                group_key,
                total_count: b.total,
                blocking_count: b.blocking,
                warning_count: b.warning,
                approved_count: b.approved,
                rejected_count: b.rejected,
                rolled_back_count: b.rolled_back,
                reviewed_ratio_bps: ratio_bps(b.reviewed, b.total),
            })
            .collect()
    }

    fn compute_state_digest(&self) -> String {
        let mut h = Blake3Hasher::new();
        hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_STATE_DIGEST_DOMAIN);
        hash_u64(&mut h, self.view_revision);
        hash_str(&mut h, &self.batch_digest_blake3);
        hash_str(&mut h, self.batch_decision.status.as_str());
        hash_str(&mut h, self.batch_decision.phase.as_str());
        hash_opt_str(&mut h, self.batch_decision.pending_confirm_token.as_deref());
        hash_opt_str(&mut h, self.selected_item_id.as_deref());
        hash_str(&mut h, self.sort_order.as_str());
        hash_u64(&mut h, u64::try_from(self.pagination.page).unwrap_or(0));
        hash_u64(
            &mut h,
            u64::try_from(self.pagination.page_size).unwrap_or(0),
        );
        hash_u64(&mut h, u64::try_from(self.items.len()).unwrap_or(0));
        for item in self.items.values() {
            hash_str(&mut h, &item.item_id);
            hash_str(&mut h, item.decision.status.as_str());
            hash_str(&mut h, item.decision.phase.as_str());
            hash_opt_str(&mut h, item.decision.pending_confirm_token.as_deref());
        }
        hash_u64(&mut h, u64::try_from(self.annotations.len()).unwrap_or(0));
        for ann in self.annotations.values() {
            hash_str(&mut h, &ann.annotation_id);
            hash_str(&mut h, &ann.body);
            hash_u64(&mut h, ann.updated_revision);
        }
        hash_to_hex(&h.finalize())
    }

    /// Projects the current view model state into a sealed read-only view snapshot.
    #[must_use]
    pub fn view(&self) -> NarrativeQuestDeltaPatchView {
        let query_lower = self.filter.search_query.trim().to_ascii_lowercase();
        let mut filtered: Vec<&StoredItemRecord> = self
            .items
            .values()
            .filter(|item| self.matches_filter(item, &query_lower))
            .collect();

        match self.sort_order {
            NarrativeQuestDeltaSortOrder::RiskSeverityDesc => {
                filtered.sort_by(|a, b| {
                    b.highest_violation_level
                        .map_or(0, NarrativeQuestPolicyViolationLevel::rank)
                        .cmp(
                            &a.highest_violation_level
                                .map_or(0, NarrativeQuestPolicyViolationLevel::rank),
                        )
                        .then_with(|| b.protection.rank().cmp(&a.protection.rank()))
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            NarrativeQuestDeltaSortOrder::ItemIdAsc => {
                filtered.sort_by(|a, b| a.item_id.cmp(&b.item_id));
            }
            NarrativeQuestDeltaSortOrder::QuestIdAsc => {
                filtered.sort_by(|a, b| {
                    a.quest_id
                        .cmp(&b.quest_id)
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            NarrativeQuestDeltaSortOrder::ProtectionDesc => {
                filtered.sort_by(|a, b| {
                    b.protection
                        .rank()
                        .cmp(&a.protection.rank())
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            NarrativeQuestDeltaSortOrder::OpKindAsc => {
                filtered.sort_by(|a, b| {
                    a.op_kind
                        .cmp(&b.op_kind)
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
            NarrativeQuestDeltaSortOrder::ReviewStatusAsc => {
                filtered.sort_by(|a, b| {
                    a.decision
                        .status
                        .cmp(&b.decision.status)
                        .then_with(|| a.item_id.cmp(&b.item_id))
                });
            }
        }

        let total_filtered_items = filtered.len();
        let page_size = self
            .pagination
            .page_size
            .clamp(1, NARRATIVE_QUEST_DELTA_PATCH_MAX_PAGE_SIZE);
        let total_pages = if total_filtered_items == 0 {
            1
        } else {
            total_filtered_items.div_ceil(page_size)
        };
        let page = self.pagination.page.min(total_pages.saturating_sub(1));
        let start = page.saturating_mul(page_size);
        let end = start.saturating_add(page_size).min(total_filtered_items);
        let items: Vec<NarrativeQuestDeltaItemView> = if start < total_filtered_items {
            filtered[start..end]
                .iter()
                .map(|rec| rec.to_view())
                .collect()
        } else {
            Vec::new()
        };

        let total_item_count = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        let mut quest_record_count = 0u32;
        let mut policy_change_count = 0u32;
        let mut locale_change_count = 0u32;
        let mut blocking_item_count = 0u32;
        let mut warning_item_count = 0u32;
        let mut clean_item_count = 0u32;
        let mut pending_item_count = 0u32;
        let mut approved_item_count = 0u32;
        let mut rejected_item_count = 0u32;
        let mut deferred_item_count = 0u32;
        let mut rolled_back_item_count = 0u32;

        for rec in self.items.values() {
            match rec.item_kind {
                NarrativeQuestDeltaItemKind::QuestRecord => {
                    quest_record_count = quest_record_count.saturating_add(1);
                }
                NarrativeQuestDeltaItemKind::ProtectedMainlinePolicy => {
                    policy_change_count = policy_change_count.saturating_add(1);
                }
                NarrativeQuestDeltaItemKind::DefaultLocale => {
                    locale_change_count = locale_change_count.saturating_add(1);
                }
            }
            match rec.highest_violation_level {
                Some(NarrativeQuestPolicyViolationLevel::Blocking) => {
                    blocking_item_count = blocking_item_count.saturating_add(1);
                }
                Some(NarrativeQuestPolicyViolationLevel::Warning) => {
                    warning_item_count = warning_item_count.saturating_add(1);
                }
                _ => {
                    clean_item_count = clean_item_count.saturating_add(1);
                }
            }
            match rec.decision.status {
                NarrativeQuestReviewStatus::Pending => {
                    pending_item_count = pending_item_count.saturating_add(1);
                }
                NarrativeQuestReviewStatus::Approved => {
                    approved_item_count = approved_item_count.saturating_add(1);
                }
                NarrativeQuestReviewStatus::Rejected => {
                    rejected_item_count = rejected_item_count.saturating_add(1);
                }
                NarrativeQuestReviewStatus::Deferred => {
                    deferred_item_count = deferred_item_count.saturating_add(1);
                }
                NarrativeQuestReviewStatus::RolledBack => {
                    rolled_back_item_count = rolled_back_item_count.saturating_add(1);
                }
            }
        }

        let reviewed_count = total_item_count.saturating_sub(pending_item_count);
        let integrity_layers_ok =
            u32::from(self.payload_digest_valid) + u32::from(self.content_digest_valid);
        let integrity_coverage_bps = ratio_bps(integrity_layers_ok, 2);

        let batch_summary = NarrativeQuestDeltaBatchSummaryView {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_default_locale: self.base_default_locale.clone(),
            target_default_locale: self.target_default_locale.clone(),
            author: self.author.clone(),
            reason: self.reason.clone(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            payload_digest_valid: self.payload_digest_valid,
            content_digest_valid: self.content_digest_valid,
            batch_digest_blake3: self.batch_digest_blake3.clone(),
            total_item_count,
            quest_record_count,
            policy_change_count,
            locale_change_count,
            blocking_item_count,
            warning_item_count,
            clean_item_count,
            pending_item_count,
            approved_item_count,
            rejected_item_count,
            deferred_item_count,
            rolled_back_item_count,
            blocking_ratio_bps: ratio_bps(blocking_item_count, total_item_count),
            warning_ratio_bps: ratio_bps(warning_item_count, total_item_count),
            reviewed_ratio_bps: ratio_bps(reviewed_count, total_item_count),
            integrity_coverage_bps,
            batch_review_status: self.batch_decision.status,
            batch_decision: self.batch_decision.clone(),
            batch_risk_flags: self.batch_risk_flags.clone(),
            group_summaries: self.compute_group_summaries(),
            approval_notes: self.approval_notes.clone(),
        };

        let mut view = NarrativeQuestDeltaPatchView {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3: self.compute_state_digest(),
            view_digest_blake3: String::new(),
            batch_summary,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            page,
            page_size,
            total_filtered_items,
            total_pages,
            selected_item_id: self.selected_item_id.clone(),
            items,
            annotations: self.annotations.values().cloned().collect(),
        };
        view.view_digest_blake3 = compute_narrative_quest_delta_view_digest(&view);
        view
    }
}

fn hash_decision(h: &mut Blake3Hasher, d: &NarrativeQuestDeltaDecisionStateView) {
    hash_str(h, d.status.as_str());
    hash_str(h, d.phase.as_str());
    hash_opt_str(
        h,
        d.pending_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    hash_opt_str(h, d.pending_actor.as_deref());
    hash_opt_str(h, d.pending_note.as_deref());
    hash_opt_str(h, d.pending_confirm_token.as_deref());
    hash_opt_str(
        h,
        d.committed_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    hash_opt_str(h, d.committed_actor.as_deref());
    hash_opt_str(h, d.committed_note.as_deref());
    match d.committed_revision {
        Some(r) => {
            h.write_bytes(&[1]);
            hash_u64(h, r);
        }
        None => h.write_bytes(&[0]),
    }
}

/// Computes the canonical BLAKE3 digest for a [`NarrativeQuestDeltaPatchView`].
#[must_use]
pub fn compute_narrative_quest_delta_view_digest(view: &NarrativeQuestDeltaPatchView) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_QUEST_DELTA_PATCH_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut h, view.schema_version);
    hash_u64(&mut h, view.view_revision);
    hash_str(&mut h, &view.state_digest_blake3);

    let bs = &view.batch_summary;
    hash_str(&mut h, &bs.patch_id);
    hash_u64(&mut h, bs.sequence);
    hash_str(&mut h, &bs.workspace_id);
    hash_u64(&mut h, bs.base_revision);
    hash_u64(&mut h, bs.target_revision);
    hash_str(&mut h, &bs.base_default_locale);
    hash_str(&mut h, &bs.target_default_locale);
    hash_str(&mut h, &bs.author);
    hash_str(&mut h, &bs.reason);
    hash_str(&mut h, &bs.payload_blake3_hex);
    hash_str(&mut h, &bs.content_blake3_hex);
    hash_bool(&mut h, bs.payload_digest_valid);
    hash_bool(&mut h, bs.content_digest_valid);
    hash_str(&mut h, &bs.batch_digest_blake3);
    hash_u32(&mut h, bs.total_item_count);
    hash_u32(&mut h, bs.quest_record_count);
    hash_u32(&mut h, bs.policy_change_count);
    hash_u32(&mut h, bs.locale_change_count);
    hash_u32(&mut h, bs.blocking_item_count);
    hash_u32(&mut h, bs.warning_item_count);
    hash_u32(&mut h, bs.clean_item_count);
    hash_u32(&mut h, bs.pending_item_count);
    hash_u32(&mut h, bs.approved_item_count);
    hash_u32(&mut h, bs.rejected_item_count);
    hash_u32(&mut h, bs.deferred_item_count);
    hash_u32(&mut h, bs.rolled_back_item_count);
    hash_u32(&mut h, u32::from(bs.blocking_ratio_bps));
    hash_u32(&mut h, u32::from(bs.warning_ratio_bps));
    hash_u32(&mut h, u32::from(bs.reviewed_ratio_bps));
    hash_u32(&mut h, u32::from(bs.integrity_coverage_bps));
    hash_str(&mut h, bs.batch_review_status.as_str());
    hash_decision(&mut h, &bs.batch_decision);
    hash_u64(
        &mut h,
        u64::try_from(bs.batch_risk_flags.len()).unwrap_or(0),
    );
    for rf in &bs.batch_risk_flags {
        hash_str(&mut h, rf.kind.as_str());
        hash_str(&mut h, rf.level.as_str());
        hash_str(&mut h, &rf.detail);
    }
    hash_u64(&mut h, u64::try_from(bs.group_summaries.len()).unwrap_or(0));
    for gs in &bs.group_summaries {
        hash_str(&mut h, &gs.group_key);
        hash_u32(&mut h, gs.total_count);
        hash_u32(&mut h, gs.blocking_count);
        hash_u32(&mut h, gs.warning_count);
        hash_u32(&mut h, gs.approved_count);
        hash_u32(&mut h, gs.rejected_count);
        hash_u32(&mut h, gs.rolled_back_count);
        hash_u32(&mut h, u32::from(gs.reviewed_ratio_bps));
    }
    hash_u64(&mut h, u64::try_from(bs.approval_notes.len()).unwrap_or(0));
    for note in &bs.approval_notes {
        hash_str(&mut h, note);
    }

    hash_opt_str(
        &mut h,
        view.filter
            .item_kind
            .map(NarrativeQuestDeltaItemKind::as_str),
    );
    hash_opt_str(
        &mut h,
        view.filter.op_kind.map(NarrativeQuestDeltaOpKind::as_str),
    );
    hash_opt_str(
        &mut h,
        view.filter
            .protection
            .map(NarrativeQuestProtectionPolicy::as_str),
    );
    hash_opt_str(
        &mut h,
        view.filter
            .review_status
            .map(NarrativeQuestReviewStatus::as_str),
    );
    hash_opt_str(
        &mut h,
        view.filter
            .min_violation_level
            .map(NarrativeQuestPolicyViolationLevel::as_str),
    );
    hash_bool(&mut h, view.filter.only_blocking);
    hash_bool(&mut h, view.filter.only_with_risks);
    hash_str(&mut h, &view.filter.search_query);
    hash_str(&mut h, view.sort_order.as_str());
    hash_u64(&mut h, u64::try_from(view.page).unwrap_or(0));
    hash_u64(&mut h, u64::try_from(view.page_size).unwrap_or(0));
    hash_u64(
        &mut h,
        u64::try_from(view.total_filtered_items).unwrap_or(0),
    );
    hash_u64(&mut h, u64::try_from(view.total_pages).unwrap_or(0));
    hash_opt_str(&mut h, view.selected_item_id.as_deref());

    hash_u64(&mut h, u64::try_from(view.items.len()).unwrap_or(0));
    for item in &view.items {
        hash_str(&mut h, &item.item_id);
        hash_str(&mut h, item.item_kind.as_str());
        hash_str(&mut h, item.op_kind.as_str());
        hash_str(&mut h, &item.quest_id);
        hash_str(&mut h, item.protection.as_str());
        hash_u32(&mut h, item.stage_count_before);
        hash_u32(&mut h, item.stage_count_after);
        hash_u32(&mut h, item.protected_stage_count_before);
        hash_u32(&mut h, item.protected_stage_count_after);
        hash_str(&mut h, &item.reason);
        hash_opt_str(
            &mut h,
            item.highest_violation_level
                .map(NarrativeQuestPolicyViolationLevel::as_str),
        );
        hash_u64(&mut h, u64::try_from(item.risk_flags.len()).unwrap_or(0));
        for rf in &item.risk_flags {
            hash_str(&mut h, rf.kind.as_str());
            hash_str(&mut h, rf.level.as_str());
            hash_str(&mut h, &rf.detail);
        }
        hash_u64(&mut h, u64::try_from(item.forward_diff.len()).unwrap_or(0));
        for d in &item.forward_diff {
            hash_str(&mut h, d.kind.as_str());
            hash_str(&mut h, &d.field_path);
            hash_str(&mut h, &d.before_value);
            hash_str(&mut h, &d.after_value);
        }
        hash_str(&mut h, item.rollback_preview.inverse_op_kind.as_str());
        hash_u64(
            &mut h,
            u64::try_from(item.rollback_preview.diff_lines.len()).unwrap_or(0),
        );
        for d in &item.rollback_preview.diff_lines {
            hash_str(&mut h, d.kind.as_str());
            hash_str(&mut h, &d.field_path);
            hash_str(&mut h, &d.before_value);
            hash_str(&mut h, &d.after_value);
        }
        hash_str(&mut h, &item.rollback_preview.diff_digest_blake3);
        hash_decision(&mut h, &item.decision);
        hash_str(&mut h, &item.item_digest_blake3);
    }

    hash_u64(&mut h, u64::try_from(view.annotations.len()).unwrap_or(0));
    for ann in &view.annotations {
        hash_str(&mut h, &ann.annotation_id);
        hash_opt_str(&mut h, ann.target_item_id.as_deref());
        hash_str(&mut h, &ann.author);
        hash_str(&mut h, &ann.body);
        hash_u64(&mut h, ann.created_revision);
        hash_u64(&mut h, ann.updated_revision);
    }

    hash_to_hex(&h.finalize())
}

// ============================================================================
// Canonical LF-Only Formatting (Summary / JSON / RON)
// ============================================================================

/// Formats a concise human-readable LF-only summary into a reusable buffer.
pub fn format_narrative_quest_delta_patch_summary_into(
    view: &NarrativeQuestDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let bs = &view.batch_summary;
    let _ = writeln!(
        out,
        "NarrativeQuestDeltaPatchView v{} | patch={} seq={} rev={}->{} | status={}",
        view.schema_version,
        bs.patch_id,
        bs.sequence,
        bs.base_revision,
        bs.target_revision,
        bs.batch_review_status.as_str()
    );
    let _ = writeln!(
        out,
        "integrity: payload_ok={} content_ok={} coverage_bps={} | items={} (blocking={} warning={} clean={}) reviewed_bps={}",
        bs.payload_digest_valid,
        bs.content_digest_valid,
        bs.integrity_coverage_bps,
        bs.total_item_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.clean_item_count,
        bs.reviewed_ratio_bps
    );
    let _ = writeln!(
        out,
        "page={}/{} visible={} filtered={} annotations={} view_digest={}",
        view.page + 1,
        view.total_pages,
        view.items.len(),
        view.total_filtered_items,
        view.annotations.len(),
        view.view_digest_blake3
    );
}

/// Allocates and returns a canonical LF-only human-readable summary.
#[must_use]
pub fn format_narrative_quest_delta_patch_summary(view: &NarrativeQuestDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_quest_delta_patch_summary_into(view, &mut out);
    out
}

fn write_escaped_str(out: &mut String, s: &str) {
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
        Some(s) => write_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_ron_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            write_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_json_decision(out: &mut String, d: &NarrativeQuestDeltaDecisionStateView) {
    out.push_str("{\"status\":");
    write_escaped_str(out, d.status.as_str());
    out.push_str(",\"phase\":");
    write_escaped_str(out, d.phase.as_str());
    out.push_str(",\"pending_verdict\":");
    write_json_opt_str(
        out,
        d.pending_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    out.push_str(",\"pending_actor\":");
    write_json_opt_str(out, d.pending_actor.as_deref());
    out.push_str(",\"pending_note\":");
    write_json_opt_str(out, d.pending_note.as_deref());
    out.push_str(",\"pending_confirm_token\":");
    write_json_opt_str(out, d.pending_confirm_token.as_deref());
    out.push_str(",\"committed_verdict\":");
    write_json_opt_str(
        out,
        d.committed_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    out.push_str(",\"committed_actor\":");
    write_json_opt_str(out, d.committed_actor.as_deref());
    out.push_str(",\"committed_note\":");
    write_json_opt_str(out, d.committed_note.as_deref());
    out.push_str(",\"committed_revision\":");
    match d.committed_revision {
        Some(r) => {
            let _ = write!(out, "{r}");
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_json_risk_flags(out: &mut String, flags: &[NarrativeQuestRiskFlagView]) {
    out.push('[');
    for (idx, rf) in flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        write_escaped_str(out, rf.kind.as_str());
        out.push_str(",\"level\":");
        write_escaped_str(out, rf.level.as_str());
        out.push_str(",\"detail\":");
        write_escaped_str(out, &rf.detail);
        out.push('}');
    }
    out.push(']');
}

fn write_json_diff_lines(out: &mut String, lines: &[NarrativeQuestDiffLineView]) {
    out.push('[');
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        write_escaped_str(out, line.kind.as_str());
        out.push_str(",\"field_path\":");
        write_escaped_str(out, &line.field_path);
        out.push_str(",\"before_value\":");
        write_escaped_str(out, &line.before_value);
        out.push_str(",\"after_value\":");
        write_escaped_str(out, &line.after_value);
        out.push('}');
    }
    out.push(']');
}

/// Serializes [`NarrativeQuestDeltaPatchView`] as canonical LF-terminated JSON into `out`.
pub fn format_narrative_quest_delta_patch_view_json_into(
    view: &NarrativeQuestDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"state_digest_blake3\":",
        view.schema_version, view.view_revision
    );
    write_escaped_str(out, &view.state_digest_blake3);
    out.push_str(",\"view_digest_blake3\":");
    write_escaped_str(out, &view.view_digest_blake3);

    let bs = &view.batch_summary;
    out.push_str(",\"batch_summary\":{\"patch_id\":");
    write_escaped_str(out, &bs.patch_id);
    let _ = write!(out, ",\"sequence\":{},\"workspace_id\":", bs.sequence);
    write_escaped_str(out, &bs.workspace_id);
    let _ = write!(
        out,
        ",\"base_revision\":{},\"target_revision\":{},\"base_default_locale\":",
        bs.base_revision, bs.target_revision
    );
    write_escaped_str(out, &bs.base_default_locale);
    out.push_str(",\"target_default_locale\":");
    write_escaped_str(out, &bs.target_default_locale);
    out.push_str(",\"author\":");
    write_escaped_str(out, &bs.author);
    out.push_str(",\"reason\":");
    write_escaped_str(out, &bs.reason);
    out.push_str(",\"payload_blake3_hex\":");
    write_escaped_str(out, &bs.payload_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_escaped_str(out, &bs.content_blake3_hex);
    let _ = write!(
        out,
        ",\"payload_digest_valid\":{},\"content_digest_valid\":{},\"batch_digest_blake3\":",
        bs.payload_digest_valid, bs.content_digest_valid
    );
    write_escaped_str(out, &bs.batch_digest_blake3);
    let _ = write!(
        out,
        ",\"total_item_count\":{},\"quest_record_count\":{},\"policy_change_count\":{},\"locale_change_count\":{},\"blocking_item_count\":{},\"warning_item_count\":{},\"clean_item_count\":{},\"pending_item_count\":{},\"approved_item_count\":{},\"rejected_item_count\":{},\"deferred_item_count\":{},\"rolled_back_item_count\":{},\"blocking_ratio_bps\":{},\"warning_ratio_bps\":{},\"reviewed_ratio_bps\":{},\"integrity_coverage_bps\":{},\"batch_review_status\":",
        bs.total_item_count,
        bs.quest_record_count,
        bs.policy_change_count,
        bs.locale_change_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.clean_item_count,
        bs.pending_item_count,
        bs.approved_item_count,
        bs.rejected_item_count,
        bs.deferred_item_count,
        bs.rolled_back_item_count,
        bs.blocking_ratio_bps,
        bs.warning_ratio_bps,
        bs.reviewed_ratio_bps,
        bs.integrity_coverage_bps
    );
    write_escaped_str(out, bs.batch_review_status.as_str());
    out.push_str(",\"batch_decision\":");
    write_json_decision(out, &bs.batch_decision);
    out.push_str(",\"batch_risk_flags\":");
    write_json_risk_flags(out, &bs.batch_risk_flags);
    out.push_str(",\"group_summaries\":[");
    for (idx, gs) in bs.group_summaries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"group_key\":");
        write_escaped_str(out, &gs.group_key);
        let _ = write!(
            out,
            ",\"total_count\":{},\"blocking_count\":{},\"warning_count\":{},\"approved_count\":{},\"rejected_count\":{},\"rolled_back_count\":{},\"reviewed_ratio_bps\":{}}}",
            gs.total_count,
            gs.blocking_count,
            gs.warning_count,
            gs.approved_count,
            gs.rejected_count,
            gs.rolled_back_count,
            gs.reviewed_ratio_bps
        );
    }
    out.push_str("],\"approval_notes\":[");
    for (idx, note) in bs.approval_notes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(out, note);
    }
    out.push_str("]}");

    out.push_str(",\"filter\":{\"item_kind\":");
    write_json_opt_str(
        out,
        view.filter
            .item_kind
            .map(NarrativeQuestDeltaItemKind::as_str),
    );
    out.push_str(",\"op_kind\":");
    write_json_opt_str(
        out,
        view.filter.op_kind.map(NarrativeQuestDeltaOpKind::as_str),
    );
    out.push_str(",\"protection\":");
    write_json_opt_str(
        out,
        view.filter
            .protection
            .map(NarrativeQuestProtectionPolicy::as_str),
    );
    out.push_str(",\"review_status\":");
    write_json_opt_str(
        out,
        view.filter
            .review_status
            .map(NarrativeQuestReviewStatus::as_str),
    );
    out.push_str(",\"min_violation_level\":");
    write_json_opt_str(
        out,
        view.filter
            .min_violation_level
            .map(NarrativeQuestPolicyViolationLevel::as_str),
    );
    let _ = write!(
        out,
        ",\"only_blocking\":{},\"only_with_risks\":{},\"search_query\":",
        view.filter.only_blocking, view.filter.only_with_risks
    );
    write_escaped_str(out, &view.filter.search_query);
    out.push_str("},\"sort_order\":");
    write_escaped_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",\"page\":{},\"page_size\":{},\"total_filtered_items\":{},\"total_pages\":{},\"selected_item_id\":",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    write_json_opt_str(out, view.selected_item_id.as_deref());

    out.push_str(",\"items\":[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"item_id\":");
        write_escaped_str(out, &item.item_id);
        out.push_str(",\"item_kind\":");
        write_escaped_str(out, item.item_kind.as_str());
        out.push_str(",\"op_kind\":");
        write_escaped_str(out, item.op_kind.as_str());
        out.push_str(",\"quest_id\":");
        write_escaped_str(out, &item.quest_id);
        out.push_str(",\"protection\":");
        write_escaped_str(out, item.protection.as_str());
        let _ = write!(
            out,
            ",\"stage_count_before\":{},\"stage_count_after\":{},\"protected_stage_count_before\":{},\"protected_stage_count_after\":{},\"reason\":",
            item.stage_count_before,
            item.stage_count_after,
            item.protected_stage_count_before,
            item.protected_stage_count_after
        );
        write_escaped_str(out, &item.reason);
        out.push_str(",\"highest_violation_level\":");
        write_json_opt_str(
            out,
            item.highest_violation_level
                .map(NarrativeQuestPolicyViolationLevel::as_str),
        );
        out.push_str(",\"risk_flags\":");
        write_json_risk_flags(out, &item.risk_flags);
        out.push_str(",\"forward_diff\":");
        write_json_diff_lines(out, &item.forward_diff);
        out.push_str(",\"rollback_preview\":{\"inverse_op_kind\":");
        write_escaped_str(out, item.rollback_preview.inverse_op_kind.as_str());
        out.push_str(",\"diff_lines\":");
        write_json_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",\"diff_digest_blake3\":");
        write_escaped_str(out, &item.rollback_preview.diff_digest_blake3);
        out.push_str("},\"decision\":");
        write_json_decision(out, &item.decision);
        out.push_str(",\"item_digest_blake3\":");
        write_escaped_str(out, &item.item_digest_blake3);
        out.push('}');
    }

    out.push_str("],\"annotations\":[");
    for (idx, ann) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        write_escaped_str(out, &ann.annotation_id);
        out.push_str(",\"target_item_id\":");
        write_json_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",\"author\":");
        write_escaped_str(out, &ann.author);
        out.push_str(",\"body\":");
        write_escaped_str(out, &ann.body);
        let _ = write!(
            out,
            ",\"created_revision\":{},\"updated_revision\":{}}}",
            ann.created_revision, ann.updated_revision
        );
    }
    out.push_str("]}\n");
}

/// Allocates and returns canonical LF-terminated JSON for [`NarrativeQuestDeltaPatchView`].
#[must_use]
pub fn format_narrative_quest_delta_patch_view_json(view: &NarrativeQuestDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_quest_delta_patch_view_json_into(view, &mut out);
    out
}

fn write_ron_decision(out: &mut String, d: &NarrativeQuestDeltaDecisionStateView) {
    out.push_str("(status:");
    write_escaped_str(out, d.status.as_str());
    out.push_str(",phase:");
    write_escaped_str(out, d.phase.as_str());
    out.push_str(",pending_verdict:");
    write_ron_opt_str(
        out,
        d.pending_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    out.push_str(",pending_actor:");
    write_ron_opt_str(out, d.pending_actor.as_deref());
    out.push_str(",pending_note:");
    write_ron_opt_str(out, d.pending_note.as_deref());
    out.push_str(",pending_confirm_token:");
    write_ron_opt_str(out, d.pending_confirm_token.as_deref());
    out.push_str(",committed_verdict:");
    write_ron_opt_str(
        out,
        d.committed_verdict.map(NarrativeQuestReviewVerdict::as_str),
    );
    out.push_str(",committed_actor:");
    write_ron_opt_str(out, d.committed_actor.as_deref());
    out.push_str(",committed_note:");
    write_ron_opt_str(out, d.committed_note.as_deref());
    out.push_str(",committed_revision:");
    match d.committed_revision {
        Some(r) => {
            let _ = write!(out, "Some({r})");
        }
        None => out.push_str("None"),
    }
    out.push(')');
}

fn write_ron_risk_flags(out: &mut String, flags: &[NarrativeQuestRiskFlagView]) {
    out.push('[');
    for (idx, rf) in flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        write_escaped_str(out, rf.kind.as_str());
        out.push_str(",level:");
        write_escaped_str(out, rf.level.as_str());
        out.push_str(",detail:");
        write_escaped_str(out, &rf.detail);
        out.push(')');
    }
    out.push(']');
}

fn write_ron_diff_lines(out: &mut String, lines: &[NarrativeQuestDiffLineView]) {
    out.push('[');
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        write_escaped_str(out, line.kind.as_str());
        out.push_str(",field_path:");
        write_escaped_str(out, &line.field_path);
        out.push_str(",before_value:");
        write_escaped_str(out, &line.before_value);
        out.push_str(",after_value:");
        write_escaped_str(out, &line.after_value);
        out.push(')');
    }
    out.push(']');
}

/// Serializes [`NarrativeQuestDeltaPatchView`] as canonical LF-terminated RON into `out`.
pub fn format_narrative_quest_delta_patch_view_ron_into(
    view: &NarrativeQuestDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},state_digest_blake3:",
        view.schema_version, view.view_revision
    );
    write_escaped_str(out, &view.state_digest_blake3);
    out.push_str(",view_digest_blake3:");
    write_escaped_str(out, &view.view_digest_blake3);

    let bs = &view.batch_summary;
    out.push_str(",batch_summary:(patch_id:");
    write_escaped_str(out, &bs.patch_id);
    let _ = write!(out, ",sequence:{},workspace_id:", bs.sequence);
    write_escaped_str(out, &bs.workspace_id);
    let _ = write!(
        out,
        ",base_revision:{},target_revision:{},base_default_locale:",
        bs.base_revision, bs.target_revision
    );
    write_escaped_str(out, &bs.base_default_locale);
    out.push_str(",target_default_locale:");
    write_escaped_str(out, &bs.target_default_locale);
    out.push_str(",author:");
    write_escaped_str(out, &bs.author);
    out.push_str(",reason:");
    write_escaped_str(out, &bs.reason);
    out.push_str(",payload_blake3_hex:");
    write_escaped_str(out, &bs.payload_blake3_hex);
    out.push_str(",content_blake3_hex:");
    write_escaped_str(out, &bs.content_blake3_hex);
    let _ = write!(
        out,
        ",payload_digest_valid:{},content_digest_valid:{},batch_digest_blake3:",
        bs.payload_digest_valid, bs.content_digest_valid
    );
    write_escaped_str(out, &bs.batch_digest_blake3);
    let _ = write!(
        out,
        ",total_item_count:{},quest_record_count:{},policy_change_count:{},locale_change_count:{},blocking_item_count:{},warning_item_count:{},clean_item_count:{},pending_item_count:{},approved_item_count:{},rejected_item_count:{},deferred_item_count:{},rolled_back_item_count:{},blocking_ratio_bps:{},warning_ratio_bps:{},reviewed_ratio_bps:{},integrity_coverage_bps:{},batch_review_status:",
        bs.total_item_count,
        bs.quest_record_count,
        bs.policy_change_count,
        bs.locale_change_count,
        bs.blocking_item_count,
        bs.warning_item_count,
        bs.clean_item_count,
        bs.pending_item_count,
        bs.approved_item_count,
        bs.rejected_item_count,
        bs.deferred_item_count,
        bs.rolled_back_item_count,
        bs.blocking_ratio_bps,
        bs.warning_ratio_bps,
        bs.reviewed_ratio_bps,
        bs.integrity_coverage_bps
    );
    write_escaped_str(out, bs.batch_review_status.as_str());
    out.push_str(",batch_decision:");
    write_ron_decision(out, &bs.batch_decision);
    out.push_str(",batch_risk_flags:");
    write_ron_risk_flags(out, &bs.batch_risk_flags);
    out.push_str(",group_summaries:[");
    for (idx, gs) in bs.group_summaries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(group_key:");
        write_escaped_str(out, &gs.group_key);
        let _ = write!(
            out,
            ",total_count:{},blocking_count:{},warning_count:{},approved_count:{},rejected_count:{},rolled_back_count:{},reviewed_ratio_bps:{})",
            gs.total_count,
            gs.blocking_count,
            gs.warning_count,
            gs.approved_count,
            gs.rejected_count,
            gs.rolled_back_count,
            gs.reviewed_ratio_bps
        );
    }
    out.push_str("],approval_notes:[");
    for (idx, note) in bs.approval_notes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(out, note);
    }
    out.push_str("])");

    out.push_str(",filter:(item_kind:");
    write_ron_opt_str(
        out,
        view.filter
            .item_kind
            .map(NarrativeQuestDeltaItemKind::as_str),
    );
    out.push_str(",op_kind:");
    write_ron_opt_str(
        out,
        view.filter.op_kind.map(NarrativeQuestDeltaOpKind::as_str),
    );
    out.push_str(",protection:");
    write_ron_opt_str(
        out,
        view.filter
            .protection
            .map(NarrativeQuestProtectionPolicy::as_str),
    );
    out.push_str(",review_status:");
    write_ron_opt_str(
        out,
        view.filter
            .review_status
            .map(NarrativeQuestReviewStatus::as_str),
    );
    out.push_str(",min_violation_level:");
    write_ron_opt_str(
        out,
        view.filter
            .min_violation_level
            .map(NarrativeQuestPolicyViolationLevel::as_str),
    );
    let _ = write!(
        out,
        ",only_blocking:{},only_with_risks:{},search_query:",
        view.filter.only_blocking, view.filter.only_with_risks
    );
    write_escaped_str(out, &view.filter.search_query);
    out.push_str("),sort_order:");
    write_escaped_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",page:{},page_size:{},total_filtered_items:{},total_pages:{},selected_item_id:",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    write_ron_opt_str(out, view.selected_item_id.as_deref());

    out.push_str(",items:[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(item_id:");
        write_escaped_str(out, &item.item_id);
        out.push_str(",item_kind:");
        write_escaped_str(out, item.item_kind.as_str());
        out.push_str(",op_kind:");
        write_escaped_str(out, item.op_kind.as_str());
        out.push_str(",quest_id:");
        write_escaped_str(out, &item.quest_id);
        out.push_str(",protection:");
        write_escaped_str(out, item.protection.as_str());
        let _ = write!(
            out,
            ",stage_count_before:{},stage_count_after:{},protected_stage_count_before:{},protected_stage_count_after:{},reason:",
            item.stage_count_before,
            item.stage_count_after,
            item.protected_stage_count_before,
            item.protected_stage_count_after
        );
        write_escaped_str(out, &item.reason);
        out.push_str(",highest_violation_level:");
        write_ron_opt_str(
            out,
            item.highest_violation_level
                .map(NarrativeQuestPolicyViolationLevel::as_str),
        );
        out.push_str(",risk_flags:");
        write_ron_risk_flags(out, &item.risk_flags);
        out.push_str(",forward_diff:");
        write_ron_diff_lines(out, &item.forward_diff);
        out.push_str(",rollback_preview:(inverse_op_kind:");
        write_escaped_str(out, item.rollback_preview.inverse_op_kind.as_str());
        out.push_str(",diff_lines:");
        write_ron_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",diff_digest_blake3:");
        write_escaped_str(out, &item.rollback_preview.diff_digest_blake3);
        out.push_str("),decision:");
        write_ron_decision(out, &item.decision);
        out.push_str(",item_digest_blake3:");
        write_escaped_str(out, &item.item_digest_blake3);
        out.push(')');
    }

    out.push_str("],annotations:[");
    for (idx, ann) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        write_escaped_str(out, &ann.annotation_id);
        out.push_str(",target_item_id:");
        write_ron_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",author:");
        write_escaped_str(out, &ann.author);
        out.push_str(",body:");
        write_escaped_str(out, &ann.body);
        let _ = write!(
            out,
            ",created_revision:{},updated_revision:{})",
            ann.created_revision, ann.updated_revision
        );
    }
    out.push_str("])\n");
}

/// Allocates and returns canonical LF-terminated RON for [`NarrativeQuestDeltaPatchView`].
#[must_use]
pub fn format_narrative_quest_delta_patch_view_ron(view: &NarrativeQuestDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_quest_delta_patch_view_ron_into(view, &mut out);
    out
}

// ============================================================================
// Strict Zero-Dependency JSON & RON Parser
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecFormat {
    Json,
    Ron,
}

struct StrictCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    fmt: CodecFormat,
}

impl<'a> StrictCursor<'a> {
    fn new(input: &'a str, fmt: CodecFormat) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            fmt,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), NarrativeQuestDeltaPatchCodecError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: format!("expected '{}', found '{}'", expected as char, b as char),
            }),
            None => Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof),
        }
    }

    fn expect_eof(&mut self) -> Result<(), NarrativeQuestDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "trailing characters after root value".to_owned(),
            })
        }
    }

    fn consume_literal(&mut self, lit: &str) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            let next_pos = self.pos + lit.len();
            let boundary = self
                .bytes
                .get(next_pos)
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
            if boundary {
                self.pos = next_pos;
                return true;
            }
        }
        false
    }

    fn parse_string(&mut self) -> Result<String, NarrativeQuestDeltaPatchCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof);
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
                            return Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof);
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid utf-8 in unicode escape".to_owned(),
                            })?;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            NarrativeQuestDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid hex in unicode escape".to_owned(),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            NarrativeQuestDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode scalar".to_owned(),
                            }
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    other => {
                        return Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                            offset: self.pos - 1,
                            message: format!("unsupported escape sequence '\\{}'", other as char),
                        });
                    }
                }
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                    NarrativeQuestDeltaPatchCodecError::Syntax {
                        offset: start,
                        message: "invalid utf-8 in string".to_owned(),
                    }
                })?;
                let Some(ch) = rest.chars().next() else {
                    return Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof);
                };
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof)
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeQuestDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected field identifier".to_owned(),
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: start,
                message: "invalid utf-8 identifier".to_owned(),
            })
    }

    fn parse_field_key(&mut self) -> Result<String, NarrativeQuestDeltaPatchCodecError> {
        match self.fmt {
            CodecFormat::Json => self.parse_string(),
            CodecFormat::Ron => self.parse_ident(),
        }
    }

    fn parse_bool(&mut self) -> Result<bool, NarrativeQuestDeltaPatchCodecError> {
        if self.consume_literal("true") {
            Ok(true)
        } else if self.consume_literal("false") {
            Ok(false)
        } else {
            Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "expected boolean".to_owned(),
            })
        }
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeQuestDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected unsigned integer".to_owned(),
            });
        }
        if let Some(&b) = self.bytes.get(self.pos)
            && matches!(b, b'.' | b'e' | b'E')
        {
            return Err(NarrativeQuestDeltaPatchCodecError::FloatingPointForbidden {
                offset: start,
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: start,
                message: "invalid integer bytes".to_owned(),
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
                offset: start,
                message: format!("invalid u64 literal: {slice}"),
            })
    }

    fn parse_u32(&mut self) -> Result<u32, NarrativeQuestDeltaPatchCodecError> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
            offset: self.pos,
            message: format!("u32 overflow: {v}"),
        })
    }

    fn parse_u16(&mut self) -> Result<u16, NarrativeQuestDeltaPatchCodecError> {
        let v = self.parse_u64()?;
        u16::try_from(v).map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
            offset: self.pos,
            message: format!("u16 overflow: {v}"),
        })
    }

    fn parse_usize(&mut self) -> Result<usize, NarrativeQuestDeltaPatchCodecError> {
        let v = self.parse_u64()?;
        usize::try_from(v).map_err(|_| NarrativeQuestDeltaPatchCodecError::Syntax {
            offset: self.pos,
            message: format!("usize overflow: {v}"),
        })
    }

    fn parse_opt_with<T, F>(
        &mut self,
        mut f: F,
    ) -> Result<Option<T>, NarrativeQuestDeltaPatchCodecError>
    where
        F: FnMut(&mut Self) -> Result<T, NarrativeQuestDeltaPatchCodecError>,
    {
        match self.fmt {
            CodecFormat::Json => {
                if self.consume_literal("null") {
                    Ok(None)
                } else {
                    Ok(Some(f(self)?))
                }
            }
            CodecFormat::Ron => {
                if self.consume_literal("None") {
                    Ok(None)
                } else if self.consume_literal("Some") {
                    self.expect_byte(b'(')?;
                    let val = f(self)?;
                    self.expect_byte(b')')?;
                    Ok(Some(val))
                } else {
                    Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected Some(...) or None".to_owned(),
                    })
                }
            }
        }
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, NarrativeQuestDeltaPatchCodecError> {
        self.parse_opt_with(Self::parse_string)
    }

    fn parse_list<T, F>(&mut self, mut f: F) -> Result<Vec<T>, NarrativeQuestDeltaPatchCodecError>
    where
        F: FnMut(&mut Self) -> Result<T, NarrativeQuestDeltaPatchCodecError>,
    {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(f(self)?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.fmt == CodecFormat::Ron && self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(b) => {
                    return Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: format!("expected ',' or ']', found '{}'", b as char),
                    });
                }
                None => return Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof),
            }
        }
        Ok(items)
    }

    fn parse_struct<F>(&mut self, mut on_field: F) -> Result<(), NarrativeQuestDeltaPatchCodecError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), NarrativeQuestDeltaPatchCodecError>,
    {
        let (open, close) = match self.fmt {
            CodecFormat::Json => (b'{', b'}'),
            CodecFormat::Ron => (b'(', b')'),
        };
        self.expect_byte(open)?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_field_key()?;
            if !seen.insert(key.clone()) {
                return Err(NarrativeQuestDeltaPatchCodecError::DuplicateField { field: key });
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.fmt == CodecFormat::Ron && self.peek() == Some(close) {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    break;
                }
                Some(b) => {
                    return Err(NarrativeQuestDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: format!(
                            "expected ',' or '{}', found '{}'",
                            close as char, b as char
                        ),
                    });
                }
                None => return Err(NarrativeQuestDeltaPatchCodecError::UnexpectedEof),
            }
        }
        Ok(())
    }
}

fn require_field<T>(
    v: Option<T>,
    field: &'static str,
) -> Result<T, NarrativeQuestDeltaPatchCodecError> {
    v.ok_or(NarrativeQuestDeltaPatchCodecError::MissingField { field })
}

fn parse_enum<T>(
    c: &mut StrictCursor<'_>,
    enum_name: &'static str,
    f: fn(&str) -> Option<T>,
) -> Result<T, NarrativeQuestDeltaPatchCodecError> {
    let raw = c.parse_string()?;
    f(&raw).ok_or(NarrativeQuestDeltaPatchCodecError::InvalidEnumVariant {
        enum_name,
        value: raw,
    })
}

fn parse_decision(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaDecisionStateView, NarrativeQuestDeltaPatchCodecError> {
    let mut status = None;
    let mut phase = None;
    let mut pending_verdict = None;
    let mut pending_actor = None;
    let mut pending_note = None;
    let mut pending_confirm_token = None;
    let mut committed_verdict = None;
    let mut committed_actor = None;
    let mut committed_note = None;
    let mut committed_revision = None;

    c.parse_struct(|cur, key| match key {
        "status" => {
            status = Some(parse_enum(
                cur,
                "NarrativeQuestReviewStatus",
                NarrativeQuestReviewStatus::from_str_strict,
            )?);
            Ok(())
        }
        "phase" => {
            phase = Some(parse_enum(
                cur,
                "NarrativeQuestReviewPhase",
                NarrativeQuestReviewPhase::from_str_strict,
            )?);
            Ok(())
        }
        "pending_verdict" => {
            pending_verdict = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestReviewVerdict",
                    NarrativeQuestReviewVerdict::from_str_strict,
                )
            })?);
            Ok(())
        }
        "pending_actor" => {
            pending_actor = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "pending_note" => {
            pending_note = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "pending_confirm_token" => {
            pending_confirm_token = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "committed_verdict" => {
            committed_verdict = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestReviewVerdict",
                    NarrativeQuestReviewVerdict::from_str_strict,
                )
            })?);
            Ok(())
        }
        "committed_actor" => {
            committed_actor = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "committed_note" => {
            committed_note = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "committed_revision" => {
            committed_revision = Some(cur.parse_opt_with(StrictCursor::parse_u64)?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(NarrativeQuestDeltaDecisionStateView {
        status: require_field(status, "status")?,
        phase: require_field(phase, "phase")?,
        pending_verdict: require_field(pending_verdict, "pending_verdict")?,
        pending_actor: require_field(pending_actor, "pending_actor")?,
        pending_note: require_field(pending_note, "pending_note")?,
        pending_confirm_token: require_field(pending_confirm_token, "pending_confirm_token")?,
        committed_verdict: require_field(committed_verdict, "committed_verdict")?,
        committed_actor: require_field(committed_actor, "committed_actor")?,
        committed_note: require_field(committed_note, "committed_note")?,
        committed_revision: require_field(committed_revision, "committed_revision")?,
    })
}

fn parse_risk_flag(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestRiskFlagView, NarrativeQuestDeltaPatchCodecError> {
    let mut kind = None;
    let mut level = None;
    let mut detail = None;
    c.parse_struct(|cur, key| match key {
        "kind" => {
            kind = Some(parse_enum(
                cur,
                "NarrativeQuestRiskKind",
                NarrativeQuestRiskKind::from_str_strict,
            )?);
            Ok(())
        }
        "level" => {
            level = Some(parse_enum(
                cur,
                "NarrativeQuestPolicyViolationLevel",
                NarrativeQuestPolicyViolationLevel::from_str_strict,
            )?);
            Ok(())
        }
        "detail" => {
            detail = Some(cur.parse_string()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(NarrativeQuestRiskFlagView {
        kind: require_field(kind, "kind")?,
        level: require_field(level, "level")?,
        detail: require_field(detail, "detail")?,
    })
}

fn parse_diff_line(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDiffLineView, NarrativeQuestDeltaPatchCodecError> {
    let mut kind = None;
    let mut field_path = None;
    let mut before_value = None;
    let mut after_value = None;
    c.parse_struct(|cur, key| match key {
        "kind" => {
            kind = Some(parse_enum(
                cur,
                "NarrativeQuestDiffLineKind",
                NarrativeQuestDiffLineKind::from_str_strict,
            )?);
            Ok(())
        }
        "field_path" => {
            field_path = Some(cur.parse_string()?);
            Ok(())
        }
        "before_value" => {
            before_value = Some(cur.parse_string()?);
            Ok(())
        }
        "after_value" => {
            after_value = Some(cur.parse_string()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(NarrativeQuestDiffLineView {
        kind: require_field(kind, "kind")?,
        field_path: require_field(field_path, "field_path")?,
        before_value: require_field(before_value, "before_value")?,
        after_value: require_field(after_value, "after_value")?,
    })
}

fn parse_group_summary(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaGroupSummaryView, NarrativeQuestDeltaPatchCodecError> {
    let mut group_key = None;
    let mut total_count = None;
    let mut blocking_count = None;
    let mut warning_count = None;
    let mut approved_count = None;
    let mut rejected_count = None;
    let mut rolled_back_count = None;
    let mut reviewed_ratio_bps = None;
    c.parse_struct(|cur, key| match key {
        "group_key" => {
            group_key = Some(cur.parse_string()?);
            Ok(())
        }
        "total_count" => {
            total_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "blocking_count" => {
            blocking_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "warning_count" => {
            warning_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "approved_count" => {
            approved_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "rejected_count" => {
            rejected_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "rolled_back_count" => {
            rolled_back_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "reviewed_ratio_bps" => {
            reviewed_ratio_bps = Some(cur.parse_u16()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(NarrativeQuestDeltaGroupSummaryView {
        group_key: require_field(group_key, "group_key")?,
        total_count: require_field(total_count, "total_count")?,
        blocking_count: require_field(blocking_count, "blocking_count")?,
        warning_count: require_field(warning_count, "warning_count")?,
        approved_count: require_field(approved_count, "approved_count")?,
        rejected_count: require_field(rejected_count, "rejected_count")?,
        rolled_back_count: require_field(rolled_back_count, "rolled_back_count")?,
        reviewed_ratio_bps: require_field(reviewed_ratio_bps, "reviewed_ratio_bps")?,
    })
}

fn parse_batch_summary(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaBatchSummaryView, NarrativeQuestDeltaPatchCodecError> {
    let mut patch_id = None;
    let mut sequence = None;
    let mut workspace_id = None;
    let mut base_revision = None;
    let mut target_revision = None;
    let mut base_default_locale = None;
    let mut target_default_locale = None;
    let mut author = None;
    let mut reason = None;
    let mut payload_blake3_hex = None;
    let mut content_blake3_hex = None;
    let mut payload_digest_valid = None;
    let mut content_digest_valid = None;
    let mut batch_digest_blake3 = None;
    let mut total_item_count = None;
    let mut quest_record_count = None;
    let mut policy_change_count = None;
    let mut locale_change_count = None;
    let mut blocking_item_count = None;
    let mut warning_item_count = None;
    let mut clean_item_count = None;
    let mut pending_item_count = None;
    let mut approved_item_count = None;
    let mut rejected_item_count = None;
    let mut deferred_item_count = None;
    let mut rolled_back_item_count = None;
    let mut blocking_ratio_bps = None;
    let mut warning_ratio_bps = None;
    let mut reviewed_ratio_bps = None;
    let mut integrity_coverage_bps = None;
    let mut batch_review_status = None;
    let mut batch_decision = None;
    let mut batch_risk_flags = None;
    let mut group_summaries = None;
    let mut approval_notes = None;

    c.parse_struct(|cur, key| match key {
        "patch_id" => {
            patch_id = Some(cur.parse_string()?);
            Ok(())
        }
        "sequence" => {
            sequence = Some(cur.parse_u64()?);
            Ok(())
        }
        "workspace_id" => {
            workspace_id = Some(cur.parse_string()?);
            Ok(())
        }
        "base_revision" => {
            base_revision = Some(cur.parse_u64()?);
            Ok(())
        }
        "target_revision" => {
            target_revision = Some(cur.parse_u64()?);
            Ok(())
        }
        "base_default_locale" => {
            base_default_locale = Some(cur.parse_string()?);
            Ok(())
        }
        "target_default_locale" => {
            target_default_locale = Some(cur.parse_string()?);
            Ok(())
        }
        "author" => {
            author = Some(cur.parse_string()?);
            Ok(())
        }
        "reason" => {
            reason = Some(cur.parse_string()?);
            Ok(())
        }
        "payload_blake3_hex" => {
            payload_blake3_hex = Some(cur.parse_string()?);
            Ok(())
        }
        "content_blake3_hex" => {
            content_blake3_hex = Some(cur.parse_string()?);
            Ok(())
        }
        "payload_digest_valid" => {
            payload_digest_valid = Some(cur.parse_bool()?);
            Ok(())
        }
        "content_digest_valid" => {
            content_digest_valid = Some(cur.parse_bool()?);
            Ok(())
        }
        "batch_digest_blake3" => {
            batch_digest_blake3 = Some(cur.parse_string()?);
            Ok(())
        }
        "total_item_count" => {
            total_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "quest_record_count" => {
            quest_record_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "policy_change_count" => {
            policy_change_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "locale_change_count" => {
            locale_change_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "blocking_item_count" => {
            blocking_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "warning_item_count" => {
            warning_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "clean_item_count" => {
            clean_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "pending_item_count" => {
            pending_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "approved_item_count" => {
            approved_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "rejected_item_count" => {
            rejected_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "deferred_item_count" => {
            deferred_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "rolled_back_item_count" => {
            rolled_back_item_count = Some(cur.parse_u32()?);
            Ok(())
        }
        "blocking_ratio_bps" => {
            blocking_ratio_bps = Some(cur.parse_u16()?);
            Ok(())
        }
        "warning_ratio_bps" => {
            warning_ratio_bps = Some(cur.parse_u16()?);
            Ok(())
        }
        "reviewed_ratio_bps" => {
            reviewed_ratio_bps = Some(cur.parse_u16()?);
            Ok(())
        }
        "integrity_coverage_bps" => {
            integrity_coverage_bps = Some(cur.parse_u16()?);
            Ok(())
        }
        "batch_review_status" => {
            batch_review_status = Some(parse_enum(
                cur,
                "NarrativeQuestReviewStatus",
                NarrativeQuestReviewStatus::from_str_strict,
            )?);
            Ok(())
        }
        "batch_decision" => {
            batch_decision = Some(parse_decision(cur)?);
            Ok(())
        }
        "batch_risk_flags" => {
            batch_risk_flags = Some(cur.parse_list(parse_risk_flag)?);
            Ok(())
        }
        "group_summaries" => {
            group_summaries = Some(cur.parse_list(parse_group_summary)?);
            Ok(())
        }
        "approval_notes" => {
            approval_notes = Some(cur.parse_list(StrictCursor::parse_string)?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(NarrativeQuestDeltaBatchSummaryView {
        patch_id: require_field(patch_id, "patch_id")?,
        sequence: require_field(sequence, "sequence")?,
        workspace_id: require_field(workspace_id, "workspace_id")?,
        base_revision: require_field(base_revision, "base_revision")?,
        target_revision: require_field(target_revision, "target_revision")?,
        base_default_locale: require_field(base_default_locale, "base_default_locale")?,
        target_default_locale: require_field(target_default_locale, "target_default_locale")?,
        author: require_field(author, "author")?,
        reason: require_field(reason, "reason")?,
        payload_blake3_hex: require_field(payload_blake3_hex, "payload_blake3_hex")?,
        content_blake3_hex: require_field(content_blake3_hex, "content_blake3_hex")?,
        payload_digest_valid: require_field(payload_digest_valid, "payload_digest_valid")?,
        content_digest_valid: require_field(content_digest_valid, "content_digest_valid")?,
        batch_digest_blake3: require_field(batch_digest_blake3, "batch_digest_blake3")?,
        total_item_count: require_field(total_item_count, "total_item_count")?,
        quest_record_count: require_field(quest_record_count, "quest_record_count")?,
        policy_change_count: require_field(policy_change_count, "policy_change_count")?,
        locale_change_count: require_field(locale_change_count, "locale_change_count")?,
        blocking_item_count: require_field(blocking_item_count, "blocking_item_count")?,
        warning_item_count: require_field(warning_item_count, "warning_item_count")?,
        clean_item_count: require_field(clean_item_count, "clean_item_count")?,
        pending_item_count: require_field(pending_item_count, "pending_item_count")?,
        approved_item_count: require_field(approved_item_count, "approved_item_count")?,
        rejected_item_count: require_field(rejected_item_count, "rejected_item_count")?,
        deferred_item_count: require_field(deferred_item_count, "deferred_item_count")?,
        rolled_back_item_count: require_field(rolled_back_item_count, "rolled_back_item_count")?,
        blocking_ratio_bps: require_field(blocking_ratio_bps, "blocking_ratio_bps")?,
        warning_ratio_bps: require_field(warning_ratio_bps, "warning_ratio_bps")?,
        reviewed_ratio_bps: require_field(reviewed_ratio_bps, "reviewed_ratio_bps")?,
        integrity_coverage_bps: require_field(integrity_coverage_bps, "integrity_coverage_bps")?,
        batch_review_status: require_field(batch_review_status, "batch_review_status")?,
        batch_decision: require_field(batch_decision, "batch_decision")?,
        batch_risk_flags: require_field(batch_risk_flags, "batch_risk_flags")?,
        group_summaries: require_field(group_summaries, "group_summaries")?,
        approval_notes: require_field(approval_notes, "approval_notes")?,
    })
}

fn parse_filter(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaFilter, NarrativeQuestDeltaPatchCodecError> {
    let mut item_kind = None;
    let mut op_kind = None;
    let mut protection = None;
    let mut review_status = None;
    let mut min_violation_level = None;
    let mut only_blocking = None;
    let mut only_with_risks = None;
    let mut search_query = None;

    c.parse_struct(|cur, key| match key {
        "item_kind" => {
            item_kind = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestDeltaItemKind",
                    NarrativeQuestDeltaItemKind::from_str_strict,
                )
            })?);
            Ok(())
        }
        "op_kind" => {
            op_kind = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestDeltaOpKind",
                    NarrativeQuestDeltaOpKind::from_str_strict,
                )
            })?);
            Ok(())
        }
        "protection" => {
            protection = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestProtectionPolicy",
                    NarrativeQuestProtectionPolicy::from_str_strict,
                )
            })?);
            Ok(())
        }
        "review_status" => {
            review_status = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestReviewStatus",
                    NarrativeQuestReviewStatus::from_str_strict,
                )
            })?);
            Ok(())
        }
        "min_violation_level" => {
            min_violation_level = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestPolicyViolationLevel",
                    NarrativeQuestPolicyViolationLevel::from_str_strict,
                )
            })?);
            Ok(())
        }
        "only_blocking" => {
            only_blocking = Some(cur.parse_bool()?);
            Ok(())
        }
        "only_with_risks" => {
            only_with_risks = Some(cur.parse_bool()?);
            Ok(())
        }
        "search_query" => {
            search_query = Some(cur.parse_string()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(NarrativeQuestDeltaFilter {
        item_kind: require_field(item_kind, "item_kind")?,
        op_kind: require_field(op_kind, "op_kind")?,
        protection: require_field(protection, "protection")?,
        review_status: require_field(review_status, "review_status")?,
        min_violation_level: require_field(min_violation_level, "min_violation_level")?,
        only_blocking: require_field(only_blocking, "only_blocking")?,
        only_with_risks: require_field(only_with_risks, "only_with_risks")?,
        search_query: require_field(search_query, "search_query")?,
    })
}

fn parse_rollback_preview(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestRollbackPreviewView, NarrativeQuestDeltaPatchCodecError> {
    let mut inverse_op_kind = None;
    let mut diff_lines = None;
    let mut diff_digest_blake3 = None;
    c.parse_struct(|cur, key| match key {
        "inverse_op_kind" => {
            inverse_op_kind = Some(parse_enum(
                cur,
                "NarrativeQuestDeltaOpKind",
                NarrativeQuestDeltaOpKind::from_str_strict,
            )?);
            Ok(())
        }
        "diff_lines" => {
            diff_lines = Some(cur.parse_list(parse_diff_line)?);
            Ok(())
        }
        "diff_digest_blake3" => {
            diff_digest_blake3 = Some(cur.parse_string()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(NarrativeQuestRollbackPreviewView {
        inverse_op_kind: require_field(inverse_op_kind, "inverse_op_kind")?,
        diff_lines: require_field(diff_lines, "diff_lines")?,
        diff_digest_blake3: require_field(diff_digest_blake3, "diff_digest_blake3")?,
    })
}

fn parse_item_view(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaItemView, NarrativeQuestDeltaPatchCodecError> {
    let mut item_id = None;
    let mut item_kind = None;
    let mut op_kind = None;
    let mut quest_id = None;
    let mut protection = None;
    let mut stage_count_before = None;
    let mut stage_count_after = None;
    let mut protected_stage_count_before = None;
    let mut protected_stage_count_after = None;
    let mut reason = None;
    let mut highest_violation_level = None;
    let mut risk_flags = None;
    let mut forward_diff = None;
    let mut rollback_preview = None;
    let mut decision = None;
    let mut item_digest_blake3 = None;

    c.parse_struct(|cur, key| match key {
        "item_id" => {
            item_id = Some(cur.parse_string()?);
            Ok(())
        }
        "item_kind" => {
            item_kind = Some(parse_enum(
                cur,
                "NarrativeQuestDeltaItemKind",
                NarrativeQuestDeltaItemKind::from_str_strict,
            )?);
            Ok(())
        }
        "op_kind" => {
            op_kind = Some(parse_enum(
                cur,
                "NarrativeQuestDeltaOpKind",
                NarrativeQuestDeltaOpKind::from_str_strict,
            )?);
            Ok(())
        }
        "quest_id" => {
            quest_id = Some(cur.parse_string()?);
            Ok(())
        }
        "protection" => {
            protection = Some(parse_enum(
                cur,
                "NarrativeQuestProtectionPolicy",
                NarrativeQuestProtectionPolicy::from_str_strict,
            )?);
            Ok(())
        }
        "stage_count_before" => {
            stage_count_before = Some(cur.parse_u32()?);
            Ok(())
        }
        "stage_count_after" => {
            stage_count_after = Some(cur.parse_u32()?);
            Ok(())
        }
        "protected_stage_count_before" => {
            protected_stage_count_before = Some(cur.parse_u32()?);
            Ok(())
        }
        "protected_stage_count_after" => {
            protected_stage_count_after = Some(cur.parse_u32()?);
            Ok(())
        }
        "reason" => {
            reason = Some(cur.parse_string()?);
            Ok(())
        }
        "highest_violation_level" => {
            highest_violation_level = Some(cur.parse_opt_with(|cc| {
                parse_enum(
                    cc,
                    "NarrativeQuestPolicyViolationLevel",
                    NarrativeQuestPolicyViolationLevel::from_str_strict,
                )
            })?);
            Ok(())
        }
        "risk_flags" => {
            risk_flags = Some(cur.parse_list(parse_risk_flag)?);
            Ok(())
        }
        "forward_diff" => {
            forward_diff = Some(cur.parse_list(parse_diff_line)?);
            Ok(())
        }
        "rollback_preview" => {
            rollback_preview = Some(parse_rollback_preview(cur)?);
            Ok(())
        }
        "decision" => {
            decision = Some(parse_decision(cur)?);
            Ok(())
        }
        "item_digest_blake3" => {
            item_digest_blake3 = Some(cur.parse_string()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(NarrativeQuestDeltaItemView {
        item_id: require_field(item_id, "item_id")?,
        item_kind: require_field(item_kind, "item_kind")?,
        op_kind: require_field(op_kind, "op_kind")?,
        quest_id: require_field(quest_id, "quest_id")?,
        protection: require_field(protection, "protection")?,
        stage_count_before: require_field(stage_count_before, "stage_count_before")?,
        stage_count_after: require_field(stage_count_after, "stage_count_after")?,
        protected_stage_count_before: require_field(
            protected_stage_count_before,
            "protected_stage_count_before",
        )?,
        protected_stage_count_after: require_field(
            protected_stage_count_after,
            "protected_stage_count_after",
        )?,
        reason: require_field(reason, "reason")?,
        highest_violation_level: require_field(highest_violation_level, "highest_violation_level")?,
        risk_flags: require_field(risk_flags, "risk_flags")?,
        forward_diff: require_field(forward_diff, "forward_diff")?,
        rollback_preview: require_field(rollback_preview, "rollback_preview")?,
        decision: require_field(decision, "decision")?,
        item_digest_blake3: require_field(item_digest_blake3, "item_digest_blake3")?,
    })
}

fn parse_annotation_view(
    c: &mut StrictCursor<'_>,
) -> Result<NarrativeQuestDeltaAnnotationView, NarrativeQuestDeltaPatchCodecError> {
    let mut annotation_id = None;
    let mut target_item_id = None;
    let mut author = None;
    let mut body = None;
    let mut created_revision = None;
    let mut updated_revision = None;

    c.parse_struct(|cur, key| match key {
        "annotation_id" => {
            annotation_id = Some(cur.parse_string()?);
            Ok(())
        }
        "target_item_id" => {
            target_item_id = Some(cur.parse_opt_string()?);
            Ok(())
        }
        "author" => {
            author = Some(cur.parse_string()?);
            Ok(())
        }
        "body" => {
            body = Some(cur.parse_string()?);
            Ok(())
        }
        "created_revision" => {
            created_revision = Some(cur.parse_u64()?);
            Ok(())
        }
        "updated_revision" => {
            updated_revision = Some(cur.parse_u64()?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(NarrativeQuestDeltaAnnotationView {
        annotation_id: require_field(annotation_id, "annotation_id")?,
        target_item_id: require_field(target_item_id, "target_item_id")?,
        author: require_field(author, "author")?,
        body: require_field(body, "body")?,
        created_revision: require_field(created_revision, "created_revision")?,
        updated_revision: require_field(updated_revision, "updated_revision")?,
    })
}

fn parse_view_strict(
    input: &str,
    fmt: CodecFormat,
) -> Result<NarrativeQuestDeltaPatchView, NarrativeQuestDeltaPatchCodecError> {
    let mut cur = StrictCursor::new(input, fmt);
    let mut schema_version = None;
    let mut view_revision = None;
    let mut state_digest_blake3 = None;
    let mut view_digest_blake3 = None;
    let mut batch_summary = None;
    let mut filter = None;
    let mut sort_order = None;
    let mut page = None;
    let mut page_size = None;
    let mut total_filtered_items = None;
    let mut total_pages = None;
    let mut selected_item_id = None;
    let mut items = None;
    let mut annotations = None;

    cur.parse_struct(|c, key| match key {
        "schema_version" => {
            schema_version = Some(c.parse_u32()?);
            Ok(())
        }
        "view_revision" => {
            view_revision = Some(c.parse_u64()?);
            Ok(())
        }
        "state_digest_blake3" => {
            state_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        "view_digest_blake3" => {
            view_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        "batch_summary" => {
            batch_summary = Some(parse_batch_summary(c)?);
            Ok(())
        }
        "filter" => {
            filter = Some(parse_filter(c)?);
            Ok(())
        }
        "sort_order" => {
            sort_order = Some(parse_enum(
                c,
                "NarrativeQuestDeltaSortOrder",
                NarrativeQuestDeltaSortOrder::from_str_strict,
            )?);
            Ok(())
        }
        "page" => {
            page = Some(c.parse_usize()?);
            Ok(())
        }
        "page_size" => {
            page_size = Some(c.parse_usize()?);
            Ok(())
        }
        "total_filtered_items" => {
            total_filtered_items = Some(c.parse_usize()?);
            Ok(())
        }
        "total_pages" => {
            total_pages = Some(c.parse_usize()?);
            Ok(())
        }
        "selected_item_id" => {
            selected_item_id = Some(c.parse_opt_string()?);
            Ok(())
        }
        "items" => {
            items = Some(c.parse_list(parse_item_view)?);
            Ok(())
        }
        "annotations" => {
            annotations = Some(c.parse_list(parse_annotation_view)?);
            Ok(())
        }
        other => Err(NarrativeQuestDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    cur.expect_eof()?;

    let schema_version = require_field(schema_version, "schema_version")?;
    if schema_version != NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION {
        return Err(
            NarrativeQuestDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION,
                actual: schema_version,
            },
        );
    }

    let view = NarrativeQuestDeltaPatchView {
        schema_version,
        view_revision: require_field(view_revision, "view_revision")?,
        state_digest_blake3: require_field(state_digest_blake3, "state_digest_blake3")?,
        view_digest_blake3: require_field(view_digest_blake3, "view_digest_blake3")?,
        batch_summary: require_field(batch_summary, "batch_summary")?,
        filter: require_field(filter, "filter")?,
        sort_order: require_field(sort_order, "sort_order")?,
        page: require_field(page, "page")?,
        page_size: require_field(page_size, "page_size")?,
        total_filtered_items: require_field(total_filtered_items, "total_filtered_items")?,
        total_pages: require_field(total_pages, "total_pages")?,
        selected_item_id: require_field(selected_item_id, "selected_item_id")?,
        items: require_field(items, "items")?,
        annotations: require_field(annotations, "annotations")?,
    };

    let computed = compute_narrative_quest_delta_view_digest(&view);
    if view.view_digest_blake3 != computed {
        return Err(NarrativeQuestDeltaPatchCodecError::ViewDigestMismatch {
            claimed: view.view_digest_blake3,
            computed,
        });
    }
    Ok(view)
}

/// Strictly parses a canonical JSON representation of [`NarrativeQuestDeltaPatchView`].
pub fn parse_narrative_quest_delta_patch_view_json_strict(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchView, NarrativeQuestDeltaPatchCodecError> {
    parse_view_strict(input, CodecFormat::Json)
}

/// Strictly parses a canonical RON representation of [`NarrativeQuestDeltaPatchView`].
pub fn parse_narrative_quest_delta_patch_view_ron_strict(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchView, NarrativeQuestDeltaPatchCodecError> {
    parse_view_strict(input, CodecFormat::Ron)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN).collect()
    }

    fn stage(
        stage_id: &str,
        kind: NarrativeQuestDeltaStageKind,
        targets: &[&str],
        protected_milestone: bool,
    ) -> NarrativeQuestStageState {
        NarrativeQuestStageState {
            stage_id: stage_id.to_owned(),
            kind,
            title_loc_key: format!("quest.stage.{stage_id}.title"),
            journal_loc_key: format!("quest.stage.{stage_id}.journal"),
            objective_count: 1,
            transition_targets: targets.iter().map(|s| (*s).to_owned()).collect(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            protected_milestone,
            tags: BTreeSet::from(["chapter1".to_owned()]),
        }
    }

    fn quest_record(
        quest_id: &str,
        protection: NarrativeQuestProtectionPolicy,
    ) -> NarrativeQuestRecordState {
        let mut stages = BTreeMap::new();
        stages.insert(
            "start".to_owned(),
            stage(
                "start",
                NarrativeQuestDeltaStageKind::Start,
                &["done"],
                false,
            ),
        );
        stages.insert(
            "done".to_owned(),
            stage("done", NarrativeQuestDeltaStageKind::Completed, &[], true),
        );
        NarrativeQuestRecordState {
            quest_id: quest_id.to_owned(),
            title_loc_key: format!("quest.{quest_id}.title"),
            summary_loc_key: format!("quest.{quest_id}.summary"),
            protection,
            entry_stage_id: "start".to_owned(),
            protected_stage_ids: BTreeSet::new(),
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::from(["xp.100".to_owned()]),
            tags: BTreeSet::from(["side".to_owned()]),
            metadata: BTreeMap::from([("arc".to_owned(), "prologue".to_owned())]),
            stages,
        }
    }

    fn seal(mut batch: NarrativeQuestDeltaPatchBatchInput) -> NarrativeQuestDeltaPatchBatchInput {
        let payload = compute_narrative_quest_delta_payload_blake3_hex(&batch);
        let content = compute_narrative_quest_delta_content_blake3_hex(&batch, &payload);
        batch.payload_blake3_hex = payload;
        batch.content_blake3_hex = content;
        batch
    }

    fn sample_batch() -> NarrativeQuestDeltaPatchBatchInput {
        seal(NarrativeQuestDeltaPatchBatchInput {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            patch_id: "nqdp-001".to_owned(),
            sequence: 7,
            workspace_id: "ws-story".to_owned(),
            base_revision: 10,
            target_revision: 11,
            expected_base_revision: Some(10),
            base_default_locale: "en-US".to_owned(),
            target_default_locale: "en-US".to_owned(),
            base_snapshot_blake3_hex: hex64('a'),
            expected_base_snapshot_blake3_hex: Some(hex64('a')),
            target_snapshot_blake3_hex: hex64('b'),
            previous_snapshot_blake3_hex: Some(hex64('9')),
            author: "writer-lead".to_owned(),
            reason: "add prologue side quest".to_owned(),
            approval_token: Some("tok-ok".to_owned()),
            approval_notes: vec!["note-2".to_owned(), "note-1".to_owned()],
            approval_policy: NarrativeQuestDeltaApprovalPolicy::default(),
            items: vec![NarrativeQuestDeltaItemInput {
                item_id: "quest:side.01".to_owned(),
                item_kind: NarrativeQuestDeltaItemKind::QuestRecord,
                op_kind: NarrativeQuestDeltaOpKind::Add,
                quest_id: "side.01".to_owned(),
                before_quest: None,
                after_quest: Some(quest_record(
                    "side.01",
                    NarrativeQuestProtectionPolicy::Standard,
                )),
                before_value: None,
                after_value: None,
                override_approved: false,
                requires_approval_token: false,
                approval_token: None,
                reason: "introduce side quest".to_owned(),
            }],
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        })
    }

    #[test]
    fn dual_layer_blake3_tamper_blocks_approval() {
        let mut batch = sample_batch();
        batch.payload_blake3_hex = hex64('f');
        let mut vm = NarrativeQuestDeltaPatchViewModel::from_batch(&batch);
        let view = vm.view();
        assert!(!view.batch_summary.payload_digest_valid);
        assert!(!view.batch_summary.content_digest_valid);
        assert_eq!(view.batch_summary.integrity_coverage_bps, 0);
        assert!(
            view.batch_summary
                .batch_risk_flags
                .iter()
                .any(|f| f.kind == NarrativeQuestRiskKind::PayloadDigestMismatch)
        );

        let err = vm.dispatch(NarrativeQuestDeltaPatchAction::RequestBatchDecision {
            verdict: NarrativeQuestReviewVerdict::Approve,
            actor: "lead".to_owned(),
            note: "approve".to_owned(),
            expected_view_revision: vm.view_revision(),
        });
        assert!(matches!(
            err,
            Err(NarrativeQuestDeltaPatchError::BlockingBatchCannotBeApproved { .. })
        ));
    }

    #[test]
    fn token_replay_and_cancel_invalidation_rejected() {
        let mut vm = NarrativeQuestDeltaPatchViewModel::from_batch(&sample_batch());
        let req = vm
            .dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
                item_id: "quest:side.01".to_owned(),
                verdict: NarrativeQuestReviewVerdict::Approve,
                actor: "reviewer".to_owned(),
                note: "lgtm".to_owned(),
                expected_view_revision: vm.view_revision(),
            })
            .expect("request approve");
        let token = match &req.intents[0] {
            NarrativeQuestDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
                confirm_token.clone()
            }
            other => panic!("unexpected intent: {other:?}"),
        };

        vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
            item_id: "quest:side.01".to_owned(),
            confirm_token: token.clone(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("confirm approve");

        let replay = vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
            item_id: "quest:side.01".to_owned(),
            confirm_token: token,
            expected_view_revision: vm.view_revision(),
        });
        assert!(matches!(
            replay,
            Err(NarrativeQuestDeltaPatchError::TokenAlreadyConsumed { .. })
        ));
    }

    #[test]
    fn json_and_ron_lf_roundtrip_strict() {
        let vm = NarrativeQuestDeltaPatchViewModel::from_batch(&sample_batch());
        let view = vm.view();
        let json = format_narrative_quest_delta_patch_view_json(&view);
        let ron = format_narrative_quest_delta_patch_view_ron(&view);
        assert!(json.ends_with('\n') && !json.contains('\r'));
        assert!(ron.ends_with('\n') && !ron.contains('\r'));
        assert_eq!(
            parse_narrative_quest_delta_patch_view_json_strict(&json).expect("json"),
            view
        );
        assert_eq!(
            parse_narrative_quest_delta_patch_view_ron_strict(&ron).expect("ron"),
            view
        );
    }
}
