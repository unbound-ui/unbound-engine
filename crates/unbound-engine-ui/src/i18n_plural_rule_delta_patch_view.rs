//! Headless, pure data-driven UI ViewModel for I18n Plural Rule & Placeholder Contract Delta Patches.
//!
//! Zero external dependencies beyond `unbound_engine_core` and `std`; uses `BTreeMap` / `BTreeSet`
//! throughout for deterministic ordering, permutation-invariant BLAKE3 digests, two-phase BLAKE3
//! confirmation state machine, annotation CRUD, forward/reverse diff previews, batch rollback
//! rehearsal, cross-version view diffing, LF-only text summary, and strict JSON/RON codecs with
//! buffer-reusing `*_into` writers.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// Schema version for `I18nPluralRuleDeltaPatchView` exports and strict parsers.
pub const I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION: u32 = 1;

/// Expected lowercase hexadecimal length of a BLAKE3 256-bit digest.
pub const I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_HEX_LEN: usize = 64;

/// Basis-point scale (100.00% = 10_000) for integer integrity coverage reporting.
pub const I18N_PLURAL_RULE_DELTA_PATCH_BPS_SCALE: u32 = 10_000;

/// Default number of items per page in paginated views.
pub const I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_PAGE_SIZE: u32 = 25;

/// Minimum allowed length for an approval token.
pub const I18N_PLURAL_RULE_APPROVAL_TOKEN_MIN_LEN: usize = 8;

/// Maximum allowed length for an approval token.
pub const I18N_PLURAL_RULE_APPROVAL_TOKEN_MAX_LEN: usize = 128;

const PAYLOAD_DIGEST_DOMAIN: &str = "unbound_engine_ui::i18n_plural_rule_delta_patch_payload_v1";
const CONTENT_DIGEST_DOMAIN: &str = "unbound_engine_ui::i18n_plural_rule_delta_patch_content_v1";
const AUDIT_HASH_DOMAIN: &str = "unbound_engine_ui::i18n_plural_rule_delta_patch_audit_v1";
const ITEM_DIGEST_DOMAIN: &str = "unbound_engine_ui::i18n_plural_rule_delta_patch_item_v1";
const VIEW_DIGEST_DOMAIN: &str = "unbound_engine_ui::i18n_plural_rule_delta_patch_view_v1";
const CONFIRM_TOKEN_DOMAIN: &str =
    "unbound_engine_ui::i18n_plural_rule_delta_patch_confirm_token_v1";
const VERSION_DIFF_DIGEST_DOMAIN: &str =
    "unbound_engine_ui::i18n_plural_rule_delta_patch_version_diff_v1";
const ROLLBACK_REHEARSAL_DIGEST_DOMAIN: &str =
    "unbound_engine_ui::i18n_plural_rule_delta_patch_rollback_rehearsal_v1";

// ============================================================================
// Core Domain Enums
// ============================================================================

/// CLDR plural rule category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl I18nPluralCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "Zero",
            Self::One => "One",
            Self::Two => "Two",
            Self::Few => "Few",
            Self::Many => "Many",
            Self::Other => "Other",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Zero" | "zero" => Some(Self::Zero),
            "One" | "one" => Some(Self::One),
            "Two" | "two" => Some(Self::Two),
            "Few" | "few" => Some(Self::Few),
            "Many" | "many" => Some(Self::Many),
            "Other" | "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// Named placeholder value type constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralPlaceholderType {
    String,
    Int,
    Uint,
    FixedDecimal,
    Identifier,
    LocaleTag,
}

impl I18nPluralPlaceholderType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Int => "Int",
            Self::Uint => "Uint",
            Self::FixedDecimal => "FixedDecimal",
            Self::Identifier => "Identifier",
            Self::LocaleTag => "LocaleTag",
        }
    }

    #[must_use]
    pub const fn is_plural_compatible(self) -> bool {
        matches!(self, Self::Int | Self::Uint)
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "String" => Some(Self::String),
            "Int" => Some(Self::Int),
            "Uint" => Some(Self::Uint),
            "FixedDecimal" => Some(Self::FixedDecimal),
            "Identifier" => Some(Self::Identifier),
            "LocaleTag" => Some(Self::LocaleTag),
            _ => None,
        }
    }
}

/// Delta operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl I18nPluralRuleDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Add => Self::Remove,
            Self::Update => Self::Update,
            Self::Remove => Self::Add,
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// Target item kind inside an i18n plural rule & placeholder contract delta patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaItemKind {
    BaseLocale,
    ProtectedKeyPrefix,
    LocalePluralRule,
    PlaceholderContract,
    Metadata,
}

impl I18nPluralRuleDeltaItemKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseLocale => "BaseLocale",
            Self::ProtectedKeyPrefix => "ProtectedKeyPrefix",
            Self::LocalePluralRule => "LocalePluralRule",
            Self::PlaceholderContract => "PlaceholderContract",
            Self::Metadata => "Metadata",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "BaseLocale" => Some(Self::BaseLocale),
            "ProtectedKeyPrefix" => Some(Self::ProtectedKeyPrefix),
            "LocalePluralRule" => Some(Self::LocalePluralRule),
            "PlaceholderContract" => Some(Self::PlaceholderContract),
            "Metadata" => Some(Self::Metadata),
            _ => None,
        }
    }
}

/// Policy violation severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRulePolicyViolationLevel {
    Info,
    Warning,
    Blocking,
}

impl I18nPluralRulePolicyViolationLevel {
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
            Self::Info => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// Security gate & integrity risk category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleRiskKind {
    InvalidDigestFormat,
    PayloadDigestMismatch,
    ContentDigestMismatch,
    AuditChainBroken,
    BaselineDrift,
    RevisionRegression,
    PatchConflictDetected,
    ProtectedKeyPrefixViolation,
    ProtectedLocaleViolation,
    ProtectedBaseLocaleViolation,
    ProtectedContractViolation,
    MissingOtherFallbackBranch,
    DuplicatePluralCategory,
    InvalidPluralCondition,
    InvalidLocaleTag,
    PlaceholderContractBreaking,
    InvalidPlaceholderSlot,
    InvalidApprovalToken,
    DeltaPreconditionMismatch,
    IdempotentReplayDetected,
}

impl I18nPluralRuleRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "InvalidDigestFormat",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::ContentDigestMismatch => "ContentDigestMismatch",
            Self::AuditChainBroken => "AuditChainBroken",
            Self::BaselineDrift => "BaselineDrift",
            Self::RevisionRegression => "RevisionRegression",
            Self::PatchConflictDetected => "PatchConflictDetected",
            Self::ProtectedKeyPrefixViolation => "ProtectedKeyPrefixViolation",
            Self::ProtectedLocaleViolation => "ProtectedLocaleViolation",
            Self::ProtectedBaseLocaleViolation => "ProtectedBaseLocaleViolation",
            Self::ProtectedContractViolation => "ProtectedContractViolation",
            Self::MissingOtherFallbackBranch => "MissingOtherFallbackBranch",
            Self::DuplicatePluralCategory => "DuplicatePluralCategory",
            Self::InvalidPluralCondition => "InvalidPluralCondition",
            Self::InvalidLocaleTag => "InvalidLocaleTag",
            Self::PlaceholderContractBreaking => "PlaceholderContractBreaking",
            Self::InvalidPlaceholderSlot => "InvalidPlaceholderSlot",
            Self::InvalidApprovalToken => "InvalidApprovalToken",
            Self::DeltaPreconditionMismatch => "DeltaPreconditionMismatch",
            Self::IdempotentReplayDetected => "IdempotentReplayDetected",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "InvalidDigestFormat" => Some(Self::InvalidDigestFormat),
            "PayloadDigestMismatch" => Some(Self::PayloadDigestMismatch),
            "ContentDigestMismatch" => Some(Self::ContentDigestMismatch),
            "AuditChainBroken" => Some(Self::AuditChainBroken),
            "BaselineDrift" => Some(Self::BaselineDrift),
            "RevisionRegression" => Some(Self::RevisionRegression),
            "PatchConflictDetected" => Some(Self::PatchConflictDetected),
            "ProtectedKeyPrefixViolation" => Some(Self::ProtectedKeyPrefixViolation),
            "ProtectedLocaleViolation" => Some(Self::ProtectedLocaleViolation),
            "ProtectedBaseLocaleViolation" => Some(Self::ProtectedBaseLocaleViolation),
            "ProtectedContractViolation" => Some(Self::ProtectedContractViolation),
            "MissingOtherFallbackBranch" => Some(Self::MissingOtherFallbackBranch),
            "DuplicatePluralCategory" => Some(Self::DuplicatePluralCategory),
            "InvalidPluralCondition" => Some(Self::InvalidPluralCondition),
            "InvalidLocaleTag" => Some(Self::InvalidLocaleTag),
            "PlaceholderContractBreaking" => Some(Self::PlaceholderContractBreaking),
            "InvalidPlaceholderSlot" => Some(Self::InvalidPlaceholderSlot),
            "InvalidApprovalToken" => Some(Self::InvalidApprovalToken),
            "DeltaPreconditionMismatch" => Some(Self::DeltaPreconditionMismatch),
            "IdempotentReplayDetected" => Some(Self::IdempotentReplayDetected),
            _ => None,
        }
    }
}

/// High-level UI status badge for an item or batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleStatusBadge {
    Clean,
    Warning,
    ProtectedPrefix,
    PluralIncomplete,
    ContractBreaking,
    BaselineDrift,
    Conflict,
    DigestTampered,
    PendingConfirmation,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl I18nPluralRuleStatusBadge {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Warning => "Warning",
            Self::ProtectedPrefix => "ProtectedPrefix",
            Self::PluralIncomplete => "PluralIncomplete",
            Self::ContractBreaking => "ContractBreaking",
            Self::BaselineDrift => "BaselineDrift",
            Self::Conflict => "Conflict",
            Self::DigestTampered => "DigestTampered",
            Self::PendingConfirmation => "PendingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Clean" => Some(Self::Clean),
            "Warning" => Some(Self::Warning),
            "ProtectedPrefix" => Some(Self::ProtectedPrefix),
            "PluralIncomplete" => Some(Self::PluralIncomplete),
            "ContractBreaking" => Some(Self::ContractBreaking),
            "BaselineDrift" => Some(Self::BaselineDrift),
            "Conflict" => Some(Self::Conflict),
            "DigestTampered" => Some(Self::DigestTampered),
            "PendingConfirmation" => Some(Self::PendingConfirmation),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Two-phase confirmation verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleReviewVerdict {
    Approve,
    Reject,
    Defer,
    Rollback,
}

impl I18nPluralRuleReviewVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Defer => "Defer",
            Self::Rollback => "Rollback",
        }
    }

    #[must_use]
    pub const fn to_committed_status(self) -> I18nPluralRuleReviewStatus {
        match self {
            Self::Approve => I18nPluralRuleReviewStatus::Approved,
            Self::Reject => I18nPluralRuleReviewStatus::Rejected,
            Self::Defer => I18nPluralRuleReviewStatus::Deferred,
            Self::Rollback => I18nPluralRuleReviewStatus::RolledBack,
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Defer" => Some(Self::Defer),
            "Rollback" => Some(Self::Rollback),
            _ => None,
        }
    }
}

/// Review workflow status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleReviewStatus {
    Unreviewed,
    PendingConfirmation,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl I18nPluralRuleReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreviewed => "Unreviewed",
            Self::PendingConfirmation => "PendingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Unreviewed" => Some(Self::Unreviewed),
            "PendingConfirmation" => Some(Self::PendingConfirmation),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Diff line classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDiffLineKind {
    Unchanged,
    Added,
    Removed,
    Modified,
}

impl I18nPluralRuleDiffLineKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "Unchanged",
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }

    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Unchanged => Self::Unchanged,
            Self::Added => Self::Removed,
            Self::Removed => Self::Added,
            Self::Modified => Self::Modified,
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "Unchanged" => Some(Self::Unchanged),
            "Added" => Some(Self::Added),
            "Removed" => Some(Self::Removed),
            "Modified" => Some(Self::Modified),
            _ => None,
        }
    }
}

/// Deterministic sort order for delta items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nPluralRuleDeltaSortOrder {
    #[default]
    ItemIdAsc,
    ItemIdDesc,
    SeverityDesc,
    KindAsc,
    SubjectAsc,
    StatusAsc,
}

impl I18nPluralRuleDeltaSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ItemIdAsc => "ItemIdAsc",
            Self::ItemIdDesc => "ItemIdDesc",
            Self::SeverityDesc => "SeverityDesc",
            Self::KindAsc => "KindAsc",
            Self::SubjectAsc => "SubjectAsc",
            Self::StatusAsc => "StatusAsc",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "ItemIdAsc" => Some(Self::ItemIdAsc),
            "ItemIdDesc" => Some(Self::ItemIdDesc),
            "SeverityDesc" => Some(Self::SeverityDesc),
            "KindAsc" => Some(Self::KindAsc),
            "SubjectAsc" => Some(Self::SubjectAsc),
            "StatusAsc" => Some(Self::StatusAsc),
            _ => None,
        }
    }
}

// ============================================================================
// Input & Domain Snapshot Structures
// ============================================================================

/// Single plural rule branch snapshot for UI diffing and completeness validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralBranchState {
    pub category: I18nPluralCategory,
    pub condition_expr: String,
}

/// Locale plural rule set snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePluralRuleState {
    pub locale: String,
    pub branches: Vec<I18nPluralBranchState>,
    pub protected: bool,
    pub notes: Option<String>,
}

/// Single named placeholder slot specification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPlaceholderSlotState {
    pub name: String,
    pub value_type: I18nPluralPlaceholderType,
    pub required: bool,
    pub plural_driver: bool,
    pub format_hint: Option<String>,
}

/// Placeholder format contract for a localization message key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPlaceholderContractState {
    pub message_key: String,
    pub slots: BTreeMap<String, I18nPlaceholderSlotState>,
    pub plural_required: bool,
    pub allow_extra_placeholders: bool,
    pub protected: bool,
    pub tags: BTreeSet<String>,
}

/// Approval policy flags governing security gate relaxation and approval tokens.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nPluralRuleDeltaApprovalPolicy {
    pub allow_protected_prefix_changes: bool,
    pub allow_protected_locale_changes: bool,
    pub allow_protected_base_locale_change: bool,
    pub allow_protected_contract_changes: bool,
    pub allow_breaking_placeholder_changes: bool,
    pub allow_revision_regression: bool,
    pub require_approval_token_for_protected: bool,
    pub approval_token: Option<String>,
}

/// Input delta item projected into the headless ViewModel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaItemInput {
    pub item_id: String,
    pub kind: I18nPluralRuleDeltaItemKind,
    pub op: I18nPluralRuleDeltaOpKind,
    pub subject: String,
    pub group_key: String,
    pub before_locale_rule: Option<I18nLocalePluralRuleState>,
    pub after_locale_rule: Option<I18nLocalePluralRuleState>,
    pub before_contract: Option<I18nPlaceholderContractState>,
    pub after_contract: Option<I18nPlaceholderContractState>,
    pub before_value: Option<String>,
    pub after_value: Option<String>,
    pub conflict_reason: Option<String>,
    pub is_idempotent_replay: bool,
    pub tags: BTreeSet<String>,
}

/// Input batch payload for constructing `I18nPluralRuleDeltaPatchViewModel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchBatchInput {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_locale: String,
    pub target_base_locale: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub expected_base_revision: Option<u64>,
    pub base_snapshot_blake3_hex: String,
    pub expected_base_snapshot_blake3_hex: Option<String>,
    pub target_snapshot_blake3_hex: String,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub expected_prev_audit_hash: Option<String>,
    pub audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub protected_key_prefixes: BTreeSet<String>,
    pub approval_policy: I18nPluralRuleDeltaApprovalPolicy,
    pub approval_notes: Vec<String>,
    pub items: Vec<I18nPluralRuleDeltaItemInput>,
}

// ============================================================================
// View, Diff, Rollback, Confirmation & Annotation Structures
// ============================================================================

/// Structured risk flag emitted by security gates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nPluralRuleRiskFlag {
    pub kind: I18nPluralRuleRiskKind,
    pub level: I18nPluralRulePolicyViolationLevel,
    pub code: String,
    pub message: String,
}

/// Field-level forward or reverse diff entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDiffLine {
    pub field: String,
    pub kind: I18nPluralRuleDiffLineKind,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// Per-item rollback preview derived deterministically from forward state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRollbackPreview {
    pub inverse_op: I18nPluralRuleDeltaOpKind,
    pub restorable: bool,
    pub summary: String,
    pub reverse_diff_lines: Vec<I18nPluralRuleDiffLine>,
}

/// Pending phase-1 BLAKE3 confirmation ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRulePendingConfirmation {
    pub verdict: I18nPluralRuleReviewVerdict,
    pub actor: String,
    pub note: String,
    pub confirm_token: String,
    pub issued_at_revision: u64,
}

/// Committed phase-2 review decision record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleReviewDecision {
    pub verdict: I18nPluralRuleReviewVerdict,
    pub actor: String,
    pub note: String,
    pub confirm_token: String,
    pub committed_at_revision: u64,
}

/// Reviewer annotation attached to either the batch (`item_id: None`) or a specific item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaAnnotation {
    pub annotation_id: String,
    pub item_id: Option<String>,
    pub author: String,
    pub body: String,
    pub revision: u64,
}

/// Input payload for creating an annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaAnnotationInput {
    pub annotation_id: String,
    pub item_id: Option<String>,
    pub author: String,
    pub body: String,
}

/// Deterministic per-group summary metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleGroupSummary {
    pub group_key: String,
    pub total_items: u32,
    pub blocking_items: u32,
    pub warning_items: u32,
    pub approved_items: u32,
    pub rejected_items: u32,
    pub deferred_items: u32,
    pub rolled_back_items: u32,
}

/// Projected view of a single delta item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaItemView {
    pub item_id: String,
    pub kind: I18nPluralRuleDeltaItemKind,
    pub op: I18nPluralRuleDeltaOpKind,
    pub subject: String,
    pub group_key: String,
    pub tags: BTreeSet<String>,
    pub status_badge: I18nPluralRuleStatusBadge,
    pub review_status: I18nPluralRuleReviewStatus,
    pub highest_violation_level: Option<I18nPluralRulePolicyViolationLevel>,
    pub is_protected_key: bool,
    pub has_plural_completeness_issue: bool,
    pub is_contract_breaking: bool,
    pub has_conflict: bool,
    pub is_idempotent_replay: bool,
    pub risk_flags: Vec<I18nPluralRuleRiskFlag>,
    pub forward_diff: Vec<I18nPluralRuleDiffLine>,
    pub rollback_preview: I18nPluralRuleRollbackPreview,
    pub pending_confirmation: Option<I18nPluralRulePendingConfirmation>,
    pub decision: Option<I18nPluralRuleReviewDecision>,
    pub item_digest_blake3_hex: String,
}

/// Batch-level summary projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleBatchSummaryView {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_locale: String,
    pub target_base_locale: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub author: String,
    pub reason: String,
    pub status_badge: I18nPluralRuleStatusBadge,
    pub review_status: I18nPluralRuleReviewStatus,
    pub highest_violation_level: Option<I18nPluralRulePolicyViolationLevel>,
    pub payload_digest_valid: bool,
    pub content_digest_valid: bool,
    pub audit_chain_valid: bool,
    pub integrity_coverage_bps: u32,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub expected_payload_blake3_hex: String,
    pub expected_content_blake3_hex: String,
    pub audit_hash_hex: Option<String>,
    pub protected_key_prefixes: BTreeSet<String>,
    pub total_items: u32,
    pub filtered_items: u32,
    pub blocking_items: u32,
    pub warning_items: u32,
    pub protected_prefix_items: u32,
    pub plural_incomplete_items: u32,
    pub contract_breaking_items: u32,
    pub conflict_items: u32,
    pub approved_items: u32,
    pub rejected_items: u32,
    pub deferred_items: u32,
    pub rolled_back_items: u32,
    pub pending_items: u32,
    pub unreviewed_items: u32,
    pub can_approve_batch: bool,
    pub batch_risk_flags: Vec<I18nPluralRuleRiskFlag>,
    pub approval_notes: Vec<String>,
    pub batch_pending_confirmation: Option<I18nPluralRulePendingConfirmation>,
    pub batch_decision: Option<I18nPluralRuleReviewDecision>,
    pub groups: BTreeMap<String, I18nPluralRuleGroupSummary>,
}

/// Multi-dimensional filter configuration with ASCII case-insensitive search.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nPluralRuleDeltaFilter {
    pub search_query: String,
    pub kinds: BTreeSet<I18nPluralRuleDeltaItemKind>,
    pub ops: BTreeSet<I18nPluralRuleDeltaOpKind>,
    pub badges: BTreeSet<I18nPluralRuleStatusBadge>,
    pub review_statuses: BTreeSet<I18nPluralRuleReviewStatus>,
    pub min_violation_level: Option<I18nPluralRulePolicyViolationLevel>,
    pub group_keys: BTreeSet<String>,
    pub only_protected_prefix: bool,
    pub only_plural_incomplete: bool,
    pub only_contract_breaking: bool,
    pub only_conflicts: bool,
}

/// Pagination parameters (1-based page index).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPagination {
    pub page: u32,
    pub page_size: u32,
}

impl Default for I18nPluralRuleDeltaPagination {
    fn default() -> Self {
        Self {
            page: 1,
            page_size: I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_PAGE_SIZE,
        }
    }
}

/// Complete serializable headless view snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchView {
    pub schema_version: u32,
    pub view_revision: u64,
    pub summary: I18nPluralRuleBatchSummaryView,
    pub filter: I18nPluralRuleDeltaFilter,
    pub sort_order: I18nPluralRuleDeltaSortOrder,
    pub pagination: I18nPluralRuleDeltaPagination,
    pub total_pages: u32,
    pub selected_item_id: Option<String>,
    pub items: Vec<I18nPluralRuleDeltaItemView>,
    pub annotations: BTreeMap<String, I18nPluralRuleDeltaAnnotation>,
    pub view_digest_blake3_hex: String,
}

/// Cross-version view comparison result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleViewVersionDiff {
    pub before_view_revision: u64,
    pub after_view_revision: u64,
    pub before_digest_blake3_hex: String,
    pub after_digest_blake3_hex: String,
    pub batch_status_changed: bool,
    pub before_batch_status: I18nPluralRuleReviewStatus,
    pub after_batch_status: I18nPluralRuleReviewStatus,
    pub added_item_ids: BTreeSet<String>,
    pub removed_item_ids: BTreeSet<String>,
    pub changed_item_ids: BTreeSet<String>,
    pub status_transitions:
        BTreeMap<String, (I18nPluralRuleReviewStatus, I18nPluralRuleReviewStatus)>,
    pub added_annotation_ids: BTreeSet<String>,
    pub removed_annotation_ids: BTreeSet<String>,
    pub changed_annotation_ids: BTreeSet<String>,
    pub diff_digest_blake3_hex: String,
}

/// Single step in a batch-level rollback rehearsal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRollbackRehearsalStep {
    pub step_index: u32,
    pub item_id: String,
    pub kind: I18nPluralRuleDeltaItemKind,
    pub subject: String,
    pub inverse_op: I18nPluralRuleDeltaOpKind,
    pub restorable: bool,
    pub blocking_reason: Option<String>,
    pub summary: String,
}

/// Deterministic batch-level rollback rehearsal report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleBatchRollbackRehearsal {
    pub patch_id: String,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    pub can_rollback: bool,
    pub restorable_count: u32,
    pub blocked_count: u32,
    pub blocking_reasons: Vec<String>,
    pub steps: Vec<I18nPluralRuleRollbackRehearsalStep>,
    pub rehearsal_digest_blake3_hex: String,
}

// ============================================================================
// Actions, Intents, Dispatch & Errors
// ============================================================================

/// State-machine actions accepted by `I18nPluralRuleDeltaPatchViewModel::dispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchAction {
    SelectItem {
        item_id: Option<String>,
    },
    SetFilter(I18nPluralRuleDeltaFilter),
    ResetFilter,
    SetSortOrder(I18nPluralRuleDeltaSortOrder),
    SetPagination(I18nPluralRuleDeltaPagination),
    RequestItemDecision {
        item_id: String,
        verdict: I18nPluralRuleReviewVerdict,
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
        verdict: I18nPluralRuleReviewVerdict,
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
        input: I18nPluralRuleDeltaAnnotationInput,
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

/// Side-effect intents emitted by `I18nPluralRuleDeltaPatchViewModel::dispatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchIntent {
    ItemDecisionPending {
        item_id: String,
        verdict: I18nPluralRuleReviewVerdict,
        confirm_token: String,
    },
    ItemDecisionCommitted {
        item_id: String,
        verdict: I18nPluralRuleReviewVerdict,
        confirm_token: String,
    },
    ItemDecisionCancelled {
        item_id: String,
    },
    BatchDecisionPending {
        patch_id: String,
        verdict: I18nPluralRuleReviewVerdict,
        confirm_token: String,
    },
    BatchDecisionCommitted {
        patch_id: String,
        verdict: I18nPluralRuleReviewVerdict,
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

/// Dispatch result containing updated view revision and emitted intents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchDispatchResult {
    pub view_revision: u64,
    pub intents: Vec<I18nPluralRuleDeltaPatchIntent>,
}

/// Action dispatch error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchError {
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

impl fmt::Display for I18nPluralRuleDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RevisionConflict { expected, actual } => {
                write!(f, "revision conflict: expected {expected}, actual {actual}")
            }
            Self::UnknownItemId { item_id } => write!(f, "unknown item id: '{item_id}'"),
            Self::BlockingItemCannotBeApproved {
                item_id,
                blocking_flags,
            } => write!(
                f,
                "item '{item_id}' has {blocking_flags} blocking security flag(s) and cannot be approved"
            ),
            Self::BlockingBatchCannotBeApproved {
                blocking_items,
                blocking_batch_flags,
            } => write!(
                f,
                "batch has {blocking_items} blocking item(s) and {blocking_batch_flags} blocking batch flag(s) and cannot be approved"
            ),
            Self::NoPendingConfirmation { target } => {
                write!(f, "no pending confirmation for target '{target}'")
            }
            Self::InvalidConfirmToken { target } => {
                write!(f, "invalid confirmation token for target '{target}'")
            }
            Self::TokenAlreadyConsumed { confirm_token } => {
                write!(f, "confirmation token already consumed: '{confirm_token}'")
            }
            Self::EmptyActor => write!(f, "actor must not be empty"),
            Self::InvalidAnnotationId => write!(f, "annotation_id must not be empty"),
            Self::DuplicateAnnotationId { annotation_id } => {
                write!(f, "duplicate annotation id: '{annotation_id}'")
            }
            Self::UnknownAnnotationId { annotation_id } => {
                write!(f, "unknown annotation id: '{annotation_id}'")
            }
            Self::EmptyAnnotationBody => write!(f, "annotation body must not be empty"),
        }
    }
}

impl std::error::Error for I18nPluralRuleDeltaPatchError {}

/// Strict JSON/RON codec error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchCodecError {
    Syntax { offset: usize, message: String },
    UnexpectedToken { offset: usize, expected: String },
    TrailingInput { offset: usize },
    UnknownField { field: String },
    DuplicateField { field: String },
    MissingField { field: String },
    InvalidValue { field: String, message: String },
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    ViewDigestMismatch { expected: String, found: String },
}

impl fmt::Display for I18nPluralRuleDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "syntax error at byte {offset}: {message}")
            }
            Self::UnexpectedToken { offset, expected } => {
                write!(f, "unexpected token at byte {offset}, expected {expected}")
            }
            Self::TrailingInput { offset } => {
                write!(f, "unexpected trailing input at byte {offset}")
            }
            Self::UnknownField { field } => write!(f, "unknown field '{field}'"),
            Self::DuplicateField { field } => write!(f, "duplicate field '{field}'"),
            Self::MissingField { field } => write!(f, "missing required field '{field}'"),
            Self::InvalidValue { field, message } => {
                write!(f, "invalid value for field '{field}': {message}")
            }
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::ViewDigestMismatch { expected, found } => {
                write!(
                    f,
                    "view_digest_blake3_hex mismatch: expected {expected}, found {found}"
                )
            }
        }
    }
}

impl std::error::Error for I18nPluralRuleDeltaPatchCodecError {}

// ============================================================================
// Validation & Canonical BLAKE3 Helpers
// ============================================================================

/// Returns `true` if `value` is a valid 64-char lowercase hexadecimal BLAKE3 digest.
#[must_use]
pub fn is_valid_i18n_plural_rule_digest_hex(value: &str) -> bool {
    value.len() == I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` if `token` satisfies length and safe printable ASCII character rules.
#[must_use]
pub fn is_valid_i18n_plural_rule_approval_token(token: &str) -> bool {
    let len = token.len();
    (I18N_PLURAL_RULE_APPROVAL_TOKEN_MIN_LEN..=I18N_PLURAL_RULE_APPROVAL_TOKEN_MAX_LEN)
        .contains(&len)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn is_valid_locale_tag(tag: &str) -> bool {
    let trimmed = tag.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed != tag {
        return false;
    }
    let mut parts = trimmed.split('-');
    let Some(lang) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    for sub in parts {
        if sub.is_empty() || sub.len() > 8 || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }
    true
}

fn is_valid_placeholder_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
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

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    hash_u64(h, s.len() as u64);
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hash_bool(h, true);
            hash_str(h, v);
        }
        None => hash_bool(h, false),
    }
}

fn hash_locale_rule_state(h: &mut Blake3Hasher, rule: &I18nLocalePluralRuleState) {
    hash_str(h, &rule.locale);
    hash_u64(h, rule.branches.len() as u64);
    for branch in &rule.branches {
        hash_str(h, branch.category.as_str());
        hash_str(h, &branch.condition_expr);
    }
    hash_bool(h, rule.protected);
    hash_opt_str(h, rule.notes.as_deref());
}

fn hash_opt_locale_rule_state(h: &mut Blake3Hasher, rule: Option<&I18nLocalePluralRuleState>) {
    match rule {
        Some(r) => {
            hash_bool(h, true);
            hash_locale_rule_state(h, r);
        }
        None => hash_bool(h, false),
    }
}

fn hash_contract_state(h: &mut Blake3Hasher, contract: &I18nPlaceholderContractState) {
    hash_str(h, &contract.message_key);
    hash_u64(h, contract.slots.len() as u64);
    for (key, slot) in &contract.slots {
        hash_str(h, key);
        hash_str(h, &slot.name);
        hash_str(h, slot.value_type.as_str());
        hash_bool(h, slot.required);
        hash_bool(h, slot.plural_driver);
        hash_opt_str(h, slot.format_hint.as_deref());
    }
    hash_bool(h, contract.plural_required);
    hash_bool(h, contract.allow_extra_placeholders);
    hash_bool(h, contract.protected);
    hash_u64(h, contract.tags.len() as u64);
    for tag in &contract.tags {
        hash_str(h, tag);
    }
}

fn hash_opt_contract_state(h: &mut Blake3Hasher, contract: Option<&I18nPlaceholderContractState>) {
    match contract {
        Some(c) => {
            hash_bool(h, true);
            hash_contract_state(h, c);
        }
        None => hash_bool(h, false),
    }
}

fn hash_item_input(h: &mut Blake3Hasher, item: &I18nPluralRuleDeltaItemInput) {
    hash_str(h, &item.item_id);
    hash_str(h, item.kind.as_str());
    hash_str(h, item.op.as_str());
    hash_str(h, &item.subject);
    hash_str(h, &item.group_key);
    hash_opt_locale_rule_state(h, item.before_locale_rule.as_ref());
    hash_opt_locale_rule_state(h, item.after_locale_rule.as_ref());
    hash_opt_contract_state(h, item.before_contract.as_ref());
    hash_opt_contract_state(h, item.after_contract.as_ref());
    hash_opt_str(h, item.before_value.as_deref());
    hash_opt_str(h, item.after_value.as_deref());
    hash_opt_str(h, item.conflict_reason.as_deref());
    hash_bool(h, item.is_idempotent_replay);
    hash_u64(h, item.tags.len() as u64);
    for tag in &item.tags {
        hash_str(h, tag);
    }
}

/// Computes Layer-1 canonical BLAKE3 digest over sorted delta items (permutation-invariant).
#[must_use]
pub fn compute_i18n_plural_rule_delta_payload_blake3_hex(
    batch: &I18nPluralRuleDeltaPatchBatchInput,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, PAYLOAD_DIGEST_DOMAIN);
    let mut sorted_items: Vec<&I18nPluralRuleDeltaItemInput> = batch.items.iter().collect();
    sorted_items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    hash_u64(&mut h, sorted_items.len() as u64);
    for item in sorted_items {
        hash_item_input(&mut h, item);
    }
    hash_to_hex(&h.finalize())
}

/// Computes Layer-2 canonical BLAKE3 digest binding envelope metadata and payload digest.
#[must_use]
pub fn compute_i18n_plural_rule_delta_content_blake3_hex(
    batch: &I18nPluralRuleDeltaPatchBatchInput,
    payload_blake3_hex: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, CONTENT_DIGEST_DOMAIN);
    hash_u32(&mut h, batch.schema_version);
    hash_str(&mut h, &batch.patch_id);
    hash_u64(&mut h, batch.sequence);
    hash_str(&mut h, &batch.workspace_id);
    hash_str(&mut h, &batch.base_locale);
    hash_str(&mut h, &batch.target_base_locale);
    hash_u64(&mut h, batch.base_revision);
    hash_u64(&mut h, batch.target_revision);
    hash_str(&mut h, &batch.base_snapshot_blake3_hex);
    hash_str(&mut h, &batch.target_snapshot_blake3_hex);
    hash_opt_str(&mut h, batch.prev_audit_hash.as_deref());
    hash_str(&mut h, &batch.author);
    hash_str(&mut h, &batch.reason);
    hash_u64(&mut h, batch.protected_key_prefixes.len() as u64);
    for prefix in &batch.protected_key_prefixes {
        hash_str(&mut h, prefix);
    }
    let mut sorted_notes = batch.approval_notes.clone();
    sorted_notes.sort();
    hash_u64(&mut h, sorted_notes.len() as u64);
    for note in &sorted_notes {
        hash_str(&mut h, note);
    }
    hash_str(&mut h, payload_blake3_hex);
    hash_to_hex(&h.finalize())
}

/// Computes canonical audit chain BLAKE3 digest chaining `prev_audit_hash` with `content_blake3_hex`.
#[must_use]
pub fn compute_i18n_plural_rule_delta_audit_hash_hex(
    batch: &I18nPluralRuleDeltaPatchBatchInput,
    content_blake3_hex: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, AUDIT_HASH_DOMAIN);
    hash_str(&mut h, &batch.workspace_id);
    hash_str(&mut h, &batch.patch_id);
    hash_u64(&mut h, batch.sequence);
    hash_opt_str(&mut h, batch.prev_audit_hash.as_deref());
    hash_str(&mut h, content_blake3_hex);
    hash_to_hex(&h.finalize())
}

fn hash_risk_flag(h: &mut Blake3Hasher, flag: &I18nPluralRuleRiskFlag) {
    hash_str(h, flag.kind.as_str());
    hash_str(h, flag.level.as_str());
    hash_str(h, &flag.code);
    hash_str(h, &flag.message);
}

fn hash_diff_line(h: &mut Blake3Hasher, line: &I18nPluralRuleDiffLine) {
    hash_str(h, &line.field);
    hash_str(h, line.kind.as_str());
    hash_opt_str(h, line.before.as_deref());
    hash_opt_str(h, line.after.as_deref());
}

fn hash_pending_confirmation(
    h: &mut Blake3Hasher,
    pending: Option<&I18nPluralRulePendingConfirmation>,
) {
    match pending {
        Some(p) => {
            hash_bool(h, true);
            hash_str(h, p.verdict.as_str());
            hash_str(h, &p.actor);
            hash_str(h, &p.note);
            hash_str(h, &p.confirm_token);
            hash_u64(h, p.issued_at_revision);
        }
        None => hash_bool(h, false),
    }
}

fn hash_review_decision(h: &mut Blake3Hasher, decision: Option<&I18nPluralRuleReviewDecision>) {
    match decision {
        Some(d) => {
            hash_bool(h, true);
            hash_str(h, d.verdict.as_str());
            hash_str(h, &d.actor);
            hash_str(h, &d.note);
            hash_str(h, &d.confirm_token);
            hash_u64(h, d.committed_at_revision);
        }
        None => hash_bool(h, false),
    }
}

fn compute_item_view_digest(item: &I18nPluralRuleDeltaItemView) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, ITEM_DIGEST_DOMAIN);
    hash_str(&mut h, &item.item_id);
    hash_str(&mut h, item.kind.as_str());
    hash_str(&mut h, item.op.as_str());
    hash_str(&mut h, &item.subject);
    hash_str(&mut h, &item.group_key);
    hash_u64(&mut h, item.tags.len() as u64);
    for tag in &item.tags {
        hash_str(&mut h, tag);
    }
    hash_str(&mut h, item.status_badge.as_str());
    hash_str(&mut h, item.review_status.as_str());
    hash_opt_str(&mut h, item.highest_violation_level.map(|lvl| lvl.as_str()));
    hash_bool(&mut h, item.is_protected_key);
    hash_bool(&mut h, item.has_plural_completeness_issue);
    hash_bool(&mut h, item.is_contract_breaking);
    hash_bool(&mut h, item.has_conflict);
    hash_bool(&mut h, item.is_idempotent_replay);
    hash_u64(&mut h, item.risk_flags.len() as u64);
    for flag in &item.risk_flags {
        hash_risk_flag(&mut h, flag);
    }
    hash_u64(&mut h, item.forward_diff.len() as u64);
    for line in &item.forward_diff {
        hash_diff_line(&mut h, line);
    }
    hash_str(&mut h, item.rollback_preview.inverse_op.as_str());
    hash_bool(&mut h, item.rollback_preview.restorable);
    hash_str(&mut h, &item.rollback_preview.summary);
    hash_u64(
        &mut h,
        item.rollback_preview.reverse_diff_lines.len() as u64,
    );
    for line in &item.rollback_preview.reverse_diff_lines {
        hash_diff_line(&mut h, line);
    }
    hash_pending_confirmation(&mut h, item.pending_confirmation.as_ref());
    hash_review_decision(&mut h, item.decision.as_ref());
    hash_to_hex(&h.finalize())
}

/// Computes canonical BLAKE3 digest over the full `I18nPluralRuleDeltaPatchView` (excluding `view_digest_blake3_hex`).
#[must_use]
pub fn compute_i18n_plural_rule_delta_view_digest_blake3(
    view: &I18nPluralRuleDeltaPatchView,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, VIEW_DIGEST_DOMAIN);
    hash_u32(&mut h, view.schema_version);
    hash_u64(&mut h, view.view_revision);

    let s = &view.summary;
    hash_str(&mut h, &s.patch_id);
    hash_u64(&mut h, s.sequence);
    hash_str(&mut h, &s.workspace_id);
    hash_str(&mut h, &s.base_locale);
    hash_str(&mut h, &s.target_base_locale);
    hash_u64(&mut h, s.base_revision);
    hash_u64(&mut h, s.target_revision);
    hash_str(&mut h, &s.author);
    hash_str(&mut h, &s.reason);
    hash_str(&mut h, s.status_badge.as_str());
    hash_str(&mut h, s.review_status.as_str());
    hash_opt_str(&mut h, s.highest_violation_level.map(|lvl| lvl.as_str()));
    hash_bool(&mut h, s.payload_digest_valid);
    hash_bool(&mut h, s.content_digest_valid);
    hash_bool(&mut h, s.audit_chain_valid);
    hash_u32(&mut h, s.integrity_coverage_bps);
    hash_str(&mut h, &s.payload_blake3_hex);
    hash_str(&mut h, &s.content_blake3_hex);
    hash_str(&mut h, &s.expected_payload_blake3_hex);
    hash_str(&mut h, &s.expected_content_blake3_hex);
    hash_opt_str(&mut h, s.audit_hash_hex.as_deref());
    hash_u64(&mut h, s.protected_key_prefixes.len() as u64);
    for prefix in &s.protected_key_prefixes {
        hash_str(&mut h, prefix);
    }
    hash_u32(&mut h, s.total_items);
    hash_u32(&mut h, s.filtered_items);
    hash_u32(&mut h, s.blocking_items);
    hash_u32(&mut h, s.warning_items);
    hash_u32(&mut h, s.protected_prefix_items);
    hash_u32(&mut h, s.plural_incomplete_items);
    hash_u32(&mut h, s.contract_breaking_items);
    hash_u32(&mut h, s.conflict_items);
    hash_u32(&mut h, s.approved_items);
    hash_u32(&mut h, s.rejected_items);
    hash_u32(&mut h, s.deferred_items);
    hash_u32(&mut h, s.rolled_back_items);
    hash_u32(&mut h, s.pending_items);
    hash_u32(&mut h, s.unreviewed_items);
    hash_bool(&mut h, s.can_approve_batch);
    hash_u64(&mut h, s.batch_risk_flags.len() as u64);
    for flag in &s.batch_risk_flags {
        hash_risk_flag(&mut h, flag);
    }
    hash_u64(&mut h, s.approval_notes.len() as u64);
    for note in &s.approval_notes {
        hash_str(&mut h, note);
    }
    hash_pending_confirmation(&mut h, s.batch_pending_confirmation.as_ref());
    hash_review_decision(&mut h, s.batch_decision.as_ref());
    hash_u64(&mut h, s.groups.len() as u64);
    for (k, g) in &s.groups {
        hash_str(&mut h, k);
        hash_str(&mut h, &g.group_key);
        hash_u32(&mut h, g.total_items);
        hash_u32(&mut h, g.blocking_items);
        hash_u32(&mut h, g.warning_items);
        hash_u32(&mut h, g.approved_items);
        hash_u32(&mut h, g.rejected_items);
        hash_u32(&mut h, g.deferred_items);
        hash_u32(&mut h, g.rolled_back_items);
    }

    // Filter
    hash_str(&mut h, &view.filter.search_query);
    hash_u64(&mut h, view.filter.kinds.len() as u64);
    for k in &view.filter.kinds {
        hash_str(&mut h, k.as_str());
    }
    hash_u64(&mut h, view.filter.ops.len() as u64);
    for op in &view.filter.ops {
        hash_str(&mut h, op.as_str());
    }
    hash_u64(&mut h, view.filter.badges.len() as u64);
    for b in &view.filter.badges {
        hash_str(&mut h, b.as_str());
    }
    hash_u64(&mut h, view.filter.review_statuses.len() as u64);
    for rs in &view.filter.review_statuses {
        hash_str(&mut h, rs.as_str());
    }
    hash_opt_str(
        &mut h,
        view.filter.min_violation_level.map(|lvl| lvl.as_str()),
    );
    hash_u64(&mut h, view.filter.group_keys.len() as u64);
    for gk in &view.filter.group_keys {
        hash_str(&mut h, gk);
    }
    hash_bool(&mut h, view.filter.only_protected_prefix);
    hash_bool(&mut h, view.filter.only_plural_incomplete);
    hash_bool(&mut h, view.filter.only_contract_breaking);
    hash_bool(&mut h, view.filter.only_conflicts);

    hash_str(&mut h, view.sort_order.as_str());
    hash_u32(&mut h, view.pagination.page);
    hash_u32(&mut h, view.pagination.page_size);
    hash_u32(&mut h, view.total_pages);
    hash_opt_str(&mut h, view.selected_item_id.as_deref());

    hash_u64(&mut h, view.items.len() as u64);
    for item in &view.items {
        hash_str(&mut h, &item.item_digest_blake3_hex);
    }

    hash_u64(&mut h, view.annotations.len() as u64);
    for (id, ann) in &view.annotations {
        hash_str(&mut h, id);
        hash_str(&mut h, &ann.annotation_id);
        hash_opt_str(&mut h, ann.item_id.as_deref());
        hash_str(&mut h, &ann.author);
        hash_str(&mut h, &ann.body);
        hash_u64(&mut h, ann.revision);
    }

    hash_to_hex(&h.finalize())
}

fn compute_confirm_token(
    patch_id: &str,
    target: &str,
    verdict: I18nPluralRuleReviewVerdict,
    actor: &str,
    note: &str,
    view_revision: u64,
    token_nonce: u64,
) -> String {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, CONFIRM_TOKEN_DOMAIN);
    hash_str(&mut h, patch_id);
    hash_str(&mut h, target);
    hash_str(&mut h, verdict.as_str());
    hash_str(&mut h, actor);
    hash_str(&mut h, note);
    hash_u64(&mut h, view_revision);
    hash_u64(&mut h, token_nonce);
    hash_to_hex(&h.finalize())
}

// ============================================================================
// Security Gate Evaluation & Diff / Rollback Builders
// ============================================================================

fn push_flag(
    flags: &mut Vec<I18nPluralRuleRiskFlag>,
    kind: I18nPluralRuleRiskKind,
    level: I18nPluralRulePolicyViolationLevel,
    code: &str,
    message: impl Into<String>,
) {
    flags.push(I18nPluralRuleRiskFlag {
        kind,
        level,
        code: code.to_owned(),
        message: message.into(),
    });
}

fn highest_level(flags: &[I18nPluralRuleRiskFlag]) -> Option<I18nPluralRulePolicyViolationLevel> {
    flags.iter().map(|f| f.level).max()
}

fn derive_item_badge(
    review_status: I18nPluralRuleReviewStatus,
    flags: &[I18nPluralRuleRiskFlag],
) -> I18nPluralRuleStatusBadge {
    match review_status {
        I18nPluralRuleReviewStatus::PendingConfirmation => {
            return I18nPluralRuleStatusBadge::PendingConfirmation;
        }
        I18nPluralRuleReviewStatus::Approved => return I18nPluralRuleStatusBadge::Approved,
        I18nPluralRuleReviewStatus::Rejected => return I18nPluralRuleStatusBadge::Rejected,
        I18nPluralRuleReviewStatus::Deferred => return I18nPluralRuleStatusBadge::Deferred,
        I18nPluralRuleReviewStatus::RolledBack => return I18nPluralRuleStatusBadge::RolledBack,
        I18nPluralRuleReviewStatus::Unreviewed => {}
    }

    if flags.iter().any(|f| {
        matches!(
            f.kind,
            I18nPluralRuleRiskKind::InvalidDigestFormat
                | I18nPluralRuleRiskKind::PayloadDigestMismatch
                | I18nPluralRuleRiskKind::ContentDigestMismatch
                | I18nPluralRuleRiskKind::AuditChainBroken
        )
    }) {
        return I18nPluralRuleStatusBadge::DigestTampered;
    }
    if flags
        .iter()
        .any(|f| matches!(f.kind, I18nPluralRuleRiskKind::PatchConflictDetected))
    {
        return I18nPluralRuleStatusBadge::Conflict;
    }
    if flags.iter().any(|f| {
        matches!(
            f.kind,
            I18nPluralRuleRiskKind::BaselineDrift | I18nPluralRuleRiskKind::RevisionRegression
        )
    }) {
        return I18nPluralRuleStatusBadge::BaselineDrift;
    }
    if flags.iter().any(|f| {
        matches!(
            f.kind,
            I18nPluralRuleRiskKind::MissingOtherFallbackBranch
                | I18nPluralRuleRiskKind::DuplicatePluralCategory
                | I18nPluralRuleRiskKind::InvalidPluralCondition
                | I18nPluralRuleRiskKind::InvalidLocaleTag
        )
    }) {
        return I18nPluralRuleStatusBadge::PluralIncomplete;
    }
    if flags.iter().any(|f| {
        matches!(
            f.kind,
            I18nPluralRuleRiskKind::PlaceholderContractBreaking
                | I18nPluralRuleRiskKind::InvalidPlaceholderSlot
        )
    }) {
        return I18nPluralRuleStatusBadge::ContractBreaking;
    }
    if flags.iter().any(|f| {
        matches!(
            f.kind,
            I18nPluralRuleRiskKind::ProtectedKeyPrefixViolation
                | I18nPluralRuleRiskKind::ProtectedLocaleViolation
                | I18nPluralRuleRiskKind::ProtectedBaseLocaleViolation
                | I18nPluralRuleRiskKind::ProtectedContractViolation
                | I18nPluralRuleRiskKind::InvalidApprovalToken
        )
    }) {
        return I18nPluralRuleStatusBadge::ProtectedPrefix;
    }
    if flags
        .iter()
        .any(|f| f.level >= I18nPluralRulePolicyViolationLevel::Warning)
    {
        return I18nPluralRuleStatusBadge::Warning;
    }
    I18nPluralRuleStatusBadge::Clean
}

fn format_branch_summary(branch: &I18nPluralBranchState) -> String {
    if branch.condition_expr.is_empty() {
        format!("{}:<fallback>", branch.category.as_str())
    } else {
        format!("{}:{}", branch.category.as_str(), branch.condition_expr)
    }
}

fn format_slot_summary(slot: &I18nPlaceholderSlotState) -> String {
    format!(
        "{}:{}:req={}:driver={}:hint={}",
        slot.name,
        slot.value_type.as_str(),
        slot.required,
        slot.plural_driver,
        slot.format_hint.as_deref().unwrap_or("-")
    )
}

fn build_locale_rule_diff(
    before: Option<&I18nLocalePluralRuleState>,
    after: Option<&I18nLocalePluralRuleState>,
) -> Vec<I18nPluralRuleDiffLine> {
    let mut lines = Vec::new();
    match (before, after) {
        (None, Some(a)) => {
            lines.push(I18nPluralRuleDiffLine {
                field: "locale".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Added,
                before: None,
                after: Some(a.locale.clone()),
            });
            lines.push(I18nPluralRuleDiffLine {
                field: "protected".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Added,
                before: None,
                after: Some(a.protected.to_string()),
            });
            for (idx, b) in a.branches.iter().enumerate() {
                lines.push(I18nPluralRuleDiffLine {
                    field: format!("branch[{idx}].{}", b.category.as_str()),
                    kind: I18nPluralRuleDiffLineKind::Added,
                    before: None,
                    after: Some(format_branch_summary(b)),
                });
            }
            if let Some(notes) = &a.notes {
                lines.push(I18nPluralRuleDiffLine {
                    field: "notes".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Added,
                    before: None,
                    after: Some(notes.clone()),
                });
            }
        }
        (Some(b), None) => {
            lines.push(I18nPluralRuleDiffLine {
                field: "locale".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Removed,
                before: Some(b.locale.clone()),
                after: None,
            });
            lines.push(I18nPluralRuleDiffLine {
                field: "protected".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Removed,
                before: Some(b.protected.to_string()),
                after: None,
            });
            for (idx, br) in b.branches.iter().enumerate() {
                lines.push(I18nPluralRuleDiffLine {
                    field: format!("branch[{idx}].{}", br.category.as_str()),
                    kind: I18nPluralRuleDiffLineKind::Removed,
                    before: Some(format_branch_summary(br)),
                    after: None,
                });
            }
            if let Some(notes) = &b.notes {
                lines.push(I18nPluralRuleDiffLine {
                    field: "notes".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Removed,
                    before: Some(notes.clone()),
                    after: None,
                });
            }
        }
        (Some(b), Some(a)) => {
            if b.protected != a.protected {
                lines.push(I18nPluralRuleDiffLine {
                    field: "protected".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Modified,
                    before: Some(b.protected.to_string()),
                    after: Some(a.protected.to_string()),
                });
            }
            if b.notes != a.notes {
                lines.push(I18nPluralRuleDiffLine {
                    field: "notes".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Modified,
                    before: b.notes.clone(),
                    after: a.notes.clone(),
                });
            }
            let mut b_map: BTreeMap<I18nPluralCategory, String> = BTreeMap::new();
            for br in &b.branches {
                b_map.insert(br.category, format_branch_summary(br));
            }
            let mut a_map: BTreeMap<I18nPluralCategory, String> = BTreeMap::new();
            for br in &a.branches {
                a_map.insert(br.category, format_branch_summary(br));
            }
            let mut all_cats: BTreeSet<I18nPluralCategory> = BTreeSet::new();
            all_cats.extend(b_map.keys().copied());
            all_cats.extend(a_map.keys().copied());
            for cat in all_cats {
                let field = format!("branch.{}", cat.as_str());
                match (b_map.get(&cat), a_map.get(&cat)) {
                    (None, Some(av)) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Added,
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Removed,
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (Some(bv), Some(av)) if bv != av => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Modified,
                        before: Some(bv.clone()),
                        after: Some(av.clone()),
                    }),
                    (Some(bv), Some(av)) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Unchanged,
                        before: Some(bv.clone()),
                        after: Some(av.clone()),
                    }),
                    (None, None) => {}
                }
            }
        }
        (None, None) => {}
    }
    lines
}

fn build_contract_diff(
    before: Option<&I18nPlaceholderContractState>,
    after: Option<&I18nPlaceholderContractState>,
) -> Vec<I18nPluralRuleDiffLine> {
    let mut lines = Vec::new();
    match (before, after) {
        (None, Some(a)) => {
            lines.push(I18nPluralRuleDiffLine {
                field: "message_key".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Added,
                before: None,
                after: Some(a.message_key.clone()),
            });
            lines.push(I18nPluralRuleDiffLine {
                field: "plural_required".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Added,
                before: None,
                after: Some(a.plural_required.to_string()),
            });
            lines.push(I18nPluralRuleDiffLine {
                field: "allow_extra_placeholders".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Added,
                before: None,
                after: Some(a.allow_extra_placeholders.to_string()),
            });
            for (k, slot) in &a.slots {
                lines.push(I18nPluralRuleDiffLine {
                    field: format!("slot.{k}"),
                    kind: I18nPluralRuleDiffLineKind::Added,
                    before: None,
                    after: Some(format_slot_summary(slot)),
                });
            }
        }
        (Some(b), None) => {
            lines.push(I18nPluralRuleDiffLine {
                field: "message_key".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Removed,
                before: Some(b.message_key.clone()),
                after: None,
            });
            lines.push(I18nPluralRuleDiffLine {
                field: "plural_required".to_owned(),
                kind: I18nPluralRuleDiffLineKind::Removed,
                before: Some(b.plural_required.to_string()),
                after: None,
            });
            for (k, slot) in &b.slots {
                lines.push(I18nPluralRuleDiffLine {
                    field: format!("slot.{k}"),
                    kind: I18nPluralRuleDiffLineKind::Removed,
                    before: Some(format_slot_summary(slot)),
                    after: None,
                });
            }
        }
        (Some(b), Some(a)) => {
            if b.plural_required != a.plural_required {
                lines.push(I18nPluralRuleDiffLine {
                    field: "plural_required".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Modified,
                    before: Some(b.plural_required.to_string()),
                    after: Some(a.plural_required.to_string()),
                });
            }
            if b.allow_extra_placeholders != a.allow_extra_placeholders {
                lines.push(I18nPluralRuleDiffLine {
                    field: "allow_extra_placeholders".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Modified,
                    before: Some(b.allow_extra_placeholders.to_string()),
                    after: Some(a.allow_extra_placeholders.to_string()),
                });
            }
            if b.protected != a.protected {
                lines.push(I18nPluralRuleDiffLine {
                    field: "protected".to_owned(),
                    kind: I18nPluralRuleDiffLineKind::Modified,
                    before: Some(b.protected.to_string()),
                    after: Some(a.protected.to_string()),
                });
            }
            let mut all_slots: BTreeSet<&str> = BTreeSet::new();
            for k in b.slots.keys() {
                all_slots.insert(k.as_str());
            }
            for k in a.slots.keys() {
                all_slots.insert(k.as_str());
            }
            for slot_name in all_slots {
                let field = format!("slot.{slot_name}");
                match (b.slots.get(slot_name), a.slots.get(slot_name)) {
                    (None, Some(av)) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Added,
                        before: None,
                        after: Some(format_slot_summary(av)),
                    }),
                    (Some(bv), None) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Removed,
                        before: Some(format_slot_summary(bv)),
                        after: None,
                    }),
                    (Some(bv), Some(av)) if bv != av => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Modified,
                        before: Some(format_slot_summary(bv)),
                        after: Some(format_slot_summary(av)),
                    }),
                    (Some(bv), Some(av)) => lines.push(I18nPluralRuleDiffLine {
                        field,
                        kind: I18nPluralRuleDiffLineKind::Unchanged,
                        before: Some(format_slot_summary(bv)),
                        after: Some(format_slot_summary(av)),
                    }),
                    (None, None) => {}
                }
            }
        }
        (None, None) => {}
    }
    lines
}

fn build_scalar_diff(
    field_name: &str,
    before: Option<&str>,
    after: Option<&str>,
) -> Vec<I18nPluralRuleDiffLine> {
    let kind = match (before, after) {
        (None, Some(_)) => I18nPluralRuleDiffLineKind::Added,
        (Some(_), None) => I18nPluralRuleDiffLineKind::Removed,
        (Some(b), Some(a)) if b == a => I18nPluralRuleDiffLineKind::Unchanged,
        (Some(_), Some(_)) => I18nPluralRuleDiffLineKind::Modified,
        (None, None) => return Vec::new(),
    };
    vec![I18nPluralRuleDiffLine {
        field: field_name.to_owned(),
        kind,
        before: before.map(str::to_owned),
        after: after.map(str::to_owned),
    }]
}

fn build_rollback_preview(
    item: &I18nPluralRuleDeltaItemInput,
    forward_diff: &[I18nPluralRuleDiffLine],
    has_precondition_mismatch: bool,
) -> I18nPluralRuleRollbackPreview {
    let inverse_op = item.op.inverse();
    let reverse_diff_lines: Vec<I18nPluralRuleDiffLine> = forward_diff
        .iter()
        .map(|line| I18nPluralRuleDiffLine {
            field: line.field.clone(),
            kind: line.kind.inverse(),
            before: line.after.clone(),
            after: line.before.clone(),
        })
        .collect();

    let has_before_state = match item.kind {
        I18nPluralRuleDeltaItemKind::LocalePluralRule => item.before_locale_rule.is_some(),
        I18nPluralRuleDeltaItemKind::PlaceholderContract => item.before_contract.is_some(),
        I18nPluralRuleDeltaItemKind::BaseLocale
        | I18nPluralRuleDeltaItemKind::ProtectedKeyPrefix
        | I18nPluralRuleDeltaItemKind::Metadata => item.before_value.is_some(),
    };

    let restorable = !has_precondition_mismatch
        && match item.op {
            I18nPluralRuleDeltaOpKind::Add => true,
            I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove => {
                has_before_state
            }
        };

    let summary = if restorable {
        format!(
            "{} {} '{}' ({} reverse diff line(s))",
            inverse_op.as_str(),
            item.kind.as_str(),
            item.subject,
            reverse_diff_lines.len()
        )
    } else {
        format!(
            "Rollback blocked for {} '{}': missing before-state or precondition mismatch",
            item.kind.as_str(),
            item.subject
        )
    };

    I18nPluralRuleRollbackPreview {
        inverse_op,
        restorable,
        summary,
        reverse_diff_lines,
    }
}

fn evaluate_item(
    item: &I18nPluralRuleDeltaItemInput,
    batch: &I18nPluralRuleDeltaPatchBatchInput,
) -> I18nPluralRuleDeltaItemView {
    let mut flags = Vec::new();
    let mut is_protected_key = false;
    let mut has_plural_completeness_issue = false;
    let mut is_contract_breaking = false;
    let mut has_conflict = false;
    let mut has_precondition_mismatch = false;

    // 1. Conflict check
    if let Some(reason) = &item.conflict_reason {
        has_conflict = true;
        push_flag(
            &mut flags,
            I18nPluralRuleRiskKind::PatchConflictDetected,
            I18nPluralRulePolicyViolationLevel::Blocking,
            "PATCH_CONFLICT_DETECTED",
            format!("conflict detected on '{}': {reason}", item.subject),
        );
    }

    // 2. Idempotent replay notice
    if item.is_idempotent_replay {
        push_flag(
            &mut flags,
            I18nPluralRuleRiskKind::IdempotentReplayDetected,
            I18nPluralRulePolicyViolationLevel::Info,
            "IDEMPOTENT_REPLAY",
            format!("item '{}' is an idempotent no-op replay", item.item_id),
        );
    }

    // 3. Precondition check based on kind + op
    let (has_before, has_after) = match item.kind {
        I18nPluralRuleDeltaItemKind::LocalePluralRule => (
            item.before_locale_rule.is_some(),
            item.after_locale_rule.is_some(),
        ),
        I18nPluralRuleDeltaItemKind::PlaceholderContract => (
            item.before_contract.is_some(),
            item.after_contract.is_some(),
        ),
        I18nPluralRuleDeltaItemKind::BaseLocale
        | I18nPluralRuleDeltaItemKind::ProtectedKeyPrefix
        | I18nPluralRuleDeltaItemKind::Metadata => {
            (item.before_value.is_some(), item.after_value.is_some())
        }
    };
    let precondition_ok = match item.op {
        I18nPluralRuleDeltaOpKind::Add => !has_before && has_after,
        I18nPluralRuleDeltaOpKind::Update => has_before && has_after,
        I18nPluralRuleDeltaOpKind::Remove => has_before && !has_after,
    };
    if !precondition_ok {
        has_precondition_mismatch = true;
        push_flag(
            &mut flags,
            I18nPluralRuleRiskKind::DeltaPreconditionMismatch,
            I18nPluralRulePolicyViolationLevel::Blocking,
            "DELTA_PRECONDITION_MISMATCH",
            format!(
                "op '{}' precondition violated for {} '{}' (has_before={has_before}, has_after={has_after})",
                item.op.as_str(),
                item.kind.as_str(),
                item.subject
            ),
        );
    }

    let policy = &batch.approval_policy;
    let token_valid = policy
        .approval_token
        .as_deref()
        .is_some_and(is_valid_i18n_plural_rule_approval_token);

    // 4. Kind-specific security gates
    match item.kind {
        I18nPluralRuleDeltaItemKind::BaseLocale => {
            is_protected_key = true;
            if let Some(after) = item.after_value.as_deref()
                && !is_valid_locale_tag(after)
            {
                has_plural_completeness_issue = true;
                push_flag(
                    &mut flags,
                    I18nPluralRuleRiskKind::InvalidLocaleTag,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "INVALID_BASE_LOCALE_TAG",
                    format!("target base locale '{after}' is not a valid BCP-47 tag"),
                );
            }
            if !policy.allow_protected_base_locale_change {
                push_flag(
                    &mut flags,
                    I18nPluralRuleRiskKind::ProtectedBaseLocaleViolation,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "PROTECTED_BASE_LOCALE_VIOLATION",
                    "changing base_locale requires allow_protected_base_locale_change",
                );
            } else if policy.require_approval_token_for_protected && !token_valid {
                push_flag(
                    &mut flags,
                    I18nPluralRuleRiskKind::InvalidApprovalToken,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "APPROVAL_TOKEN_INVALID",
                    "valid approval_token required for protected base_locale change",
                );
            }
        }
        I18nPluralRuleDeltaItemKind::ProtectedKeyPrefix => {
            is_protected_key = true;
            if matches!(
                item.op,
                I18nPluralRuleDeltaOpKind::Remove | I18nPluralRuleDeltaOpKind::Update
            ) {
                if !policy.allow_protected_prefix_changes {
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::ProtectedKeyPrefixViolation,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "PROTECTED_PREFIX_VIOLATION",
                        format!(
                            "modifying/removing protected key prefix '{}' requires explicit policy permission",
                            item.subject
                        ),
                    );
                } else if policy.require_approval_token_for_protected && !token_valid {
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::InvalidApprovalToken,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "APPROVAL_TOKEN_INVALID",
                        format!(
                            "valid approval_token required for protected prefix '{}'",
                            item.subject
                        ),
                    );
                }
            }
        }
        I18nPluralRuleDeltaItemKind::LocalePluralRule => {
            let before_protected = item
                .before_locale_rule
                .as_ref()
                .is_some_and(|r| r.protected);
            let is_base_locale = item.subject == batch.base_locale;
            if before_protected || is_base_locale {
                is_protected_key = true;
                if matches!(
                    item.op,
                    I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
                ) {
                    if !policy.allow_protected_locale_changes {
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::ProtectedLocaleViolation,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "PROTECTED_LOCALE_VIOLATION",
                            format!(
                                "locale '{}' is protected and cannot be modified or removed without policy approval",
                                item.subject
                            ),
                        );
                    } else if policy.require_approval_token_for_protected && !token_valid {
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::InvalidApprovalToken,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "APPROVAL_TOKEN_INVALID",
                            format!(
                                "valid approval_token required for protected locale '{}'",
                                item.subject
                            ),
                        );
                    }
                }
            }

            if let Some(after) = &item.after_locale_rule {
                if !is_valid_locale_tag(&after.locale) {
                    has_plural_completeness_issue = true;
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::InvalidLocaleTag,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "INVALID_LOCALE_TAG",
                        format!("locale '{}' is not a valid BCP-47 tag", after.locale),
                    );
                }
                let mut seen_cats = BTreeSet::new();
                let mut has_other = false;
                for br in &after.branches {
                    if !seen_cats.insert(br.category) {
                        has_plural_completeness_issue = true;
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::DuplicatePluralCategory,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "DUPLICATE_PLURAL_CATEGORY",
                            format!(
                                "locale '{}' declares duplicate plural category '{}'",
                                after.locale,
                                br.category.as_str()
                            ),
                        );
                    }
                    if br.category == I18nPluralCategory::Other {
                        has_other = true;
                        if !br.condition_expr.trim().is_empty() {
                            has_plural_completeness_issue = true;
                            push_flag(
                                &mut flags,
                                I18nPluralRuleRiskKind::InvalidPluralCondition,
                                I18nPluralRulePolicyViolationLevel::Blocking,
                                "OTHER_BRANCH_HAS_CONDITION",
                                format!(
                                    "locale '{}' Other fallback branch must not define a condition",
                                    after.locale
                                ),
                            );
                        }
                    } else if br.condition_expr.trim().is_empty() {
                        has_plural_completeness_issue = true;
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::InvalidPluralCondition,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "EMPTY_PLURAL_CONDITION",
                            format!(
                                "locale '{}' branch '{}' must define a non-empty predicate",
                                after.locale,
                                br.category.as_str()
                            ),
                        );
                    }
                }
                if !has_other {
                    has_plural_completeness_issue = true;
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::MissingOtherFallbackBranch,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "MISSING_OTHER_FALLBACK",
                        format!(
                            "locale '{}' is missing mandatory CLDR 'Other' fallback branch",
                            after.locale
                        ),
                    );
                }
            }
        }
        I18nPluralRuleDeltaItemKind::PlaceholderContract => {
            let key = item
                .after_contract
                .as_ref()
                .or(item.before_contract.as_ref())
                .map_or(item.subject.as_str(), |c| c.message_key.as_str());
            let prefix_matched = batch
                .protected_key_prefixes
                .iter()
                .any(|prefix| !prefix.is_empty() && key.starts_with(prefix.as_str()));
            let contract_protected = item.before_contract.as_ref().is_some_and(|c| c.protected)
                || item.after_contract.as_ref().is_some_and(|c| c.protected);

            if prefix_matched || contract_protected {
                is_protected_key = true;
                if matches!(
                    item.op,
                    I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
                ) {
                    let allowed = if prefix_matched {
                        policy.allow_protected_prefix_changes
                            && policy.allow_protected_contract_changes
                    } else {
                        policy.allow_protected_contract_changes
                    };
                    if !allowed {
                        let (risk_kind, code) = if prefix_matched {
                            (
                                I18nPluralRuleRiskKind::ProtectedKeyPrefixViolation,
                                "PROTECTED_KEY_PREFIX_VIOLATION",
                            )
                        } else {
                            (
                                I18nPluralRuleRiskKind::ProtectedContractViolation,
                                "PROTECTED_CONTRACT_VIOLATION",
                            )
                        };
                        push_flag(
                            &mut flags,
                            risk_kind,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            code,
                            format!(
                                "contract '{key}' is protected and cannot be modified/removed without policy approval"
                            ),
                        );
                    } else if policy.require_approval_token_for_protected && !token_valid {
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::InvalidApprovalToken,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "APPROVAL_TOKEN_INVALID",
                            format!("valid approval_token required for protected contract '{key}'"),
                        );
                    }
                }
            }

            // Validate after_contract slots & plural driver invariants
            if let Some(after) = &item.after_contract {
                let mut driver_count = 0usize;
                for (slot_key, spec) in &after.slots {
                    if !is_valid_placeholder_name(slot_key)
                        || !is_valid_placeholder_name(&spec.name)
                        || slot_key != &spec.name
                    {
                        is_contract_breaking = true;
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::InvalidPlaceholderSlot,
                            I18nPluralRulePolicyViolationLevel::Blocking,
                            "INVALID_PLACEHOLDER_SLOT",
                            format!(
                                "contract '{}' has invalid or mismatched slot key '{slot_key}' / name '{}'",
                                after.message_key, spec.name
                            ),
                        );
                    }
                    if spec.plural_driver {
                        driver_count += 1;
                        if !spec.value_type.is_plural_compatible() {
                            is_contract_breaking = true;
                            push_flag(
                                &mut flags,
                                I18nPluralRuleRiskKind::InvalidPlaceholderSlot,
                                I18nPluralRulePolicyViolationLevel::Blocking,
                                "PLURAL_DRIVER_TYPE_INCOMPATIBLE",
                                format!(
                                    "slot '{}' is marked plural_driver but has non-integer type '{}'",
                                    spec.name,
                                    spec.value_type.as_str()
                                ),
                            );
                        }
                    }
                }
                if driver_count > 1 {
                    is_contract_breaking = true;
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::InvalidPlaceholderSlot,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "MULTIPLE_PLURAL_DRIVERS",
                        format!(
                            "contract '{}' declares {driver_count} plural_driver slots (at most 1 allowed)",
                            after.message_key
                        ),
                    );
                }
                if after.plural_required && driver_count == 0 {
                    is_contract_breaking = true;
                    has_plural_completeness_issue = true;
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::InvalidPlaceholderSlot,
                        I18nPluralRulePolicyViolationLevel::Blocking,
                        "MISSING_PLURAL_DRIVER_SLOT",
                        format!(
                            "contract '{}' requires pluralization but has no plural_driver slot",
                            after.message_key
                        ),
                    );
                }
            }

            // Detect breaking placeholder contract changes
            let breaking_level = if policy.allow_breaking_placeholder_changes {
                I18nPluralRulePolicyViolationLevel::Warning
            } else {
                I18nPluralRulePolicyViolationLevel::Blocking
            };

            match (item.before_contract.as_ref(), item.after_contract.as_ref()) {
                (Some(before), None) => {
                    is_contract_breaking = true;
                    push_flag(
                        &mut flags,
                        I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                        breaking_level,
                        "CONTRACT_REMOVED",
                        format!(
                            "removing placeholder contract '{}' breaks runtime format verification",
                            before.message_key
                        ),
                    );
                }
                (Some(before), Some(after)) => {
                    for (name, b_slot) in &before.slots {
                        match after.slots.get(name) {
                            None if b_slot.required => {
                                is_contract_breaking = true;
                                push_flag(
                                    &mut flags,
                                    I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                                    breaking_level,
                                    "REQUIRED_SLOT_REMOVED",
                                    format!(
                                        "required placeholder slot '{name}' removed from '{}'",
                                        before.message_key
                                    ),
                                );
                            }
                            Some(a_slot) => {
                                if b_slot.value_type != a_slot.value_type {
                                    is_contract_breaking = true;
                                    push_flag(
                                        &mut flags,
                                        I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                                        breaking_level,
                                        "SLOT_TYPE_CHANGED",
                                        format!(
                                            "slot '{name}' type changed from {} to {}",
                                            b_slot.value_type.as_str(),
                                            a_slot.value_type.as_str()
                                        ),
                                    );
                                }
                                if b_slot.plural_driver != a_slot.plural_driver {
                                    is_contract_breaking = true;
                                    push_flag(
                                        &mut flags,
                                        I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                                        breaking_level,
                                        "PLURAL_DRIVER_CHANGED",
                                        format!(
                                            "slot '{name}' plural_driver flag changed from {} to {}",
                                            b_slot.plural_driver, a_slot.plural_driver
                                        ),
                                    );
                                }
                            }
                            None => {}
                        }
                    }
                    for (name, a_slot) in &after.slots {
                        if !before.slots.contains_key(name) && a_slot.required {
                            is_contract_breaking = true;
                            push_flag(
                                &mut flags,
                                I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                                breaking_level,
                                "NEW_REQUIRED_SLOT_ADDED",
                                format!(
                                    "new required placeholder slot '{name}' added to '{}'",
                                    after.message_key
                                ),
                            );
                        }
                    }
                    if before.allow_extra_placeholders && !after.allow_extra_placeholders {
                        is_contract_breaking = true;
                        push_flag(
                            &mut flags,
                            I18nPluralRuleRiskKind::PlaceholderContractBreaking,
                            breaking_level,
                            "EXTRA_PLACEHOLDERS_DISALLOWED",
                            format!(
                                "contract '{}' tightened allow_extra_placeholders from true to false",
                                after.message_key
                            ),
                        );
                    }
                }
                _ => {}
            }
        }
        I18nPluralRuleDeltaItemKind::Metadata => {}
    }

    flags.sort();

    let forward_diff = match item.kind {
        I18nPluralRuleDeltaItemKind::LocalePluralRule => build_locale_rule_diff(
            item.before_locale_rule.as_ref(),
            item.after_locale_rule.as_ref(),
        ),
        I18nPluralRuleDeltaItemKind::PlaceholderContract => {
            build_contract_diff(item.before_contract.as_ref(), item.after_contract.as_ref())
        }
        I18nPluralRuleDeltaItemKind::BaseLocale => build_scalar_diff(
            "base_locale",
            item.before_value.as_deref(),
            item.after_value.as_deref(),
        ),
        I18nPluralRuleDeltaItemKind::ProtectedKeyPrefix => build_scalar_diff(
            "protected_key_prefix",
            item.before_value.as_deref(),
            item.after_value.as_deref(),
        ),
        I18nPluralRuleDeltaItemKind::Metadata => build_scalar_diff(
            &item.subject,
            item.before_value.as_deref(),
            item.after_value.as_deref(),
        ),
    };

    let rollback_preview = build_rollback_preview(item, &forward_diff, has_precondition_mismatch);
    let review_status = I18nPluralRuleReviewStatus::Unreviewed;
    let status_badge = derive_item_badge(review_status, &flags);
    let highest_violation_level = highest_level(&flags);

    let mut view = I18nPluralRuleDeltaItemView {
        item_id: item.item_id.clone(),
        kind: item.kind,
        op: item.op,
        subject: item.subject.clone(),
        group_key: item.group_key.clone(),
        tags: item.tags.clone(),
        status_badge,
        review_status,
        highest_violation_level,
        is_protected_key,
        has_plural_completeness_issue,
        is_contract_breaking,
        has_conflict,
        is_idempotent_replay: item.is_idempotent_replay,
        risk_flags: flags,
        forward_diff,
        rollback_preview,
        pending_confirmation: None,
        decision: None,
        item_digest_blake3_hex: String::new(),
    };
    view.item_digest_blake3_hex = compute_item_view_digest(&view);
    view
}

// ============================================================================
// Headless ViewModel State Machine
// ============================================================================

/// Headless, pure data-driven UI ViewModel for I18n Plural Rule & Placeholder Contract Delta Patches.
#[derive(Debug, Clone)]
pub struct I18nPluralRuleDeltaPatchViewModel {
    schema_version: u32,
    view_revision: u64,
    token_nonce: u64,
    patch_id: String,
    sequence: u64,
    workspace_id: String,
    base_locale: String,
    target_base_locale: String,
    base_revision: u64,
    target_revision: u64,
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
    protected_key_prefixes: BTreeSet<String>,
    approval_notes: Vec<String>,
    batch_risk_flags: Vec<I18nPluralRuleRiskFlag>,
    batch_review_status: I18nPluralRuleReviewStatus,
    batch_pending_confirmation: Option<I18nPluralRulePendingConfirmation>,
    batch_decision: Option<I18nPluralRuleReviewDecision>,
    items: BTreeMap<String, I18nPluralRuleDeltaItemView>,
    annotations: BTreeMap<String, I18nPluralRuleDeltaAnnotation>,
    used_confirm_tokens: BTreeSet<String>,
    filter: I18nPluralRuleDeltaFilter,
    sort_order: I18nPluralRuleDeltaSortOrder,
    pagination: I18nPluralRuleDeltaPagination,
    selected_item_id: Option<String>,
}

impl I18nPluralRuleDeltaPatchViewModel {
    /// Projects an `I18nPluralRuleDeltaPatchBatchInput` into a deterministic headless ViewModel.
    #[must_use]
    pub fn from_batch(batch: &I18nPluralRuleDeltaPatchBatchInput) -> Self {
        let expected_payload = compute_i18n_plural_rule_delta_payload_blake3_hex(batch);
        let expected_content =
            compute_i18n_plural_rule_delta_content_blake3_hex(batch, &expected_payload);
        let expected_audit =
            compute_i18n_plural_rule_delta_audit_hash_hex(batch, &expected_content);

        let mut batch_risk_flags = Vec::new();
        let mut passed_integrity_checks = 0u32;
        let total_integrity_checks = 4u32;

        // 1. Digest format checks
        let mut formats_ok = true;
        for (label, digest) in [
            ("base_snapshot_blake3_hex", &batch.base_snapshot_blake3_hex),
            (
                "target_snapshot_blake3_hex",
                &batch.target_snapshot_blake3_hex,
            ),
            ("payload_blake3_hex", &batch.payload_blake3_hex),
            ("content_blake3_hex", &batch.content_blake3_hex),
        ] {
            if !is_valid_i18n_plural_rule_digest_hex(digest) {
                formats_ok = false;
                push_flag(
                    &mut batch_risk_flags,
                    I18nPluralRuleRiskKind::InvalidDigestFormat,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "INVALID_DIGEST_FORMAT",
                    format!("{label} is not a valid 64-char lowercase hex BLAKE3 digest"),
                );
            }
        }
        if formats_ok {
            passed_integrity_checks += 1;
        }

        // 2. Layer-1 payload digest check
        let payload_digest_valid = batch.payload_blake3_hex == expected_payload;
        if payload_digest_valid {
            passed_integrity_checks += 1;
        } else {
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::PayloadDigestMismatch,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "PAYLOAD_DIGEST_MISMATCH",
                "layer-1 payload_blake3_hex does not match canonical delta items",
            );
        }

        // 3. Layer-2 content digest check
        let content_digest_valid = batch.content_blake3_hex == expected_content;
        if content_digest_valid {
            passed_integrity_checks += 1;
        } else {
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::ContentDigestMismatch,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "CONTENT_DIGEST_MISMATCH",
                "layer-2 content_blake3_hex does not match canonical patch envelope",
            );
        }

        // 4. Audit chain verification
        let mut audit_chain_valid = true;
        if let Some(exp_prev) = &batch.expected_prev_audit_hash
            && batch.prev_audit_hash.as_deref() != Some(exp_prev.as_str())
        {
            audit_chain_valid = false;
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::AuditChainBroken,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "AUDIT_CHAIN_PREV_MISMATCH",
                "prev_audit_hash does not match expected predecessor audit hash",
            );
        }
        if let Some(provided_audit) = &batch.audit_hash
            && (!is_valid_i18n_plural_rule_digest_hex(provided_audit)
                || provided_audit != &expected_audit)
        {
            audit_chain_valid = false;
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::AuditChainBroken,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "AUDIT_HASH_MISMATCH",
                "audit_hash does not match canonical audit chain digest",
            );
        }
        if audit_chain_valid {
            passed_integrity_checks += 1;
        }

        let integrity_coverage_bps = (passed_integrity_checks
            * I18N_PLURAL_RULE_DELTA_PATCH_BPS_SCALE)
            / total_integrity_checks;

        // 5. Baseline drift & revision regression
        if let Some(exp_rev) = batch.expected_base_revision
            && batch.base_revision != exp_rev
        {
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::BaselineDrift,
                I18nPluralRulePolicyViolationLevel::Blocking,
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
                I18nPluralRuleRiskKind::BaselineDrift,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "BASE_SNAPSHOT_DRIFT",
                "base_snapshot_blake3_hex differs from expected baseline snapshot",
            );
        }
        if batch.target_revision < batch.base_revision
            && !batch.approval_policy.allow_revision_regression
        {
            push_flag(
                &mut batch_risk_flags,
                I18nPluralRuleRiskKind::RevisionRegression,
                I18nPluralRulePolicyViolationLevel::Blocking,
                "REVISION_REGRESSION",
                format!(
                    "target_revision {} regresses below base_revision {}",
                    batch.target_revision, batch.base_revision
                ),
            );
        }

        // 6. Batch-level base_locale change gate
        if batch.base_locale != batch.target_base_locale {
            if !batch.approval_policy.allow_protected_base_locale_change {
                push_flag(
                    &mut batch_risk_flags,
                    I18nPluralRuleRiskKind::ProtectedBaseLocaleViolation,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "BATCH_BASE_LOCALE_CHANGE_BLOCKED",
                    format!(
                        "base_locale change '{}' -> '{}' blocked by policy",
                        batch.base_locale, batch.target_base_locale
                    ),
                );
            } else if batch.approval_policy.require_approval_token_for_protected
                && !batch
                    .approval_policy
                    .approval_token
                    .as_deref()
                    .is_some_and(is_valid_i18n_plural_rule_approval_token)
            {
                push_flag(
                    &mut batch_risk_flags,
                    I18nPluralRuleRiskKind::InvalidApprovalToken,
                    I18nPluralRulePolicyViolationLevel::Blocking,
                    "BATCH_APPROVAL_TOKEN_INVALID",
                    "valid approval_token required for batch base_locale change",
                );
            }
        }

        batch_risk_flags.sort();

        let mut items = BTreeMap::new();
        for item_input in &batch.items {
            let item_view = evaluate_item(item_input, batch);
            items.insert(item_view.item_id.clone(), item_view);
        }

        let mut approval_notes = batch.approval_notes.clone();
        approval_notes.sort();

        Self {
            schema_version: I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            view_revision: 1,
            token_nonce: 0,
            patch_id: batch.patch_id.clone(),
            sequence: batch.sequence,
            workspace_id: batch.workspace_id.clone(),
            base_locale: batch.base_locale.clone(),
            target_base_locale: batch.target_base_locale.clone(),
            base_revision: batch.base_revision,
            target_revision: batch.target_revision,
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
            audit_hash_hex: batch.audit_hash.clone(),
            protected_key_prefixes: batch.protected_key_prefixes.clone(),
            approval_notes,
            batch_risk_flags,
            batch_review_status: I18nPluralRuleReviewStatus::Unreviewed,
            batch_pending_confirmation: None,
            batch_decision: None,
            items,
            annotations: BTreeMap::new(),
            used_confirm_tokens: BTreeSet::new(),
            filter: I18nPluralRuleDeltaFilter::default(),
            sort_order: I18nPluralRuleDeltaSortOrder::default(),
            pagination: I18nPluralRuleDeltaPagination::default(),
            selected_item_id: None,
        }
    }

    fn check_revision(&self, expected: u64) -> Result<(), I18nPluralRuleDeltaPatchError> {
        if expected != self.view_revision {
            return Err(I18nPluralRuleDeltaPatchError::RevisionConflict {
                expected,
                actual: self.view_revision,
            });
        }
        Ok(())
    }

    fn count_blocking_items(&self) -> u32 {
        self.items
            .values()
            .filter(|i| {
                i.highest_violation_level == Some(I18nPluralRulePolicyViolationLevel::Blocking)
            })
            .count() as u32
    }

    fn count_blocking_batch_flags(&self) -> usize {
        self.batch_risk_flags
            .iter()
            .filter(|f| f.level == I18nPluralRulePolicyViolationLevel::Blocking)
            .count()
    }

    /// Executes a deterministic state-machine action with optimistic concurrency control.
    pub fn dispatch(
        &mut self,
        action: I18nPluralRuleDeltaPatchAction,
    ) -> Result<I18nPluralRuleDeltaPatchDispatchResult, I18nPluralRuleDeltaPatchError> {
        let mut intents = Vec::new();
        match action {
            I18nPluralRuleDeltaPatchAction::SelectItem { item_id } => {
                if let Some(ref id) = item_id
                    && !self.items.contains_key(id)
                {
                    return Err(I18nPluralRuleDeltaPatchError::UnknownItemId {
                        item_id: id.clone(),
                    });
                }
                self.selected_item_id = item_id;
                self.view_revision += 1;
            }
            I18nPluralRuleDeltaPatchAction::SetFilter(filter) => {
                self.filter = filter;
                self.pagination.page = 1;
                self.view_revision += 1;
            }
            I18nPluralRuleDeltaPatchAction::ResetFilter => {
                self.filter = I18nPluralRuleDeltaFilter::default();
                self.pagination.page = 1;
                self.view_revision += 1;
            }
            I18nPluralRuleDeltaPatchAction::SetSortOrder(order) => {
                self.sort_order = order;
                self.view_revision += 1;
            }
            I18nPluralRuleDeltaPatchAction::SetPagination(mut pagination) => {
                if pagination.page == 0 {
                    pagination.page = 1;
                }
                if pagination.page_size == 0 {
                    pagination.page_size = I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_PAGE_SIZE;
                }
                self.pagination = pagination;
                self.view_revision += 1;
            }
            I18nPluralRuleDeltaPatchAction::RequestItemDecision {
                item_id,
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::EmptyActor);
                }
                let blocking_flags = {
                    let item = self.items.get(&item_id).ok_or_else(|| {
                        I18nPluralRuleDeltaPatchError::UnknownItemId {
                            item_id: item_id.clone(),
                        }
                    })?;
                    item.risk_flags
                        .iter()
                        .filter(|f| f.level == I18nPluralRulePolicyViolationLevel::Blocking)
                        .count()
                };
                if verdict == I18nPluralRuleReviewVerdict::Approve && blocking_flags > 0 {
                    return Err(
                        I18nPluralRuleDeltaPatchError::BlockingItemCannotBeApproved {
                            item_id,
                            blocking_flags,
                        },
                    );
                }

                self.token_nonce += 1;
                let confirm_token = compute_confirm_token(
                    &self.patch_id,
                    &item_id,
                    verdict,
                    &actor,
                    &note,
                    self.view_revision,
                    self.token_nonce,
                );
                let next_rev = self.view_revision + 1;
                if let Some(item) = self.items.get_mut(&item_id) {
                    item.pending_confirmation = Some(I18nPluralRulePendingConfirmation {
                        verdict,
                        actor,
                        note,
                        confirm_token: confirm_token.clone(),
                        issued_at_revision: next_rev,
                    });
                    item.review_status = I18nPluralRuleReviewStatus::PendingConfirmation;
                    item.status_badge = derive_item_badge(item.review_status, &item.risk_flags);
                    item.item_digest_blake3_hex = compute_item_view_digest(item);
                }
                self.view_revision = next_rev;
                intents.push(I18nPluralRuleDeltaPatchIntent::ItemDecisionPending {
                    item_id,
                    verdict,
                    confirm_token,
                });
            }
            I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
                item_id,
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(I18nPluralRuleDeltaPatchError::TokenAlreadyConsumed {
                        confirm_token,
                    });
                }
                let pending = {
                    let item = self.items.get(&item_id).ok_or_else(|| {
                        I18nPluralRuleDeltaPatchError::UnknownItemId {
                            item_id: item_id.clone(),
                        }
                    })?;
                    let pending = item.pending_confirmation.clone().ok_or_else(|| {
                        I18nPluralRuleDeltaPatchError::NoPendingConfirmation {
                            target: item_id.clone(),
                        }
                    })?;
                    if pending.confirm_token != confirm_token {
                        return Err(I18nPluralRuleDeltaPatchError::InvalidConfirmToken {
                            target: item_id,
                        });
                    }
                    let blocking_flags = item
                        .risk_flags
                        .iter()
                        .filter(|f| f.level == I18nPluralRulePolicyViolationLevel::Blocking)
                        .count();
                    if pending.verdict == I18nPluralRuleReviewVerdict::Approve && blocking_flags > 0
                    {
                        return Err(
                            I18nPluralRuleDeltaPatchError::BlockingItemCannotBeApproved {
                                item_id,
                                blocking_flags,
                            },
                        );
                    }
                    pending
                };

                let next_rev = self.view_revision + 1;
                self.used_confirm_tokens.insert(confirm_token.clone());
                if let Some(item) = self.items.get_mut(&item_id) {
                    item.pending_confirmation = None;
                    item.review_status = pending.verdict.to_committed_status();
                    item.decision = Some(I18nPluralRuleReviewDecision {
                        verdict: pending.verdict,
                        actor: pending.actor,
                        note: pending.note,
                        confirm_token: confirm_token.clone(),
                        committed_at_revision: next_rev,
                    });
                    item.status_badge = derive_item_badge(item.review_status, &item.risk_flags);
                    item.item_digest_blake3_hex = compute_item_view_digest(item);
                }
                self.view_revision = next_rev;
                intents.push(I18nPluralRuleDeltaPatchIntent::ItemDecisionCommitted {
                    item_id,
                    verdict: pending.verdict,
                    confirm_token,
                });
            }
            I18nPluralRuleDeltaPatchAction::CancelItemDecision {
                item_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let item = self.items.get_mut(&item_id).ok_or_else(|| {
                    I18nPluralRuleDeltaPatchError::UnknownItemId {
                        item_id: item_id.clone(),
                    }
                })?;
                if item.pending_confirmation.is_none() {
                    return Err(I18nPluralRuleDeltaPatchError::NoPendingConfirmation {
                        target: item_id,
                    });
                }
                item.pending_confirmation = None;
                item.review_status = item
                    .decision
                    .as_ref()
                    .map_or(I18nPluralRuleReviewStatus::Unreviewed, |d| {
                        d.verdict.to_committed_status()
                    });
                item.status_badge = derive_item_badge(item.review_status, &item.risk_flags);
                item.item_digest_blake3_hex = compute_item_view_digest(item);
                self.view_revision += 1;
                intents.push(I18nPluralRuleDeltaPatchIntent::ItemDecisionCancelled { item_id });
            }
            I18nPluralRuleDeltaPatchAction::RequestBatchDecision {
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::EmptyActor);
                }
                let blocking_items = self.count_blocking_items();
                let blocking_batch_flags = self.count_blocking_batch_flags();
                if verdict == I18nPluralRuleReviewVerdict::Approve
                    && (blocking_items > 0 || blocking_batch_flags > 0)
                {
                    return Err(
                        I18nPluralRuleDeltaPatchError::BlockingBatchCannotBeApproved {
                            blocking_items,
                            blocking_batch_flags,
                        },
                    );
                }

                self.token_nonce += 1;
                let confirm_token = compute_confirm_token(
                    &self.patch_id,
                    "__batch__",
                    verdict,
                    &actor,
                    &note,
                    self.view_revision,
                    self.token_nonce,
                );
                let next_rev = self.view_revision + 1;
                self.batch_pending_confirmation = Some(I18nPluralRulePendingConfirmation {
                    verdict,
                    actor,
                    note,
                    confirm_token: confirm_token.clone(),
                    issued_at_revision: next_rev,
                });
                self.batch_review_status = I18nPluralRuleReviewStatus::PendingConfirmation;
                self.view_revision = next_rev;
                intents.push(I18nPluralRuleDeltaPatchIntent::BatchDecisionPending {
                    patch_id: self.patch_id.clone(),
                    verdict,
                    confirm_token,
                });
            }
            I18nPluralRuleDeltaPatchAction::ConfirmBatchDecision {
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.used_confirm_tokens.contains(&confirm_token) {
                    return Err(I18nPluralRuleDeltaPatchError::TokenAlreadyConsumed {
                        confirm_token,
                    });
                }
                let pending = self.batch_pending_confirmation.clone().ok_or_else(|| {
                    I18nPluralRuleDeltaPatchError::NoPendingConfirmation {
                        target: self.patch_id.clone(),
                    }
                })?;
                if pending.confirm_token != confirm_token {
                    return Err(I18nPluralRuleDeltaPatchError::InvalidConfirmToken {
                        target: self.patch_id.clone(),
                    });
                }
                let blocking_items = self.count_blocking_items();
                let blocking_batch_flags = self.count_blocking_batch_flags();
                if pending.verdict == I18nPluralRuleReviewVerdict::Approve
                    && (blocking_items > 0 || blocking_batch_flags > 0)
                {
                    return Err(
                        I18nPluralRuleDeltaPatchError::BlockingBatchCannotBeApproved {
                            blocking_items,
                            blocking_batch_flags,
                        },
                    );
                }

                let next_rev = self.view_revision + 1;
                self.used_confirm_tokens.insert(confirm_token.clone());
                self.batch_pending_confirmation = None;
                self.batch_review_status = pending.verdict.to_committed_status();
                self.batch_decision = Some(I18nPluralRuleReviewDecision {
                    verdict: pending.verdict,
                    actor: pending.actor,
                    note: pending.note,
                    confirm_token: confirm_token.clone(),
                    committed_at_revision: next_rev,
                });
                self.view_revision = next_rev;
                intents.push(I18nPluralRuleDeltaPatchIntent::BatchDecisionCommitted {
                    patch_id: self.patch_id.clone(),
                    verdict: pending.verdict,
                    confirm_token,
                });
            }
            I18nPluralRuleDeltaPatchAction::CancelBatchDecision {
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.batch_pending_confirmation.is_none() {
                    return Err(I18nPluralRuleDeltaPatchError::NoPendingConfirmation {
                        target: self.patch_id.clone(),
                    });
                }
                self.batch_pending_confirmation = None;
                self.batch_review_status = self
                    .batch_decision
                    .as_ref()
                    .map_or(I18nPluralRuleReviewStatus::Unreviewed, |d| {
                        d.verdict.to_committed_status()
                    });
                self.view_revision += 1;
                intents.push(I18nPluralRuleDeltaPatchIntent::BatchDecisionCancelled {
                    patch_id: self.patch_id.clone(),
                });
            }
            I18nPluralRuleDeltaPatchAction::AddAnnotation {
                input,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if input.annotation_id.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::InvalidAnnotationId);
                }
                if input.author.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::EmptyActor);
                }
                if input.body.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::EmptyAnnotationBody);
                }
                if self.annotations.contains_key(&input.annotation_id) {
                    return Err(I18nPluralRuleDeltaPatchError::DuplicateAnnotationId {
                        annotation_id: input.annotation_id,
                    });
                }
                if let Some(ref item_id) = input.item_id
                    && !self.items.contains_key(item_id)
                {
                    return Err(I18nPluralRuleDeltaPatchError::UnknownItemId {
                        item_id: item_id.clone(),
                    });
                }
                let next_rev = self.view_revision + 1;
                let id = input.annotation_id.clone();
                self.annotations.insert(
                    id.clone(),
                    I18nPluralRuleDeltaAnnotation {
                        annotation_id: input.annotation_id,
                        item_id: input.item_id,
                        author: input.author,
                        body: input.body,
                        revision: next_rev,
                    },
                );
                self.view_revision = next_rev;
                intents
                    .push(I18nPluralRuleDeltaPatchIntent::AnnotationUpserted { annotation_id: id });
            }
            I18nPluralRuleDeltaPatchAction::UpdateAnnotation {
                annotation_id,
                body,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if body.trim().is_empty() {
                    return Err(I18nPluralRuleDeltaPatchError::EmptyAnnotationBody);
                }
                let next_rev = self.view_revision + 1;
                let ann = self.annotations.get_mut(&annotation_id).ok_or_else(|| {
                    I18nPluralRuleDeltaPatchError::UnknownAnnotationId {
                        annotation_id: annotation_id.clone(),
                    }
                })?;
                ann.body = body;
                ann.revision = next_rev;
                self.view_revision = next_rev;
                intents.push(I18nPluralRuleDeltaPatchIntent::AnnotationUpserted { annotation_id });
            }
            I18nPluralRuleDeltaPatchAction::DeleteAnnotation {
                annotation_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.annotations.remove(&annotation_id).is_none() {
                    return Err(I18nPluralRuleDeltaPatchError::UnknownAnnotationId {
                        annotation_id,
                    });
                }
                self.view_revision += 1;
                intents.push(I18nPluralRuleDeltaPatchIntent::AnnotationDeleted { annotation_id });
            }
        }

        Ok(I18nPluralRuleDeltaPatchDispatchResult {
            view_revision: self.view_revision,
            intents,
        })
    }

    /// Projects the current ViewModel state into a deterministic, digest-sealed view snapshot.
    #[must_use]
    pub fn view(&self) -> I18nPluralRuleDeltaPatchView {
        let mut groups: BTreeMap<String, I18nPluralRuleGroupSummary> = BTreeMap::new();
        let mut blocking_items = 0u32;
        let mut warning_items = 0u32;
        let mut protected_prefix_items = 0u32;
        let mut plural_incomplete_items = 0u32;
        let mut contract_breaking_items = 0u32;
        let mut conflict_items = 0u32;
        let mut approved_items = 0u32;
        let mut rejected_items = 0u32;
        let mut deferred_items = 0u32;
        let mut rolled_back_items = 0u32;
        let mut pending_items = 0u32;
        let mut unreviewed_items = 0u32;

        for item in self.items.values() {
            let g = groups.entry(item.group_key.clone()).or_insert_with(|| {
                I18nPluralRuleGroupSummary {
                    group_key: item.group_key.clone(),
                    total_items: 0,
                    blocking_items: 0,
                    warning_items: 0,
                    approved_items: 0,
                    rejected_items: 0,
                    deferred_items: 0,
                    rolled_back_items: 0,
                }
            });
            g.total_items += 1;

            match item.highest_violation_level {
                Some(I18nPluralRulePolicyViolationLevel::Blocking) => {
                    blocking_items += 1;
                    g.blocking_items += 1;
                }
                Some(I18nPluralRulePolicyViolationLevel::Warning) => {
                    warning_items += 1;
                    g.warning_items += 1;
                }
                _ => {}
            }
            if item.is_protected_key {
                protected_prefix_items += 1;
            }
            if item.has_plural_completeness_issue {
                plural_incomplete_items += 1;
            }
            if item.is_contract_breaking {
                contract_breaking_items += 1;
            }
            if item.has_conflict {
                conflict_items += 1;
            }

            match item.review_status {
                I18nPluralRuleReviewStatus::Approved => {
                    approved_items += 1;
                    g.approved_items += 1;
                }
                I18nPluralRuleReviewStatus::Rejected => {
                    rejected_items += 1;
                    g.rejected_items += 1;
                }
                I18nPluralRuleReviewStatus::Deferred => {
                    deferred_items += 1;
                    g.deferred_items += 1;
                }
                I18nPluralRuleReviewStatus::RolledBack => {
                    rolled_back_items += 1;
                    g.rolled_back_items += 1;
                }
                I18nPluralRuleReviewStatus::PendingConfirmation => pending_items += 1,
                I18nPluralRuleReviewStatus::Unreviewed => unreviewed_items += 1,
            }
        }

        // Filter
        let needle = self.filter.search_query.trim().to_ascii_lowercase();
        let mut filtered: Vec<&I18nPluralRuleDeltaItemView> = self
            .items
            .values()
            .filter(|item| matches_filter(item, &self.filter, &needle))
            .collect();

        // Sort deterministically
        let sort_order = self.sort_order;
        filtered.sort_by(|a, b| compare_items(a, b, sort_order));

        let filtered_count = filtered.len() as u32;
        let page_size = self.pagination.page_size.max(1);
        let total_pages = if filtered_count == 0 {
            1
        } else {
            filtered_count.div_ceil(page_size)
        };
        let clamped_page = self.pagination.page.clamp(1, total_pages);
        let start = ((clamped_page - 1) as usize).saturating_mul(page_size as usize);
        let page_items: Vec<I18nPluralRuleDeltaItemView> = filtered
            .into_iter()
            .skip(start)
            .take(page_size as usize)
            .cloned()
            .collect();

        let blocking_batch_flags = self.count_blocking_batch_flags();
        let can_approve_batch = blocking_items == 0 && blocking_batch_flags == 0;

        let mut all_batch_and_item_flags = self.batch_risk_flags.clone();
        for item in self.items.values() {
            all_batch_and_item_flags.extend(item.risk_flags.iter().cloned());
        }
        let batch_highest_level = highest_level(&all_batch_and_item_flags);
        let batch_badge = derive_item_badge(self.batch_review_status, &all_batch_and_item_flags);

        let summary = I18nPluralRuleBatchSummaryView {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_locale: self.base_locale.clone(),
            target_base_locale: self.target_base_locale.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            author: self.author.clone(),
            reason: self.reason.clone(),
            status_badge: batch_badge,
            review_status: self.batch_review_status,
            highest_violation_level: batch_highest_level,
            payload_digest_valid: self.payload_digest_valid,
            content_digest_valid: self.content_digest_valid,
            audit_chain_valid: self.audit_chain_valid,
            integrity_coverage_bps: self.integrity_coverage_bps,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            expected_payload_blake3_hex: self.expected_payload_blake3_hex.clone(),
            expected_content_blake3_hex: self.expected_content_blake3_hex.clone(),
            audit_hash_hex: self.audit_hash_hex.clone(),
            protected_key_prefixes: self.protected_key_prefixes.clone(),
            total_items: self.items.len() as u32,
            filtered_items: filtered_count,
            blocking_items,
            warning_items,
            protected_prefix_items,
            plural_incomplete_items,
            contract_breaking_items,
            conflict_items,
            approved_items,
            rejected_items,
            deferred_items,
            rolled_back_items,
            pending_items,
            unreviewed_items,
            can_approve_batch,
            batch_risk_flags: self.batch_risk_flags.clone(),
            approval_notes: self.approval_notes.clone(),
            batch_pending_confirmation: self.batch_pending_confirmation.clone(),
            batch_decision: self.batch_decision.clone(),
            groups,
        };

        let mut view = I18nPluralRuleDeltaPatchView {
            schema_version: self.schema_version,
            view_revision: self.view_revision,
            summary,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination: I18nPluralRuleDeltaPagination {
                page: clamped_page,
                page_size,
            },
            total_pages,
            selected_item_id: self.selected_item_id.clone(),
            items: page_items,
            annotations: self.annotations.clone(),
            view_digest_blake3_hex: String::new(),
        };
        view.view_digest_blake3_hex = compute_i18n_plural_rule_delta_view_digest_blake3(&view);
        view
    }
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    haystack.to_ascii_lowercase().contains(needle_lower)
}

fn matches_filter(
    item: &I18nPluralRuleDeltaItemView,
    filter: &I18nPluralRuleDeltaFilter,
    needle_lower: &str,
) -> bool {
    if !filter.kinds.is_empty() && !filter.kinds.contains(&item.kind) {
        return false;
    }
    if !filter.ops.is_empty() && !filter.ops.contains(&item.op) {
        return false;
    }
    if !filter.badges.is_empty() && !filter.badges.contains(&item.status_badge) {
        return false;
    }
    if !filter.review_statuses.is_empty() && !filter.review_statuses.contains(&item.review_status) {
        return false;
    }
    if let Some(min_lvl) = filter.min_violation_level {
        let Some(actual) = item.highest_violation_level else {
            return false;
        };
        if actual.rank() < min_lvl.rank() {
            return false;
        }
    }
    if !filter.group_keys.is_empty() && !filter.group_keys.contains(&item.group_key) {
        return false;
    }
    if filter.only_protected_prefix && !item.is_protected_key {
        return false;
    }
    if filter.only_plural_incomplete && !item.has_plural_completeness_issue {
        return false;
    }
    if filter.only_contract_breaking && !item.is_contract_breaking {
        return false;
    }
    if filter.only_conflicts && !item.has_conflict {
        return false;
    }
    if !needle_lower.is_empty() {
        let matched = contains_ascii_ci(&item.item_id, needle_lower)
            || contains_ascii_ci(&item.subject, needle_lower)
            || contains_ascii_ci(&item.group_key, needle_lower)
            || item.tags.iter().any(|t| contains_ascii_ci(t, needle_lower))
            || item.risk_flags.iter().any(|f| {
                contains_ascii_ci(&f.code, needle_lower)
                    || contains_ascii_ci(&f.message, needle_lower)
            })
            || item.forward_diff.iter().any(|d| {
                contains_ascii_ci(&d.field, needle_lower)
                    || d.before
                        .as_deref()
                        .is_some_and(|v| contains_ascii_ci(v, needle_lower))
                    || d.after
                        .as_deref()
                        .is_some_and(|v| contains_ascii_ci(v, needle_lower))
            });
        if !matched {
            return false;
        }
    }
    true
}

fn compare_items(
    a: &I18nPluralRuleDeltaItemView,
    b: &I18nPluralRuleDeltaItemView,
    order: I18nPluralRuleDeltaSortOrder,
) -> Ordering {
    match order {
        I18nPluralRuleDeltaSortOrder::ItemIdAsc => a.item_id.cmp(&b.item_id),
        I18nPluralRuleDeltaSortOrder::ItemIdDesc => b.item_id.cmp(&a.item_id),
        I18nPluralRuleDeltaSortOrder::SeverityDesc => {
            let ra = a.highest_violation_level.map_or(0, |l| l.rank() + 1);
            let rb = b.highest_violation_level.map_or(0, |l| l.rank() + 1);
            rb.cmp(&ra).then_with(|| a.item_id.cmp(&b.item_id))
        }
        I18nPluralRuleDeltaSortOrder::KindAsc => {
            a.kind.cmp(&b.kind).then_with(|| a.item_id.cmp(&b.item_id))
        }
        I18nPluralRuleDeltaSortOrder::SubjectAsc => a
            .subject
            .cmp(&b.subject)
            .then_with(|| a.item_id.cmp(&b.item_id)),
        I18nPluralRuleDeltaSortOrder::StatusAsc => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| a.item_id.cmp(&b.item_id)),
    }
}

// ============================================================================
// Cross-Version View Diff & Batch Rollback Rehearsal
// ============================================================================

/// Compares two projected views and returns a deterministic, BLAKE3-sealed diff.
#[must_use]
pub fn compare_i18n_plural_rule_delta_patch_views(
    before: &I18nPluralRuleDeltaPatchView,
    after: &I18nPluralRuleDeltaPatchView,
) -> I18nPluralRuleViewVersionDiff {
    let before_items: BTreeMap<&str, &I18nPluralRuleDeltaItemView> = before
        .items
        .iter()
        .map(|i| (i.item_id.as_str(), i))
        .collect();
    let after_items: BTreeMap<&str, &I18nPluralRuleDeltaItemView> = after
        .items
        .iter()
        .map(|i| (i.item_id.as_str(), i))
        .collect();

    let mut added_item_ids = BTreeSet::new();
    let mut removed_item_ids = BTreeSet::new();
    let mut changed_item_ids = BTreeSet::new();
    let mut status_transitions = BTreeMap::new();

    for (id, a_item) in &after_items {
        match before_items.get(id) {
            None => {
                added_item_ids.insert((*id).to_owned());
            }
            Some(b_item) => {
                if b_item.item_digest_blake3_hex != a_item.item_digest_blake3_hex {
                    changed_item_ids.insert((*id).to_owned());
                }
                if b_item.review_status != a_item.review_status {
                    status_transitions.insert(
                        (*id).to_owned(),
                        (b_item.review_status, a_item.review_status),
                    );
                }
            }
        }
    }
    for id in before_items.keys() {
        if !after_items.contains_key(id) {
            removed_item_ids.insert((*id).to_owned());
        }
    }

    let mut added_annotation_ids = BTreeSet::new();
    let mut removed_annotation_ids = BTreeSet::new();
    let mut changed_annotation_ids = BTreeSet::new();

    for (id, a_ann) in &after.annotations {
        match before.annotations.get(id) {
            None => {
                added_annotation_ids.insert(id.clone());
            }
            Some(b_ann) if b_ann != a_ann => {
                changed_annotation_ids.insert(id.clone());
            }
            Some(_) => {}
        }
    }
    for id in before.annotations.keys() {
        if !after.annotations.contains_key(id) {
            removed_annotation_ids.insert(id.clone());
        }
    }

    let batch_status_changed = before.summary.review_status != after.summary.review_status;

    let mut h = Blake3Hasher::new();
    hash_str(&mut h, VERSION_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut h, before.view_revision);
    hash_u64(&mut h, after.view_revision);
    hash_str(&mut h, &before.view_digest_blake3_hex);
    hash_str(&mut h, &after.view_digest_blake3_hex);
    hash_bool(&mut h, batch_status_changed);
    hash_str(&mut h, before.summary.review_status.as_str());
    hash_str(&mut h, after.summary.review_status.as_str());
    for id in &added_item_ids {
        hash_str(&mut h, id);
    }
    for id in &removed_item_ids {
        hash_str(&mut h, id);
    }
    for id in &changed_item_ids {
        hash_str(&mut h, id);
    }
    for (id, (from_s, to_s)) in &status_transitions {
        hash_str(&mut h, id);
        hash_str(&mut h, from_s.as_str());
        hash_str(&mut h, to_s.as_str());
    }
    for id in &added_annotation_ids {
        hash_str(&mut h, id);
    }
    for id in &removed_annotation_ids {
        hash_str(&mut h, id);
    }
    for id in &changed_annotation_ids {
        hash_str(&mut h, id);
    }
    let diff_digest_blake3_hex = hash_to_hex(&h.finalize());

    I18nPluralRuleViewVersionDiff {
        before_view_revision: before.view_revision,
        after_view_revision: after.view_revision,
        before_digest_blake3_hex: before.view_digest_blake3_hex.clone(),
        after_digest_blake3_hex: after.view_digest_blake3_hex.clone(),
        batch_status_changed,
        before_batch_status: before.summary.review_status,
        after_batch_status: after.summary.review_status,
        added_item_ids,
        removed_item_ids,
        changed_item_ids,
        status_transitions,
        added_annotation_ids,
        removed_annotation_ids,
        changed_annotation_ids,
        diff_digest_blake3_hex,
    }
}

/// Rehearses a deterministic batch-level rollback across all items in reverse canonical order.
#[must_use]
pub fn rehearse_i18n_plural_rule_delta_patch_rollback(
    view: &I18nPluralRuleDeltaPatchView,
) -> I18nPluralRuleBatchRollbackRehearsal {
    let mut blocking_reasons = Vec::new();
    if !view.summary.payload_digest_valid {
        blocking_reasons
            .push("layer-1 payload_blake3_hex mismatch prevents safe rollback".to_owned());
    }
    if !view.summary.content_digest_valid {
        blocking_reasons
            .push("layer-2 content_blake3_hex mismatch prevents safe rollback".to_owned());
    }
    if !view.summary.audit_chain_valid {
        blocking_reasons.push("audit chain verification failed".to_owned());
    }

    let mut ordered_items: Vec<&I18nPluralRuleDeltaItemView> = view.items.iter().collect();
    // Reverse dependency order: Metadata -> PlaceholderContract -> LocalePluralRule -> ProtectedKeyPrefix -> BaseLocale, then item_id desc
    ordered_items.sort_by(|a, b| b.kind.cmp(&a.kind).then_with(|| b.item_id.cmp(&a.item_id)));

    let mut steps = Vec::with_capacity(ordered_items.len());
    let mut restorable_count = 0u32;
    let mut blocked_count = 0u32;

    for (idx, item) in ordered_items.iter().enumerate() {
        let mut step_blocking_reason = None;
        if !item.rollback_preview.restorable {
            step_blocking_reason = Some(item.rollback_preview.summary.clone());
        } else if item.has_conflict {
            step_blocking_reason = Some(format!(
                "item '{}' has unresolved patch conflict",
                item.item_id
            ));
        }
        let restorable = step_blocking_reason.is_none();
        if restorable {
            restorable_count += 1;
        } else {
            blocked_count += 1;
            if let Some(ref reason) = step_blocking_reason {
                blocking_reasons.push(reason.clone());
            }
        }
        steps.push(I18nPluralRuleRollbackRehearsalStep {
            step_index: (idx + 1) as u32,
            item_id: item.item_id.clone(),
            kind: item.kind,
            subject: item.subject.clone(),
            inverse_op: item.rollback_preview.inverse_op,
            restorable,
            blocking_reason: step_blocking_reason,
            summary: item.rollback_preview.summary.clone(),
        });
    }

    let can_rollback = blocking_reasons.is_empty() && blocked_count == 0;

    let mut h = Blake3Hasher::new();
    hash_str(&mut h, ROLLBACK_REHEARSAL_DIGEST_DOMAIN);
    hash_str(&mut h, &view.summary.patch_id);
    hash_str(&mut h, &view.summary.workspace_id);
    hash_u64(&mut h, view.summary.target_revision);
    hash_u64(&mut h, view.summary.base_revision);
    hash_bool(&mut h, can_rollback);
    hash_u32(&mut h, restorable_count);
    hash_u32(&mut h, blocked_count);
    for reason in &blocking_reasons {
        hash_str(&mut h, reason);
    }
    for step in &steps {
        hash_u32(&mut h, step.step_index);
        hash_str(&mut h, &step.item_id);
        hash_str(&mut h, step.kind.as_str());
        hash_str(&mut h, &step.subject);
        hash_str(&mut h, step.inverse_op.as_str());
        hash_bool(&mut h, step.restorable);
        hash_opt_str(&mut h, step.blocking_reason.as_deref());
    }
    let rehearsal_digest_blake3_hex = hash_to_hex(&h.finalize());

    I18nPluralRuleBatchRollbackRehearsal {
        patch_id: view.summary.patch_id.clone(),
        workspace_id: view.summary.workspace_id.clone(),
        from_revision: view.summary.target_revision,
        to_revision: view.summary.base_revision,
        can_rollback,
        restorable_count,
        blocked_count,
        blocking_reasons,
        steps,
        rehearsal_digest_blake3_hex,
    }
}

// ============================================================================
// LF-Only Text Summary Formatter
// ============================================================================

/// Writes a deterministic LF-only human-readable summary into `out` (reusing buffer capacity).
pub fn format_i18n_plural_rule_delta_patch_summary_into(
    view: &I18nPluralRuleDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.summary;
    let _ = writeln!(
        out,
        "I18n Plural Rule Delta Patch Summary (schema v{}, view rev {})",
        view.schema_version, view.view_revision
    );
    let _ = writeln!(
        out,
        "patch_id={} sequence={} workspace={} base_locale={}->{} rev={}->{}",
        s.patch_id,
        s.sequence,
        s.workspace_id,
        s.base_locale,
        s.target_base_locale,
        s.base_revision,
        s.target_revision
    );
    let _ = writeln!(
        out,
        "badge={} review_status={} can_approve_batch={} integrity_bps={}",
        s.status_badge.as_str(),
        s.review_status.as_str(),
        s.can_approve_batch,
        s.integrity_coverage_bps
    );
    let _ = writeln!(
        out,
        "items: total={} filtered={} blocking={} warning={} protected={} plural_incomplete={} contract_breaking={} conflicts={}",
        s.total_items,
        s.filtered_items,
        s.blocking_items,
        s.warning_items,
        s.protected_prefix_items,
        s.plural_incomplete_items,
        s.contract_breaking_items,
        s.conflict_items
    );
    let _ = writeln!(
        out,
        "decisions: approved={} rejected={} deferred={} rolled_back={} pending={} unreviewed={}",
        s.approved_items,
        s.rejected_items,
        s.deferred_items,
        s.rolled_back_items,
        s.pending_items,
        s.unreviewed_items
    );
    let _ = writeln!(
        out,
        "page={}/{} page_size={} sort={} annotations={} view_digest={}",
        view.pagination.page,
        view.total_pages,
        view.pagination.page_size,
        view.sort_order.as_str(),
        view.annotations.len(),
        view.view_digest_blake3_hex
    );
    if !s.batch_risk_flags.is_empty() {
        let _ = writeln!(out, "batch_risk_flags:");
        for flag in &s.batch_risk_flags {
            let _ = writeln!(
                out,
                "  - [{}] {} ({}): {}",
                flag.level.as_str(),
                flag.code,
                flag.kind.as_str(),
                sanitize_lf(&flag.message)
            );
        }
    }
    for item in &view.items {
        let _ = writeln!(
            out,
            "item {} [{} {}] subject={} group={} badge={} review={} flags={}",
            item.item_id,
            item.kind.as_str(),
            item.op.as_str(),
            item.subject,
            item.group_key,
            item.status_badge.as_str(),
            item.review_status.as_str(),
            item.risk_flags.len()
        );
    }
}

/// Returns a deterministic LF-only human-readable summary string.
#[must_use]
pub fn format_i18n_plural_rule_delta_patch_summary(view: &I18nPluralRuleDeltaPatchView) -> String {
    let mut out = String::with_capacity(512);
    format_i18n_plural_rule_delta_patch_summary_into(view, &mut out);
    out
}

fn sanitize_lf(s: &str) -> String {
    s.replace("\r\n", " ").replace(['\r', '\n'], " ")
}

// ============================================================================
// Strict JSON Writer (*_into)
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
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
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_str_set<'a>(out: &mut String, iter: impl Iterator<Item = &'a str>) {
    out.push('[');
    for (idx, s) in iter.enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, s);
    }
    out.push(']');
}

fn write_json_risk_flag(out: &mut String, f: &I18nPluralRuleRiskFlag) {
    out.push_str("{\"kind\":");
    write_json_str(out, f.kind.as_str());
    out.push_str(",\"level\":");
    write_json_str(out, f.level.as_str());
    out.push_str(",\"code\":");
    write_json_str(out, &f.code);
    out.push_str(",\"message\":");
    write_json_str(out, &f.message);
    out.push('}');
}

fn write_json_diff_line(out: &mut String, l: &I18nPluralRuleDiffLine) {
    out.push_str("{\"field\":");
    write_json_str(out, &l.field);
    out.push_str(",\"kind\":");
    write_json_str(out, l.kind.as_str());
    out.push_str(",\"before\":");
    write_json_opt_str(out, l.before.as_deref());
    out.push_str(",\"after\":");
    write_json_opt_str(out, l.after.as_deref());
    out.push('}');
}

fn write_json_pending(out: &mut String, p: Option<&I18nPluralRulePendingConfirmation>) {
    match p {
        None => out.push_str("null"),
        Some(v) => {
            out.push_str("{\"verdict\":");
            write_json_str(out, v.verdict.as_str());
            out.push_str(",\"actor\":");
            write_json_str(out, &v.actor);
            out.push_str(",\"note\":");
            write_json_str(out, &v.note);
            out.push_str(",\"confirm_token\":");
            write_json_str(out, &v.confirm_token);
            let _ = write!(out, ",\"issued_at_revision\":{}}}", v.issued_at_revision);
        }
    }
}

fn write_json_decision(out: &mut String, d: Option<&I18nPluralRuleReviewDecision>) {
    match d {
        None => out.push_str("null"),
        Some(v) => {
            out.push_str("{\"verdict\":");
            write_json_str(out, v.verdict.as_str());
            out.push_str(",\"actor\":");
            write_json_str(out, &v.actor);
            out.push_str(",\"note\":");
            write_json_str(out, &v.note);
            out.push_str(",\"confirm_token\":");
            write_json_str(out, &v.confirm_token);
            let _ = write!(
                out,
                ",\"committed_at_revision\":{}}}",
                v.committed_at_revision
            );
        }
    }
}

/// Serializes `I18nPluralRuleDeltaPatchView` into strict deterministic JSON (reusing `out`).
pub fn format_i18n_plural_rule_delta_patch_view_json_into(
    view: &I18nPluralRuleDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.summary;
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"summary\":{{\"patch_id\":",
        view.schema_version, view.view_revision
    );
    write_json_str(out, &s.patch_id);
    let _ = write!(out, ",\"sequence\":{},\"workspace_id\":", s.sequence);
    write_json_str(out, &s.workspace_id);
    out.push_str(",\"base_locale\":");
    write_json_str(out, &s.base_locale);
    out.push_str(",\"target_base_locale\":");
    write_json_str(out, &s.target_base_locale);
    let _ = write!(
        out,
        ",\"base_revision\":{},\"target_revision\":{},\"author\":",
        s.base_revision, s.target_revision
    );
    write_json_str(out, &s.author);
    out.push_str(",\"reason\":");
    write_json_str(out, &s.reason);
    out.push_str(",\"status_badge\":");
    write_json_str(out, s.status_badge.as_str());
    out.push_str(",\"review_status\":");
    write_json_str(out, s.review_status.as_str());
    out.push_str(",\"highest_violation_level\":");
    write_json_opt_str(out, s.highest_violation_level.map(|l| l.as_str()));
    let _ = write!(
        out,
        ",\"payload_digest_valid\":{},\"content_digest_valid\":{},\"audit_chain_valid\":{},\"integrity_coverage_bps\":{},\"payload_blake3_hex\":",
        s.payload_digest_valid,
        s.content_digest_valid,
        s.audit_chain_valid,
        s.integrity_coverage_bps
    );
    write_json_str(out, &s.payload_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(out, &s.content_blake3_hex);
    out.push_str(",\"expected_payload_blake3_hex\":");
    write_json_str(out, &s.expected_payload_blake3_hex);
    out.push_str(",\"expected_content_blake3_hex\":");
    write_json_str(out, &s.expected_content_blake3_hex);
    out.push_str(",\"audit_hash_hex\":");
    write_json_opt_str(out, s.audit_hash_hex.as_deref());
    out.push_str(",\"protected_key_prefixes\":");
    write_json_str_set(out, s.protected_key_prefixes.iter().map(String::as_str));
    let _ = write!(
        out,
        ",\"total_items\":{},\"filtered_items\":{},\"blocking_items\":{},\"warning_items\":{},\"protected_prefix_items\":{},\"plural_incomplete_items\":{},\"contract_breaking_items\":{},\"conflict_items\":{},\"approved_items\":{},\"rejected_items\":{},\"deferred_items\":{},\"rolled_back_items\":{},\"pending_items\":{},\"unreviewed_items\":{},\"can_approve_batch\":{},\"batch_risk_flags\":[",
        s.total_items,
        s.filtered_items,
        s.blocking_items,
        s.warning_items,
        s.protected_prefix_items,
        s.plural_incomplete_items,
        s.contract_breaking_items,
        s.conflict_items,
        s.approved_items,
        s.rejected_items,
        s.deferred_items,
        s.rolled_back_items,
        s.pending_items,
        s.unreviewed_items,
        s.can_approve_batch
    );
    for (idx, flag) in s.batch_risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_risk_flag(out, flag);
    }
    out.push_str("],\"approval_notes\":");
    write_json_str_set(out, s.approval_notes.iter().map(String::as_str));
    out.push_str(",\"batch_pending_confirmation\":");
    write_json_pending(out, s.batch_pending_confirmation.as_ref());
    out.push_str(",\"batch_decision\":");
    write_json_decision(out, s.batch_decision.as_ref());
    out.push_str(",\"groups\":{");
    for (idx, (k, g)) in s.groups.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"group_key\":");
        write_json_str(out, &g.group_key);
        let _ = write!(
            out,
            ",\"total_items\":{},\"blocking_items\":{},\"warning_items\":{},\"approved_items\":{},\"rejected_items\":{},\"deferred_items\":{},\"rolled_back_items\":{}}}",
            g.total_items,
            g.blocking_items,
            g.warning_items,
            g.approved_items,
            g.rejected_items,
            g.deferred_items,
            g.rolled_back_items
        );
    }
    out.push_str("}},\"filter\":{\"search_query\":");
    write_json_str(out, &view.filter.search_query);
    out.push_str(",\"kinds\":");
    write_json_str_set(out, view.filter.kinds.iter().map(|k| k.as_str()));
    out.push_str(",\"ops\":");
    write_json_str_set(out, view.filter.ops.iter().map(|o| o.as_str()));
    out.push_str(",\"badges\":");
    write_json_str_set(out, view.filter.badges.iter().map(|b| b.as_str()));
    out.push_str(",\"review_statuses\":");
    write_json_str_set(out, view.filter.review_statuses.iter().map(|r| r.as_str()));
    out.push_str(",\"min_violation_level\":");
    write_json_opt_str(out, view.filter.min_violation_level.map(|l| l.as_str()));
    out.push_str(",\"group_keys\":");
    write_json_str_set(out, view.filter.group_keys.iter().map(String::as_str));
    let _ = write!(
        out,
        ",\"only_protected_prefix\":{},\"only_plural_incomplete\":{},\"only_contract_breaking\":{},\"only_conflicts\":{}}},\"sort_order\":",
        view.filter.only_protected_prefix,
        view.filter.only_plural_incomplete,
        view.filter.only_contract_breaking,
        view.filter.only_conflicts
    );
    write_json_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",\"pagination\":{{\"page\":{},\"page_size\":{}}},\"total_pages\":{},\"selected_item_id\":",
        view.pagination.page, view.pagination.page_size, view.total_pages
    );
    write_json_opt_str(out, view.selected_item_id.as_deref());
    out.push_str(",\"items\":[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"item_id\":");
        write_json_str(out, &item.item_id);
        out.push_str(",\"kind\":");
        write_json_str(out, item.kind.as_str());
        out.push_str(",\"op\":");
        write_json_str(out, item.op.as_str());
        out.push_str(",\"subject\":");
        write_json_str(out, &item.subject);
        out.push_str(",\"group_key\":");
        write_json_str(out, &item.group_key);
        out.push_str(",\"tags\":");
        write_json_str_set(out, item.tags.iter().map(String::as_str));
        out.push_str(",\"status_badge\":");
        write_json_str(out, item.status_badge.as_str());
        out.push_str(",\"review_status\":");
        write_json_str(out, item.review_status.as_str());
        out.push_str(",\"highest_violation_level\":");
        write_json_opt_str(out, item.highest_violation_level.map(|l| l.as_str()));
        let _ = write!(
            out,
            ",\"is_protected_key\":{},\"has_plural_completeness_issue\":{},\"is_contract_breaking\":{},\"has_conflict\":{},\"is_idempotent_replay\":{},\"risk_flags\":[",
            item.is_protected_key,
            item.has_plural_completeness_issue,
            item.is_contract_breaking,
            item.has_conflict,
            item.is_idempotent_replay
        );
        for (fidx, f) in item.risk_flags.iter().enumerate() {
            if fidx > 0 {
                out.push(',');
            }
            write_json_risk_flag(out, f);
        }
        out.push_str("],\"forward_diff\":[");
        for (didx, d) in item.forward_diff.iter().enumerate() {
            if didx > 0 {
                out.push(',');
            }
            write_json_diff_line(out, d);
        }
        out.push_str("],\"rollback_preview\":{\"inverse_op\":");
        write_json_str(out, item.rollback_preview.inverse_op.as_str());
        let _ = write!(
            out,
            ",\"restorable\":{},\"summary\":",
            item.rollback_preview.restorable
        );
        write_json_str(out, &item.rollback_preview.summary);
        out.push_str(",\"reverse_diff_lines\":[");
        for (ridx, r) in item.rollback_preview.reverse_diff_lines.iter().enumerate() {
            if ridx > 0 {
                out.push(',');
            }
            write_json_diff_line(out, r);
        }
        out.push_str("]},\"pending_confirmation\":");
        write_json_pending(out, item.pending_confirmation.as_ref());
        out.push_str(",\"decision\":");
        write_json_decision(out, item.decision.as_ref());
        out.push_str(",\"item_digest_blake3_hex\":");
        write_json_str(out, &item.item_digest_blake3_hex);
        out.push('}');
    }
    out.push_str("],\"annotations\":{");
    for (idx, (k, ann)) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"annotation_id\":");
        write_json_str(out, &ann.annotation_id);
        out.push_str(",\"item_id\":");
        write_json_opt_str(out, ann.item_id.as_deref());
        out.push_str(",\"author\":");
        write_json_str(out, &ann.author);
        out.push_str(",\"body\":");
        write_json_str(out, &ann.body);
        let _ = write!(out, ",\"revision\":{}}}", ann.revision);
    }
    out.push_str("},\"view_digest_blake3_hex\":");
    write_json_str(out, &view.view_digest_blake3_hex);
    out.push('}');
}

/// Serializes `I18nPluralRuleDeltaPatchView` into strict deterministic JSON.
#[must_use]
pub fn format_i18n_plural_rule_delta_patch_view_json(
    view: &I18nPluralRuleDeltaPatchView,
) -> String {
    let mut out = String::with_capacity(2048);
    format_i18n_plural_rule_delta_patch_view_json_into(view, &mut out);
    out
}

// ============================================================================
// Strict RON Writer (*_into)
// ============================================================================

fn write_ron_str(out: &mut String, s: &str) {
    write_json_str(out, s);
}

fn write_ron_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            write_ron_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_str_list<'a>(out: &mut String, iter: impl Iterator<Item = &'a str>) {
    out.push('[');
    for (idx, s) in iter.enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_ron_str(out, s);
    }
    out.push(']');
}

fn write_ron_risk_flag(out: &mut String, f: &I18nPluralRuleRiskFlag) {
    out.push_str("(kind:");
    write_ron_str(out, f.kind.as_str());
    out.push_str(",level:");
    write_ron_str(out, f.level.as_str());
    out.push_str(",code:");
    write_ron_str(out, &f.code);
    out.push_str(",message:");
    write_ron_str(out, &f.message);
    out.push(')');
}

fn write_ron_diff_line(out: &mut String, l: &I18nPluralRuleDiffLine) {
    out.push_str("(field:");
    write_ron_str(out, &l.field);
    out.push_str(",kind:");
    write_ron_str(out, l.kind.as_str());
    out.push_str(",before:");
    write_ron_opt_str(out, l.before.as_deref());
    out.push_str(",after:");
    write_ron_opt_str(out, l.after.as_deref());
    out.push(')');
}

fn write_ron_pending(out: &mut String, p: Option<&I18nPluralRulePendingConfirmation>) {
    match p {
        None => out.push_str("None"),
        Some(v) => {
            out.push_str("Some((verdict:");
            write_ron_str(out, v.verdict.as_str());
            out.push_str(",actor:");
            write_ron_str(out, &v.actor);
            out.push_str(",note:");
            write_ron_str(out, &v.note);
            out.push_str(",confirm_token:");
            write_ron_str(out, &v.confirm_token);
            let _ = write!(out, ",issued_at_revision:{}))", v.issued_at_revision);
        }
    }
}

fn write_ron_decision(out: &mut String, d: Option<&I18nPluralRuleReviewDecision>) {
    match d {
        None => out.push_str("None"),
        Some(v) => {
            out.push_str("Some((verdict:");
            write_ron_str(out, v.verdict.as_str());
            out.push_str(",actor:");
            write_ron_str(out, &v.actor);
            out.push_str(",note:");
            write_ron_str(out, &v.note);
            out.push_str(",confirm_token:");
            write_ron_str(out, &v.confirm_token);
            let _ = write!(out, ",committed_at_revision:{}))", v.committed_at_revision);
        }
    }
}

/// Serializes `I18nPluralRuleDeltaPatchView` into strict deterministic RON (reusing `out`).
pub fn format_i18n_plural_rule_delta_patch_view_ron_into(
    view: &I18nPluralRuleDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.summary;
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},summary:(patch_id:",
        view.schema_version, view.view_revision
    );
    write_ron_str(out, &s.patch_id);
    let _ = write!(out, ",sequence:{},workspace_id:", s.sequence);
    write_ron_str(out, &s.workspace_id);
    out.push_str(",base_locale:");
    write_ron_str(out, &s.base_locale);
    out.push_str(",target_base_locale:");
    write_ron_str(out, &s.target_base_locale);
    let _ = write!(
        out,
        ",base_revision:{},target_revision:{},author:",
        s.base_revision, s.target_revision
    );
    write_ron_str(out, &s.author);
    out.push_str(",reason:");
    write_ron_str(out, &s.reason);
    out.push_str(",status_badge:");
    write_ron_str(out, s.status_badge.as_str());
    out.push_str(",review_status:");
    write_ron_str(out, s.review_status.as_str());
    out.push_str(",highest_violation_level:");
    write_ron_opt_str(out, s.highest_violation_level.map(|l| l.as_str()));
    let _ = write!(
        out,
        ",payload_digest_valid:{},content_digest_valid:{},audit_chain_valid:{},integrity_coverage_bps:{},payload_blake3_hex:",
        s.payload_digest_valid,
        s.content_digest_valid,
        s.audit_chain_valid,
        s.integrity_coverage_bps
    );
    write_ron_str(out, &s.payload_blake3_hex);
    out.push_str(",content_blake3_hex:");
    write_ron_str(out, &s.content_blake3_hex);
    out.push_str(",expected_payload_blake3_hex:");
    write_ron_str(out, &s.expected_payload_blake3_hex);
    out.push_str(",expected_content_blake3_hex:");
    write_ron_str(out, &s.expected_content_blake3_hex);
    out.push_str(",audit_hash_hex:");
    write_ron_opt_str(out, s.audit_hash_hex.as_deref());
    out.push_str(",protected_key_prefixes:");
    write_ron_str_list(out, s.protected_key_prefixes.iter().map(String::as_str));
    let _ = write!(
        out,
        ",total_items:{},filtered_items:{},blocking_items:{},warning_items:{},protected_prefix_items:{},plural_incomplete_items:{},contract_breaking_items:{},conflict_items:{},approved_items:{},rejected_items:{},deferred_items:{},rolled_back_items:{},pending_items:{},unreviewed_items:{},can_approve_batch:{},batch_risk_flags:[",
        s.total_items,
        s.filtered_items,
        s.blocking_items,
        s.warning_items,
        s.protected_prefix_items,
        s.plural_incomplete_items,
        s.contract_breaking_items,
        s.conflict_items,
        s.approved_items,
        s.rejected_items,
        s.deferred_items,
        s.rolled_back_items,
        s.pending_items,
        s.unreviewed_items,
        s.can_approve_batch
    );
    for (idx, flag) in s.batch_risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_ron_risk_flag(out, flag);
    }
    out.push_str("],approval_notes:");
    write_ron_str_list(out, s.approval_notes.iter().map(String::as_str));
    out.push_str(",batch_pending_confirmation:");
    write_ron_pending(out, s.batch_pending_confirmation.as_ref());
    out.push_str(",batch_decision:");
    write_ron_decision(out, s.batch_decision.as_ref());
    out.push_str(",groups:{");
    for (idx, (k, g)) in s.groups.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_ron_str(out, k);
        out.push_str(":(group_key:");
        write_ron_str(out, &g.group_key);
        let _ = write!(
            out,
            ",total_items:{},blocking_items:{},warning_items:{},approved_items:{},rejected_items:{},deferred_items:{},rolled_back_items:{})",
            g.total_items,
            g.blocking_items,
            g.warning_items,
            g.approved_items,
            g.rejected_items,
            g.deferred_items,
            g.rolled_back_items
        );
    }
    out.push_str("}),filter:(search_query:");
    write_ron_str(out, &view.filter.search_query);
    out.push_str(",kinds:");
    write_ron_str_list(out, view.filter.kinds.iter().map(|k| k.as_str()));
    out.push_str(",ops:");
    write_ron_str_list(out, view.filter.ops.iter().map(|o| o.as_str()));
    out.push_str(",badges:");
    write_ron_str_list(out, view.filter.badges.iter().map(|b| b.as_str()));
    out.push_str(",review_statuses:");
    write_ron_str_list(out, view.filter.review_statuses.iter().map(|r| r.as_str()));
    out.push_str(",min_violation_level:");
    write_ron_opt_str(out, view.filter.min_violation_level.map(|l| l.as_str()));
    out.push_str(",group_keys:");
    write_ron_str_list(out, view.filter.group_keys.iter().map(String::as_str));
    let _ = write!(
        out,
        ",only_protected_prefix:{},only_plural_incomplete:{},only_contract_breaking:{},only_conflicts:{}),sort_order:",
        view.filter.only_protected_prefix,
        view.filter.only_plural_incomplete,
        view.filter.only_contract_breaking,
        view.filter.only_conflicts
    );
    write_ron_str(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",pagination:(page:{},page_size:{}),total_pages:{},selected_item_id:",
        view.pagination.page, view.pagination.page_size, view.total_pages
    );
    write_ron_opt_str(out, view.selected_item_id.as_deref());
    out.push_str(",items:[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(item_id:");
        write_ron_str(out, &item.item_id);
        out.push_str(",kind:");
        write_ron_str(out, item.kind.as_str());
        out.push_str(",op:");
        write_ron_str(out, item.op.as_str());
        out.push_str(",subject:");
        write_ron_str(out, &item.subject);
        out.push_str(",group_key:");
        write_ron_str(out, &item.group_key);
        out.push_str(",tags:");
        write_ron_str_list(out, item.tags.iter().map(String::as_str));
        out.push_str(",status_badge:");
        write_ron_str(out, item.status_badge.as_str());
        out.push_str(",review_status:");
        write_ron_str(out, item.review_status.as_str());
        out.push_str(",highest_violation_level:");
        write_ron_opt_str(out, item.highest_violation_level.map(|l| l.as_str()));
        let _ = write!(
            out,
            ",is_protected_key:{},has_plural_completeness_issue:{},is_contract_breaking:{},has_conflict:{},is_idempotent_replay:{},risk_flags:[",
            item.is_protected_key,
            item.has_plural_completeness_issue,
            item.is_contract_breaking,
            item.has_conflict,
            item.is_idempotent_replay
        );
        for (fidx, f) in item.risk_flags.iter().enumerate() {
            if fidx > 0 {
                out.push(',');
            }
            write_ron_risk_flag(out, f);
        }
        out.push_str("],forward_diff:[");
        for (didx, d) in item.forward_diff.iter().enumerate() {
            if didx > 0 {
                out.push(',');
            }
            write_ron_diff_line(out, d);
        }
        out.push_str("],rollback_preview:(inverse_op:");
        write_ron_str(out, item.rollback_preview.inverse_op.as_str());
        let _ = write!(
            out,
            ",restorable:{},summary:",
            item.rollback_preview.restorable
        );
        write_ron_str(out, &item.rollback_preview.summary);
        out.push_str(",reverse_diff_lines:[");
        for (ridx, r) in item.rollback_preview.reverse_diff_lines.iter().enumerate() {
            if ridx > 0 {
                out.push(',');
            }
            write_ron_diff_line(out, r);
        }
        out.push_str("]),pending_confirmation:");
        write_ron_pending(out, item.pending_confirmation.as_ref());
        out.push_str(",decision:");
        write_ron_decision(out, item.decision.as_ref());
        out.push_str(",item_digest_blake3_hex:");
        write_ron_str(out, &item.item_digest_blake3_hex);
        out.push(')');
    }
    out.push_str("],annotations:{");
    for (idx, (k, ann)) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_ron_str(out, k);
        out.push_str(":(annotation_id:");
        write_ron_str(out, &ann.annotation_id);
        out.push_str(",item_id:");
        write_ron_opt_str(out, ann.item_id.as_deref());
        out.push_str(",author:");
        write_ron_str(out, &ann.author);
        out.push_str(",body:");
        write_ron_str(out, &ann.body);
        let _ = write!(out, ",revision:{})", ann.revision);
    }
    out.push_str("},view_digest_blake3_hex:");
    write_ron_str(out, &view.view_digest_blake3_hex);
    out.push(')');
}

/// Serializes `I18nPluralRuleDeltaPatchView` into strict deterministic RON.
#[must_use]
pub fn format_i18n_plural_rule_delta_patch_view_ron(view: &I18nPluralRuleDeltaPatchView) -> String {
    let mut out = String::with_capacity(2048);
    format_i18n_plural_rule_delta_patch_view_ron_into(view, &mut out);
    out
}

// ============================================================================
// Strict Zero-Dependency JSON & RON Parsers
// ============================================================================

#[derive(Debug, Clone)]
enum CodecValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<CodecValue>),
    Map(BTreeMap<String, CodecValue>),
}

struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                offset: self.pos,
                expected: format!("'{}'", expected as char),
            }),
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nPluralRuleDeltaPatchCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                            offset: self.pos,
                            message: "unterminated escape sequence".to_owned(),
                        });
                    }
                    let esc = self.bytes[self.pos];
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
                                return Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                                    offset: self.pos,
                                    message: "truncated \\uXXXX escape".to_owned(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| I18nPluralRuleDeltaPatchCodecError::Syntax {
                                    offset: self.pos,
                                    message: "invalid utf-8 in \\u escape".to_owned(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                I18nPluralRuleDeltaPatchCodecError::Syntax {
                                    offset: self.pos,
                                    message: "invalid hex in \\u escape".to_owned(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                I18nPluralRuleDeltaPatchCodecError::Syntax {
                                    offset: self.pos,
                                    message: "invalid unicode scalar in \\u escape".to_owned(),
                                }
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                                offset: self.pos - 1,
                                message: format!("unsupported escape '\\{}'", esc as char),
                            });
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                        offset: self.pos - 1,
                        message: "unescaped control character in string".to_owned(),
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice =
                        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
                            I18nPluralRuleDeltaPatchCodecError::Syntax {
                                offset: start,
                                message: "invalid utf-8 in string".to_owned(),
                            }
                        })?;
                    out.push_str(slice);
                }
            }
        }
        Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
            offset: self.pos,
            message: "unterminated string literal".to_owned(),
        })
    }

    fn parse_uint(&mut self) -> Result<u64, I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                offset: start,
                expected: "unsigned integer".to_owned(),
            });
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nPluralRuleDeltaPatchCodecError::Syntax {
                offset: start,
                message: "invalid integer bytes".to_owned(),
            }
        })?;
        raw.parse::<u64>()
            .map_err(|_| I18nPluralRuleDeltaPatchCodecError::Syntax {
                offset: start,
                message: format!("invalid u64 literal '{raw}'"),
            })
    }

    fn parse_ident(&mut self) -> Result<String, I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                offset: start,
                expected: "identifier".to_owned(),
            });
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap_or_default()
            .to_owned())
    }

    fn parse_json_value(&mut self) -> Result<CodecValue, I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(CodecValue::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(CodecValue::Uint(self.parse_uint()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(CodecValue::Array(items));
                }
                loop {
                    items.push(self.parse_json_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(CodecValue::Array(items));
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                expected: "',' or ']'".to_owned(),
                            });
                        }
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(CodecValue::Map(map));
                }
                loop {
                    let key = self.parse_string()?;
                    self.expect_byte(b':')?;
                    let val = self.parse_json_value()?;
                    if map.insert(key.clone(), val).is_some() {
                        return Err(I18nPluralRuleDeltaPatchCodecError::DuplicateField {
                            field: key,
                        });
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(CodecValue::Map(map));
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                expected: "',' or '}'".to_owned(),
                            });
                        }
                    }
                }
            }
            Some(_) => {
                let start = self.pos;
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(CodecValue::Bool(true)),
                    "false" => Ok(CodecValue::Bool(false)),
                    "null" => Ok(CodecValue::Null),
                    _ => Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                        offset: start,
                        message: format!("unexpected JSON literal '{ident}'"),
                    }),
                }
            }
            None => Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "unexpected end of JSON input".to_owned(),
            }),
        }
    }

    fn parse_ron_value(&mut self) -> Result<CodecValue, I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(CodecValue::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(CodecValue::Uint(self.parse_uint()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(CodecValue::Array(items));
                }
                loop {
                    items.push(self.parse_ron_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some(b']') {
                                self.pos += 1;
                                return Ok(CodecValue::Array(items));
                            }
                        }
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(CodecValue::Array(items));
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                expected: "',' or ']'".to_owned(),
                            });
                        }
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(CodecValue::Map(map));
                }
                loop {
                    let key = self.parse_string()?;
                    self.expect_byte(b':')?;
                    let val = self.parse_ron_value()?;
                    if map.insert(key.clone(), val).is_some() {
                        return Err(I18nPluralRuleDeltaPatchCodecError::DuplicateField {
                            field: key,
                        });
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some(b'}') {
                                self.pos += 1;
                                return Ok(CodecValue::Map(map));
                            }
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(CodecValue::Map(map));
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                expected: "',' or '}'".to_owned(),
                            });
                        }
                    }
                }
            }
            Some(b'(') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    return Ok(CodecValue::Map(map));
                }
                loop {
                    let key = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    let val = self.parse_ron_value()?;
                    if map.insert(key.clone(), val).is_some() {
                        return Err(I18nPluralRuleDeltaPatchCodecError::DuplicateField {
                            field: key,
                        });
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some(b')') {
                                self.pos += 1;
                                return Ok(CodecValue::Map(map));
                            }
                        }
                        Some(b')') => {
                            self.pos += 1;
                            return Ok(CodecValue::Map(map));
                        }
                        _ => {
                            return Err(I18nPluralRuleDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                expected: "',' or ')'".to_owned(),
                            });
                        }
                    }
                }
            }
            Some(_) => {
                let start = self.pos;
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(CodecValue::Bool(true)),
                    "false" => Ok(CodecValue::Bool(false)),
                    "None" => Ok(CodecValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_ron_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    _ => Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                        offset: start,
                        message: format!("unexpected RON literal '{ident}'"),
                    }),
                }
            }
            None => Err(I18nPluralRuleDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "unexpected end of RON input".to_owned(),
            }),
        }
    }

    fn ensure_eof(&mut self) -> Result<(), I18nPluralRuleDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(I18nPluralRuleDeltaPatchCodecError::TrailingInput { offset: self.pos });
        }
        Ok(())
    }
}

struct StrictObject {
    fields: BTreeMap<String, CodecValue>,
}

impl StrictObject {
    fn from_value(val: CodecValue, ctx: &str) -> Result<Self, I18nPluralRuleDeltaPatchCodecError> {
        match val {
            CodecValue::Map(fields) => Ok(Self { fields }),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: ctx.to_owned(),
                message: "expected object/struct".to_owned(),
            }),
        }
    }

    fn take(&mut self, field: &str) -> Result<CodecValue, I18nPluralRuleDeltaPatchCodecError> {
        self.fields
            .remove(field)
            .ok_or_else(|| I18nPluralRuleDeltaPatchCodecError::MissingField {
                field: field.to_owned(),
            })
    }

    fn finish(self) -> Result<(), I18nPluralRuleDeltaPatchCodecError> {
        if let Some((unknown, _)) = self.fields.into_iter().next() {
            return Err(I18nPluralRuleDeltaPatchCodecError::UnknownField { field: unknown });
        }
        Ok(())
    }

    fn take_str(&mut self, field: &str) -> Result<String, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Str(s) => Ok(s),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected string".to_owned(),
            }),
        }
    }

    fn take_opt_str(
        &mut self,
        field: &str,
    ) -> Result<Option<String>, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Null => Ok(None),
            CodecValue::Str(s) => Ok(Some(s)),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected optional string".to_owned(),
            }),
        }
    }

    fn take_bool(&mut self, field: &str) -> Result<bool, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Bool(b) => Ok(b),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected bool".to_owned(),
            }),
        }
    }

    fn take_u64(&mut self, field: &str) -> Result<u64, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Uint(v) => Ok(v),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected u64".to_owned(),
            }),
        }
    }

    fn take_u32(&mut self, field: &str) -> Result<u32, I18nPluralRuleDeltaPatchCodecError> {
        let v = self.take_u64(field)?;
        u32::try_from(v).map_err(|_| I18nPluralRuleDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: format!("value {v} overflows u32"),
        })
    }

    fn take_array(
        &mut self,
        field: &str,
    ) -> Result<Vec<CodecValue>, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Array(a) => Ok(a),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected array".to_owned(),
            }),
        }
    }

    fn take_map(
        &mut self,
        field: &str,
    ) -> Result<BTreeMap<String, CodecValue>, I18nPluralRuleDeltaPatchCodecError> {
        match self.take(field)? {
            CodecValue::Map(m) => Ok(m),
            _ => Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected map".to_owned(),
            }),
        }
    }

    fn take_str_vec(
        &mut self,
        field: &str,
    ) -> Result<Vec<String>, I18nPluralRuleDeltaPatchCodecError> {
        let arr = self.take_array(field)?;
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            match v {
                CodecValue::Str(s) => out.push(s),
                _ => {
                    return Err(I18nPluralRuleDeltaPatchCodecError::InvalidValue {
                        field: field.to_owned(),
                        message: "expected string element".to_owned(),
                    });
                }
            }
        }
        Ok(out)
    }

    fn take_str_set(
        &mut self,
        field: &str,
    ) -> Result<BTreeSet<String>, I18nPluralRuleDeltaPatchCodecError> {
        Ok(self.take_str_vec(field)?.into_iter().collect())
    }
}

fn decode_enum<T>(
    field: &str,
    raw: &str,
    parser: fn(&str) -> Option<T>,
) -> Result<T, I18nPluralRuleDeltaPatchCodecError> {
    parser(raw).ok_or_else(|| I18nPluralRuleDeltaPatchCodecError::InvalidValue {
        field: field.to_owned(),
        message: format!("unknown enum variant '{raw}'"),
    })
}

fn decode_risk_flag(
    val: CodecValue,
) -> Result<I18nPluralRuleRiskFlag, I18nPluralRuleDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value(val, "risk_flag")?;
    let kind = decode_enum(
        "kind",
        &obj.take_str("kind")?,
        I18nPluralRuleRiskKind::parse_str,
    )?;
    let level = decode_enum(
        "level",
        &obj.take_str("level")?,
        I18nPluralRulePolicyViolationLevel::parse_str,
    )?;
    let code = obj.take_str("code")?;
    let message = obj.take_str("message")?;
    obj.finish()?;
    Ok(I18nPluralRuleRiskFlag {
        kind,
        level,
        code,
        message,
    })
}

fn decode_diff_line(
    val: CodecValue,
) -> Result<I18nPluralRuleDiffLine, I18nPluralRuleDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value(val, "diff_line")?;
    let field = obj.take_str("field")?;
    let kind = decode_enum(
        "kind",
        &obj.take_str("kind")?,
        I18nPluralRuleDiffLineKind::parse_str,
    )?;
    let before = obj.take_opt_str("before")?;
    let after = obj.take_opt_str("after")?;
    obj.finish()?;
    Ok(I18nPluralRuleDiffLine {
        field,
        kind,
        before,
        after,
    })
}

fn decode_opt_pending(
    val: CodecValue,
    field: &str,
) -> Result<Option<I18nPluralRulePendingConfirmation>, I18nPluralRuleDeltaPatchCodecError> {
    if matches!(val, CodecValue::Null) {
        return Ok(None);
    }
    let mut obj = StrictObject::from_value(val, field)?;
    let verdict = decode_enum(
        "verdict",
        &obj.take_str("verdict")?,
        I18nPluralRuleReviewVerdict::parse_str,
    )?;
    let actor = obj.take_str("actor")?;
    let note = obj.take_str("note")?;
    let confirm_token = obj.take_str("confirm_token")?;
    let issued_at_revision = obj.take_u64("issued_at_revision")?;
    obj.finish()?;
    Ok(Some(I18nPluralRulePendingConfirmation {
        verdict,
        actor,
        note,
        confirm_token,
        issued_at_revision,
    }))
}

fn decode_opt_decision(
    val: CodecValue,
    field: &str,
) -> Result<Option<I18nPluralRuleReviewDecision>, I18nPluralRuleDeltaPatchCodecError> {
    if matches!(val, CodecValue::Null) {
        return Ok(None);
    }
    let mut obj = StrictObject::from_value(val, field)?;
    let verdict = decode_enum(
        "verdict",
        &obj.take_str("verdict")?,
        I18nPluralRuleReviewVerdict::parse_str,
    )?;
    let actor = obj.take_str("actor")?;
    let note = obj.take_str("note")?;
    let confirm_token = obj.take_str("confirm_token")?;
    let committed_at_revision = obj.take_u64("committed_at_revision")?;
    obj.finish()?;
    Ok(Some(I18nPluralRuleReviewDecision {
        verdict,
        actor,
        note,
        confirm_token,
        committed_at_revision,
    }))
}

fn decode_view_value(
    root: CodecValue,
) -> Result<I18nPluralRuleDeltaPatchView, I18nPluralRuleDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value(root, "view")?;
    let schema_version = obj.take_u32("schema_version")?;
    if schema_version != I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION {
        return Err(
            I18nPluralRuleDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: schema_version,
                expected: I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            },
        );
    }
    let view_revision = obj.take_u64("view_revision")?;

    // Summary
    let mut sum = StrictObject::from_value(obj.take("summary")?, "summary")?;
    let patch_id = sum.take_str("patch_id")?;
    let sequence = sum.take_u64("sequence")?;
    let workspace_id = sum.take_str("workspace_id")?;
    let base_locale = sum.take_str("base_locale")?;
    let target_base_locale = sum.take_str("target_base_locale")?;
    let base_revision = sum.take_u64("base_revision")?;
    let target_revision = sum.take_u64("target_revision")?;
    let author = sum.take_str("author")?;
    let reason = sum.take_str("reason")?;
    let status_badge = decode_enum(
        "status_badge",
        &sum.take_str("status_badge")?,
        I18nPluralRuleStatusBadge::parse_str,
    )?;
    let review_status = decode_enum(
        "review_status",
        &sum.take_str("review_status")?,
        I18nPluralRuleReviewStatus::parse_str,
    )?;
    let highest_violation_level = match sum.take_opt_str("highest_violation_level")? {
        Some(raw) => Some(decode_enum(
            "highest_violation_level",
            &raw,
            I18nPluralRulePolicyViolationLevel::parse_str,
        )?),
        None => None,
    };
    let payload_digest_valid = sum.take_bool("payload_digest_valid")?;
    let content_digest_valid = sum.take_bool("content_digest_valid")?;
    let audit_chain_valid = sum.take_bool("audit_chain_valid")?;
    let integrity_coverage_bps = sum.take_u32("integrity_coverage_bps")?;
    let payload_blake3_hex = sum.take_str("payload_blake3_hex")?;
    let content_blake3_hex = sum.take_str("content_blake3_hex")?;
    let expected_payload_blake3_hex = sum.take_str("expected_payload_blake3_hex")?;
    let expected_content_blake3_hex = sum.take_str("expected_content_blake3_hex")?;
    let audit_hash_hex = sum.take_opt_str("audit_hash_hex")?;
    let protected_key_prefixes = sum.take_str_set("protected_key_prefixes")?;
    let total_items = sum.take_u32("total_items")?;
    let filtered_items = sum.take_u32("filtered_items")?;
    let blocking_items = sum.take_u32("blocking_items")?;
    let warning_items = sum.take_u32("warning_items")?;
    let protected_prefix_items = sum.take_u32("protected_prefix_items")?;
    let plural_incomplete_items = sum.take_u32("plural_incomplete_items")?;
    let contract_breaking_items = sum.take_u32("contract_breaking_items")?;
    let conflict_items = sum.take_u32("conflict_items")?;
    let approved_items = sum.take_u32("approved_items")?;
    let rejected_items = sum.take_u32("rejected_items")?;
    let deferred_items = sum.take_u32("deferred_items")?;
    let rolled_back_items = sum.take_u32("rolled_back_items")?;
    let pending_items = sum.take_u32("pending_items")?;
    let unreviewed_items = sum.take_u32("unreviewed_items")?;
    let can_approve_batch = sum.take_bool("can_approve_batch")?;
    let batch_risk_flags = sum
        .take_array("batch_risk_flags")?
        .into_iter()
        .map(decode_risk_flag)
        .collect::<Result<Vec<_>, _>>()?;
    let approval_notes = sum.take_str_vec("approval_notes")?;
    let batch_pending_confirmation = decode_opt_pending(
        sum.take("batch_pending_confirmation")?,
        "batch_pending_confirmation",
    )?;
    let batch_decision = decode_opt_decision(sum.take("batch_decision")?, "batch_decision")?;
    let mut groups = BTreeMap::new();
    for (k, v) in sum.take_map("groups")? {
        let mut g = StrictObject::from_value(v, "group")?;
        let group_key = g.take_str("group_key")?;
        let g_total = g.take_u32("total_items")?;
        let g_blocking = g.take_u32("blocking_items")?;
        let g_warning = g.take_u32("warning_items")?;
        let g_approved = g.take_u32("approved_items")?;
        let g_rejected = g.take_u32("rejected_items")?;
        let g_deferred = g.take_u32("deferred_items")?;
        let g_rolled = g.take_u32("rolled_back_items")?;
        g.finish()?;
        groups.insert(
            k,
            I18nPluralRuleGroupSummary {
                group_key,
                total_items: g_total,
                blocking_items: g_blocking,
                warning_items: g_warning,
                approved_items: g_approved,
                rejected_items: g_rejected,
                deferred_items: g_deferred,
                rolled_back_items: g_rolled,
            },
        );
    }
    sum.finish()?;

    let summary = I18nPluralRuleBatchSummaryView {
        patch_id,
        sequence,
        workspace_id,
        base_locale,
        target_base_locale,
        base_revision,
        target_revision,
        author,
        reason,
        status_badge,
        review_status,
        highest_violation_level,
        payload_digest_valid,
        content_digest_valid,
        audit_chain_valid,
        integrity_coverage_bps,
        payload_blake3_hex,
        content_blake3_hex,
        expected_payload_blake3_hex,
        expected_content_blake3_hex,
        audit_hash_hex,
        protected_key_prefixes,
        total_items,
        filtered_items,
        blocking_items,
        warning_items,
        protected_prefix_items,
        plural_incomplete_items,
        contract_breaking_items,
        conflict_items,
        approved_items,
        rejected_items,
        deferred_items,
        rolled_back_items,
        pending_items,
        unreviewed_items,
        can_approve_batch,
        batch_risk_flags,
        approval_notes,
        batch_pending_confirmation,
        batch_decision,
        groups,
    };

    // Filter
    let mut flt = StrictObject::from_value(obj.take("filter")?, "filter")?;
    let search_query = flt.take_str("search_query")?;
    let kinds = flt
        .take_str_vec("kinds")?
        .into_iter()
        .map(|s| decode_enum("kinds", &s, I18nPluralRuleDeltaItemKind::parse_str))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let ops = flt
        .take_str_vec("ops")?
        .into_iter()
        .map(|s| decode_enum("ops", &s, I18nPluralRuleDeltaOpKind::parse_str))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let badges = flt
        .take_str_vec("badges")?
        .into_iter()
        .map(|s| decode_enum("badges", &s, I18nPluralRuleStatusBadge::parse_str))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let review_statuses = flt
        .take_str_vec("review_statuses")?
        .into_iter()
        .map(|s| decode_enum("review_statuses", &s, I18nPluralRuleReviewStatus::parse_str))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let min_violation_level = match flt.take_opt_str("min_violation_level")? {
        Some(raw) => Some(decode_enum(
            "min_violation_level",
            &raw,
            I18nPluralRulePolicyViolationLevel::parse_str,
        )?),
        None => None,
    };
    let group_keys = flt.take_str_set("group_keys")?;
    let only_protected_prefix = flt.take_bool("only_protected_prefix")?;
    let only_plural_incomplete = flt.take_bool("only_plural_incomplete")?;
    let only_contract_breaking = flt.take_bool("only_contract_breaking")?;
    let only_conflicts = flt.take_bool("only_conflicts")?;
    flt.finish()?;

    let filter = I18nPluralRuleDeltaFilter {
        search_query,
        kinds,
        ops,
        badges,
        review_statuses,
        min_violation_level,
        group_keys,
        only_protected_prefix,
        only_plural_incomplete,
        only_contract_breaking,
        only_conflicts,
    };

    let sort_order = decode_enum(
        "sort_order",
        &obj.take_str("sort_order")?,
        I18nPluralRuleDeltaSortOrder::parse_str,
    )?;

    let mut pag = StrictObject::from_value(obj.take("pagination")?, "pagination")?;
    let page = pag.take_u32("page")?;
    let page_size = pag.take_u32("page_size")?;
    pag.finish()?;
    let pagination = I18nPluralRuleDeltaPagination { page, page_size };

    let total_pages = obj.take_u32("total_pages")?;
    let selected_item_id = obj.take_opt_str("selected_item_id")?;

    let mut items = Vec::new();
    for item_val in obj.take_array("items")? {
        let mut it = StrictObject::from_value(item_val, "item")?;
        let item_id = it.take_str("item_id")?;
        let kind = decode_enum(
            "kind",
            &it.take_str("kind")?,
            I18nPluralRuleDeltaItemKind::parse_str,
        )?;
        let op = decode_enum(
            "op",
            &it.take_str("op")?,
            I18nPluralRuleDeltaOpKind::parse_str,
        )?;
        let subject = it.take_str("subject")?;
        let group_key = it.take_str("group_key")?;
        let tags = it.take_str_set("tags")?;
        let item_badge = decode_enum(
            "status_badge",
            &it.take_str("status_badge")?,
            I18nPluralRuleStatusBadge::parse_str,
        )?;
        let item_review = decode_enum(
            "review_status",
            &it.take_str("review_status")?,
            I18nPluralRuleReviewStatus::parse_str,
        )?;
        let item_highest = match it.take_opt_str("highest_violation_level")? {
            Some(raw) => Some(decode_enum(
                "highest_violation_level",
                &raw,
                I18nPluralRulePolicyViolationLevel::parse_str,
            )?),
            None => None,
        };
        let is_protected_key = it.take_bool("is_protected_key")?;
        let has_plural_completeness_issue = it.take_bool("has_plural_completeness_issue")?;
        let is_contract_breaking = it.take_bool("is_contract_breaking")?;
        let has_conflict = it.take_bool("has_conflict")?;
        let is_idempotent_replay = it.take_bool("is_idempotent_replay")?;
        let risk_flags = it
            .take_array("risk_flags")?
            .into_iter()
            .map(decode_risk_flag)
            .collect::<Result<Vec<_>, _>>()?;
        let forward_diff = it
            .take_array("forward_diff")?
            .into_iter()
            .map(decode_diff_line)
            .collect::<Result<Vec<_>, _>>()?;
        let mut rb = StrictObject::from_value(it.take("rollback_preview")?, "rollback_preview")?;
        let inverse_op = decode_enum(
            "inverse_op",
            &rb.take_str("inverse_op")?,
            I18nPluralRuleDeltaOpKind::parse_str,
        )?;
        let restorable = rb.take_bool("restorable")?;
        let rb_summary = rb.take_str("summary")?;
        let reverse_diff_lines = rb
            .take_array("reverse_diff_lines")?
            .into_iter()
            .map(decode_diff_line)
            .collect::<Result<Vec<_>, _>>()?;
        rb.finish()?;
        let pending_confirmation =
            decode_opt_pending(it.take("pending_confirmation")?, "pending_confirmation")?;
        let decision = decode_opt_decision(it.take("decision")?, "decision")?;
        let item_digest_blake3_hex = it.take_str("item_digest_blake3_hex")?;
        it.finish()?;

        let item = I18nPluralRuleDeltaItemView {
            item_id,
            kind,
            op,
            subject,
            group_key,
            tags,
            status_badge: item_badge,
            review_status: item_review,
            highest_violation_level: item_highest,
            is_protected_key,
            has_plural_completeness_issue,
            is_contract_breaking,
            has_conflict,
            is_idempotent_replay,
            risk_flags,
            forward_diff,
            rollback_preview: I18nPluralRuleRollbackPreview {
                inverse_op,
                restorable,
                summary: rb_summary,
                reverse_diff_lines,
            },
            pending_confirmation,
            decision,
            item_digest_blake3_hex,
        };
        let expected_item_digest = compute_item_view_digest(&item);
        if item.item_digest_blake3_hex != expected_item_digest {
            return Err(I18nPluralRuleDeltaPatchCodecError::ViewDigestMismatch {
                expected: expected_item_digest,
                found: item.item_digest_blake3_hex,
            });
        }
        items.push(item);
    }

    let mut annotations = BTreeMap::new();
    for (k, v) in obj.take_map("annotations")? {
        let mut ann = StrictObject::from_value(v, "annotation")?;
        let annotation_id = ann.take_str("annotation_id")?;
        let item_id = ann.take_opt_str("item_id")?;
        let author = ann.take_str("author")?;
        let body = ann.take_str("body")?;
        let revision = ann.take_u64("revision")?;
        ann.finish()?;
        annotations.insert(
            k,
            I18nPluralRuleDeltaAnnotation {
                annotation_id,
                item_id,
                author,
                body,
                revision,
            },
        );
    }

    let view_digest_blake3_hex = obj.take_str("view_digest_blake3_hex")?;
    obj.finish()?;

    let view = I18nPluralRuleDeltaPatchView {
        schema_version,
        view_revision,
        summary,
        filter,
        sort_order,
        pagination,
        total_pages,
        selected_item_id,
        items,
        annotations,
        view_digest_blake3_hex,
    };

    let expected_view_digest = compute_i18n_plural_rule_delta_view_digest_blake3(&view);
    if view.view_digest_blake3_hex != expected_view_digest {
        return Err(I18nPluralRuleDeltaPatchCodecError::ViewDigestMismatch {
            expected: expected_view_digest,
            found: view.view_digest_blake3_hex,
        });
    }

    Ok(view)
}

/// Strictly parses a JSON-encoded `I18nPluralRuleDeltaPatchView` and verifies all BLAKE3 digests.
pub fn parse_i18n_plural_rule_delta_patch_view_json_strict(
    input: &str,
) -> Result<I18nPluralRuleDeltaPatchView, I18nPluralRuleDeltaPatchCodecError> {
    let mut parser = StrictParser::new(input);
    let val = parser.parse_json_value()?;
    parser.ensure_eof()?;
    decode_view_value(val)
}

/// Strictly parses a RON-encoded `I18nPluralRuleDeltaPatchView` and verifies all BLAKE3 digests.
pub fn parse_i18n_plural_rule_delta_patch_view_ron_strict(
    input: &str,
) -> Result<I18nPluralRuleDeltaPatchView, I18nPluralRuleDeltaPatchCodecError> {
    let mut parser = StrictParser::new(input);
    let val = parser.parse_ron_value()?;
    parser.ensure_eof()?;
    decode_view_value(val)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn seal_batch(
        mut batch: I18nPluralRuleDeltaPatchBatchInput,
    ) -> I18nPluralRuleDeltaPatchBatchInput {
        let payload = compute_i18n_plural_rule_delta_payload_blake3_hex(&batch);
        let content = compute_i18n_plural_rule_delta_content_blake3_hex(&batch, &payload);
        let audit = compute_i18n_plural_rule_delta_audit_hash_hex(&batch, &content);
        batch.payload_blake3_hex = payload;
        batch.content_blake3_hex = content;
        batch.audit_hash = Some(audit);
        batch
    }

    fn sample_locale_rule(locale: &str, protected: bool) -> I18nLocalePluralRuleState {
        I18nLocalePluralRuleState {
            locale: locale.to_owned(),
            branches: vec![
                I18nPluralBranchState {
                    category: I18nPluralCategory::One,
                    condition_expr: "n == 1".to_owned(),
                },
                I18nPluralBranchState {
                    category: I18nPluralCategory::Other,
                    condition_expr: String::new(),
                },
            ],
            protected,
            notes: Some("CLDR standard".to_owned()),
        }
    }

    fn sample_contract(key: &str, protected: bool) -> I18nPlaceholderContractState {
        let mut slots = BTreeMap::new();
        slots.insert(
            "count".to_owned(),
            I18nPlaceholderSlotState {
                name: "count".to_owned(),
                value_type: I18nPluralPlaceholderType::Uint,
                required: true,
                plural_driver: true,
                format_hint: Some("integer".to_owned()),
            },
        );
        I18nPlaceholderContractState {
            message_key: key.to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: true,
            protected,
            tags: BTreeSet::from(["ui".to_owned()]),
        }
    }

    fn sample_clean_batch() -> I18nPluralRuleDeltaPatchBatchInput {
        let mut prefixes = BTreeSet::new();
        prefixes.insert("sys.".to_owned());

        seal_batch(I18nPluralRuleDeltaPatchBatchInput {
            schema_version: I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            patch_id: "patch-plural-001".to_owned(),
            sequence: 7,
            workspace_id: "ws-i18n-main".to_owned(),
            base_locale: "en-US".to_owned(),
            target_base_locale: "en-US".to_owned(),
            base_revision: 10,
            target_revision: 11,
            expected_base_revision: Some(10),
            base_snapshot_blake3_hex: hex64('a'),
            expected_base_snapshot_blake3_hex: Some(hex64('a')),
            target_snapshot_blake3_hex: hex64('b'),
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
            prev_audit_hash: Some(hex64('0')),
            expected_prev_audit_hash: Some(hex64('0')),
            audit_hash: None,
            author: "loc-lead".to_owned(),
            reason: "Add fr-FR plural rule and quest count contract".to_owned(),
            protected_key_prefixes: prefixes,
            approval_policy: I18nPluralRuleDeltaApprovalPolicy::default(),
            approval_notes: vec!["reviewed by l10n".to_owned()],
            items: vec![
                I18nPluralRuleDeltaItemInput {
                    item_id: "item-001".to_owned(),
                    kind: I18nPluralRuleDeltaItemKind::LocalePluralRule,
                    op: I18nPluralRuleDeltaOpKind::Add,
                    subject: "fr-FR".to_owned(),
                    group_key: "locales".to_owned(),
                    before_locale_rule: None,
                    after_locale_rule: Some(sample_locale_rule("fr-FR", false)),
                    before_contract: None,
                    after_contract: None,
                    before_value: None,
                    after_value: None,
                    conflict_reason: None,
                    is_idempotent_replay: false,
                    tags: BTreeSet::from(["cldr".to_owned()]),
                },
                I18nPluralRuleDeltaItemInput {
                    item_id: "item-002".to_owned(),
                    kind: I18nPluralRuleDeltaItemKind::PlaceholderContract,
                    op: I18nPluralRuleDeltaOpKind::Add,
                    subject: "quest.reward.gold".to_owned(),
                    group_key: "contracts".to_owned(),
                    before_locale_rule: None,
                    after_locale_rule: None,
                    before_contract: None,
                    after_contract: Some(sample_contract("quest.reward.gold", false)),
                    before_value: None,
                    after_value: None,
                    conflict_reason: None,
                    is_idempotent_replay: false,
                    tags: BTreeSet::from(["quest".to_owned()]),
                },
            ],
        })
    }

    #[test]
    fn clean_batch_projects_and_roundtrips_json_and_ron() {
        let batch = sample_clean_batch();
        let vm = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch);
        let view = vm.view();
        assert_eq!(view.summary.status_badge, I18nPluralRuleStatusBadge::Clean);
        assert!(view.summary.can_approve_batch);
        assert_eq!(view.summary.integrity_coverage_bps, 10_000);
        assert_eq!(view.items.len(), 2);

        let json = format_i18n_plural_rule_delta_patch_view_json(&view);
        let parsed_json = parse_i18n_plural_rule_delta_patch_view_json_strict(&json)
            .expect("strict JSON roundtrip");
        assert_eq!(parsed_json, view);

        let ron = format_i18n_plural_rule_delta_patch_view_ron(&view);
        let parsed_ron =
            parse_i18n_plural_rule_delta_patch_view_ron_strict(&ron).expect("strict RON roundtrip");
        assert_eq!(parsed_ron, view);

        let summary = format_i18n_plural_rule_delta_patch_summary(&view);
        assert!(!summary.contains('\r'));
        assert!(summary.contains("patch-plural-001"));
    }

    #[test]
    fn security_gates_detect_missing_other_breaking_contract_and_protected_prefix() {
        let mut batch = sample_clean_batch();
        // Item with missing Other fallback
        batch.items.push(I18nPluralRuleDeltaItemInput {
            item_id: "item-003".to_owned(),
            kind: I18nPluralRuleDeltaItemKind::LocalePluralRule,
            op: I18nPluralRuleDeltaOpKind::Add,
            subject: "de-DE".to_owned(),
            group_key: "locales".to_owned(),
            before_locale_rule: None,
            after_locale_rule: Some(I18nLocalePluralRuleState {
                locale: "de-DE".to_owned(),
                branches: vec![I18nPluralBranchState {
                    category: I18nPluralCategory::One,
                    condition_expr: "n == 1".to_owned(),
                }],
                protected: false,
                notes: None,
            }),
            before_contract: None,
            after_contract: None,
            before_value: None,
            after_value: None,
            conflict_reason: None,
            is_idempotent_replay: false,
            tags: BTreeSet::new(),
        });
        // Item breaking protected prefix contract
        let before_c = sample_contract("sys.boot.items", true);
        let mut after_c = before_c.clone();
        after_c.slots.get_mut("count").expect("count").value_type =
            I18nPluralPlaceholderType::String;
        batch.items.push(I18nPluralRuleDeltaItemInput {
            item_id: "item-004".to_owned(),
            kind: I18nPluralRuleDeltaItemKind::PlaceholderContract,
            op: I18nPluralRuleDeltaOpKind::Update,
            subject: "sys.boot.items".to_owned(),
            group_key: "contracts".to_owned(),
            before_locale_rule: None,
            after_locale_rule: None,
            before_contract: Some(before_c),
            after_contract: Some(after_c),
            before_value: None,
            after_value: None,
            conflict_reason: None,
            is_idempotent_replay: false,
            tags: BTreeSet::new(),
        });
        let batch = seal_batch(batch);
        let mut vm = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch);
        let view = vm.view();
        assert!(!view.summary.can_approve_batch);
        assert_eq!(view.summary.plural_incomplete_items, 1);
        assert_eq!(view.summary.contract_breaking_items, 1);
        assert_eq!(view.summary.protected_prefix_items, 1);

        let err = vm
            .dispatch(I18nPluralRuleDeltaPatchAction::RequestBatchDecision {
                verdict: I18nPluralRuleReviewVerdict::Approve,
                actor: "reviewer".to_owned(),
                note: "try approve".to_owned(),
                expected_view_revision: 1,
            })
            .expect_err("blocking batch cannot be approved");
        assert!(matches!(
            err,
            I18nPluralRuleDeltaPatchError::BlockingBatchCannotBeApproved { .. }
        ));
    }
}
