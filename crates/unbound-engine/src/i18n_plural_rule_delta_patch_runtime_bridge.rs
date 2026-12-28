//! 本地化复数规则增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::i18n_plural_rule_delta_patch::{
    I18nPluralRuleDeltaApplyOutcome, I18nPluralRuleDeltaDiagnosticReport, I18nPluralRuleDeltaError,
    I18nPluralRuleDeltaPatch, I18nPluralRuleDeltaPreflightOptions, I18nPluralRuleDeltaRollbackPlan,
    I18nPluralRuleDeltaVerificationReport, I18nPluralRuleSnapshot, I18nPluralRuleSnapshotBuilder,
    LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType,
    PluralIntRange, PluralModuloCondition, PluralPredicateClause, PluralRuleBranch,
    PluralRuleCategory, apply_i18n_plural_rule_delta_cloned_with_options,
    apply_i18n_plural_rule_delta_rollback_cloned, diagnose_i18n_plural_rule_delta_with_options,
    plan_i18n_plural_rule_delta, verify_i18n_plural_rule_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
    I18nLocalePluralRuleSet as StoreLocalePluralRuleSet, I18nPluralCategory as StorePluralCategory,
    I18nPluralIntRange as StorePluralIntRange,
    I18nPluralModuloCondition as StorePluralModuloCondition,
    I18nPluralPlaceholderContract as StorePlaceholderContract,
    I18nPluralPlaceholderSlotSpec as StorePlaceholderSlotSpec,
    I18nPluralPlaceholderValueType as StorePlaceholderValueType,
    I18nPluralPredicateClause as StorePluralPredicateClause,
    I18nPluralRuleBaselineSnapshot as StoreBaselineSnapshot,
    I18nPluralRuleBranch as StorePluralRuleBranch, I18nPluralRuleDeltaApprovalOptions,
    I18nPluralRuleDeltaPatchFaultInjection, I18nPluralRuleDeltaPatchRecoveryReport,
    I18nPluralRuleDeltaPatchRecoverySource, I18nPluralRuleDeltaPatchRollbackReport,
    I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStore,
    I18nPluralRuleDeltaPatchStoreError, I18nPluralRuleDeltaPreflightVerdict,
    apply_i18n_plural_rule_delta_patch_to_baseline_with_options,
};

pub const I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "i18n_plural_rule_delta_patch_runtime_bridge";
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-plural-rule-delta-bridge:state:v1";
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-plural-rule-delta-bridge:snapshot:v1";
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-plural-rule-delta-bridge:tx:v1";

pub const DEFAULT_MAX_I18N_PLURAL_RULE_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_I18N_PLURAL_RULE_DIAGNOSTICS_LEN: usize = 128;
pub const DEFAULT_MAX_I18N_PLURAL_RULE_EVENTS_LEN: usize = 128;
pub const DEFAULT_MAX_I18N_PLURAL_RULE_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nPluralRuleAuditGatePolicy {
    #[default]
    RequireApproved,
    AllowWarning,
    AllowAll,
}

impl I18nPluralRuleAuditGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequireApproved => "require_approved",
            Self::AllowWarning => "allow_warning",
            Self::AllowAll => "allow_all",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "require_approved" => Some(Self::RequireApproved),
            "allow_warning" => Some(Self::AllowWarning),
            "allow_all" => Some(Self::AllowAll),
            _ => None,
        }
    }

    #[must_use]
    pub const fn allows_verdict(self, verdict: I18nPluralRuleDeltaPreflightVerdict) -> bool {
        matches!(
            (self, verdict),
            (
                Self::RequireApproved,
                I18nPluralRuleDeltaPreflightVerdict::Approved
            ) | (
                Self::AllowWarning,
                I18nPluralRuleDeltaPreflightVerdict::Approved
                    | I18nPluralRuleDeltaPreflightVerdict::Warning
            ) | (Self::AllowAll, _)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nPluralRuleStoreLoadMode {
    Strict,
    #[default]
    SafeRecover,
}

impl I18nPluralRuleStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "safe_recover" => Some(Self::SafeRecover),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nPluralRuleHotSwapFault {
    #[default]
    None,
    FailDuringValidation,
    FailDuringStaging,
    FailDuringAtomicSwap,
    FailDuringStorePersist(I18nPluralRuleDeltaPatchFaultInjection),
}

impl I18nPluralRuleHotSwapFault {
    #[must_use]
    pub const fn stage_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FailDuringValidation => "validation",
            Self::FailDuringStaging => "staging",
            Self::FailDuringAtomicSwap => "atomic_swap",
            Self::FailDuringStorePersist(_) => "store_persist",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleGateVerdict {
    Allowed,
    ApprovalRequired,
    Blocked,
}

impl I18nPluralRuleGateVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleStorePreflightReport {
    pub patch_id: String,
    pub sequence: u64,
    pub verdict: I18nPluralRuleGateVerdict,
    pub content_digest_verified: bool,
    pub audit_digest_verified: bool,
    pub base_digest_matched: bool,
    pub base_locale_mutation_detected: bool,
    pub protected_prefix_mutation_detected: bool,
    pub protected_targets_hit: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRuntimePolicy {
    pub store_load_mode: I18nPluralRuleStoreLoadMode,
    pub audit_gate_policy: I18nPluralRuleAuditGatePolicy,
    pub allow_noop_replay: bool,
    pub allow_base_locale_mutation: bool,
    pub allow_protected_prefix_mutation: bool,
    pub allow_protected_mutation: bool,
    pub approved_protected_locales: BTreeSet<String>,
    pub approved_protected_keys: BTreeSet<String>,
    pub protected_key_prefixes: BTreeSet<String>,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub strict_revision_step: bool,
    pub disallow_downgrade_required_slots: bool,
    pub allow_revision_regression: bool,
    pub reject_store_writes_during_pie: bool,
    pub require_store_base_match: bool,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
    pub max_events_len: usize,
    pub max_rollback_stack_len: usize,
}

impl Default for I18nPluralRuleRuntimePolicy {
    fn default() -> Self {
        Self {
            store_load_mode: I18nPluralRuleStoreLoadMode::SafeRecover,
            audit_gate_policy: I18nPluralRuleAuditGatePolicy::RequireApproved,
            allow_noop_replay: true,
            allow_base_locale_mutation: false,
            allow_protected_prefix_mutation: false,
            allow_protected_mutation: false,
            approved_protected_locales: BTreeSet::new(),
            approved_protected_keys: BTreeSet::new(),
            protected_key_prefixes: BTreeSet::new(),
            approval_token: None,
            required_approval_token: None,
            strict_revision_step: true,
            disallow_downgrade_required_slots: true,
            allow_revision_regression: false,
            reject_store_writes_during_pie: true,
            require_store_base_match: true,
            max_history_len: DEFAULT_MAX_I18N_PLURAL_RULE_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_I18N_PLURAL_RULE_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_I18N_PLURAL_RULE_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_I18N_PLURAL_RULE_ROLLBACK_STACK_LEN,
        }
    }
}

impl I18nPluralRuleRuntimePolicy {
    #[must_use]
    pub fn with_store_load_mode(mut self, mode: I18nPluralRuleStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub fn with_audit_gate_policy(mut self, policy: I18nPluralRuleAuditGatePolicy) -> Self {
        self.audit_gate_policy = policy;
        self
    }

    #[must_use]
    pub fn with_allow_base_locale_mutation(mut self, allow: bool) -> Self {
        self.allow_base_locale_mutation = allow;
        self
    }

    #[must_use]
    pub fn with_allow_protected_prefix_mutation(mut self, allow: bool) -> Self {
        self.allow_protected_prefix_mutation = allow;
        self
    }

    #[must_use]
    pub fn with_allow_protected_mutation(mut self, allow: bool) -> Self {
        self.allow_protected_mutation = allow;
        self
    }

    #[must_use]
    pub fn with_approved_protected_locales(
        mut self,
        locales: impl IntoIterator<Item = String>,
    ) -> Self {
        self.approved_protected_locales = locales.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_approved_protected_keys(mut self, keys: impl IntoIterator<Item = String>) -> Self {
        self.approved_protected_keys = keys.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_protected_key_prefixes(
        mut self,
        prefixes: impl IntoIterator<Item = String>,
    ) -> Self {
        self.protected_key_prefixes = prefixes.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_approval_tokens(
        mut self,
        approval_token: Option<String>,
        required_approval_token: Option<String>,
    ) -> Self {
        self.approval_token = approval_token;
        self.required_approval_token = required_approval_token;
        self
    }

    #[must_use]
    pub fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub fn with_require_store_base_match(mut self, require: bool) -> Self {
        self.require_store_base_match = require;
        self
    }

    #[must_use]
    pub fn with_strict_revision_step(mut self, strict: bool) -> Self {
        self.strict_revision_step = strict;
        self
    }

    #[must_use]
    pub fn to_preflight_options(&self) -> I18nPluralRuleDeltaPreflightOptions {
        I18nPluralRuleDeltaPreflightOptions {
            allow_noop_replay: self.allow_noop_replay,
            allow_protected_mutation: self.allow_protected_mutation
                || (self.allow_base_locale_mutation && self.allow_protected_prefix_mutation),
            approval_token: self.approval_token.clone(),
            required_approval_token: self.required_approval_token.clone(),
            strict_revision_step: self.strict_revision_step,
            disallow_downgrade_required_slots: self.disallow_downgrade_required_slots,
        }
    }

    #[must_use]
    pub fn to_store_approval_options(&self) -> I18nPluralRuleDeltaApprovalOptions {
        I18nPluralRuleDeltaApprovalOptions {
            allow_base_locale_mutation: self.allow_base_locale_mutation,
            allow_protected_prefix_mutation: self.allow_protected_prefix_mutation,
            approved_protected_locales: self.approved_protected_locales.clone(),
            approved_protected_keys: self.approved_protected_keys.clone(),
            approval_token: self.approval_token.clone(),
            required_approval_token: self.required_approval_token.clone(),
            allow_revision_regression: self.allow_revision_regression,
            allow_noop_patch: self.allow_noop_replay,
        }
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleRuntimeBridgeError> {
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(I18nPluralRuleRuntimeBridgeError::InvalidPolicy {
                reason: "bounded buffer lengths must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hash_str(hasher, self.store_load_mode.as_str());
        hash_str(hasher, self.audit_gate_policy.as_str());
        hash_bool(hasher, self.allow_noop_replay);
        hash_bool(hasher, self.allow_base_locale_mutation);
        hash_bool(hasher, self.allow_protected_prefix_mutation);
        hash_bool(hasher, self.allow_protected_mutation);
        hash_str_set(hasher, &self.approved_protected_locales);
        hash_str_set(hasher, &self.approved_protected_keys);
        hash_str_set(hasher, &self.protected_key_prefixes);
        hash_opt_str(hasher, self.approval_token.as_deref());
        hash_opt_str(hasher, self.required_approval_token.as_deref());
        hash_bool(hasher, self.strict_revision_step);
        hash_bool(hasher, self.disallow_downgrade_required_slots);
        hash_bool(hasher, self.allow_revision_regression);
        hash_bool(hasher, self.reject_store_writes_during_pie);
        hash_bool(hasher, self.require_store_base_match);
        hash_usize(hasher, self.max_history_len);
        hash_usize(hasher, self.max_diagnostics_len);
        hash_usize(hasher, self.max_events_len);
        hash_usize(hasher, self.max_rollback_stack_len);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleTxKind {
    LoadFromStore,
    PolicyUpdate,
    ApplyDeltaPatch,
    ApplyTargetSnapshot,
    ApplyStoreSnapshot,
    PersistAndApplyStoreSnapshot,
    RollbackLast,
    RollbackStoreSequence,
    RollbackStorePatchId,
}

impl I18nPluralRuleTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadFromStore => "load_from_store",
            Self::PolicyUpdate => "policy_update",
            Self::ApplyDeltaPatch => "apply_delta_patch",
            Self::ApplyTargetSnapshot => "apply_target_snapshot",
            Self::ApplyStoreSnapshot => "apply_store_snapshot",
            Self::PersistAndApplyStoreSnapshot => "persist_and_apply_store_snapshot",
            Self::RollbackLast => "rollback_last",
            Self::RollbackStoreSequence => "rollback_store_sequence",
            Self::RollbackStorePatchId => "rollback_store_patch_id",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "load_from_store" => Some(Self::LoadFromStore),
            "policy_update" => Some(Self::PolicyUpdate),
            "apply_delta_patch" => Some(Self::ApplyDeltaPatch),
            "apply_target_snapshot" => Some(Self::ApplyTargetSnapshot),
            "apply_store_snapshot" => Some(Self::ApplyStoreSnapshot),
            "persist_and_apply_store_snapshot" => Some(Self::PersistAndApplyStoreSnapshot),
            "rollback_last" => Some(Self::RollbackLast),
            "rollback_store_sequence" => Some(Self::RollbackStoreSequence),
            "rollback_store_patch_id" => Some(Self::RollbackStorePatchId),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleTxStatus {
    Committed,
    NoopReplay,
    RecoveredFallback,
    RolledBack,
    Rejected,
}

impl I18nPluralRuleTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoopReplay => "noop_replay",
            Self::RecoveredFallback => "recovered_fallback",
            Self::RolledBack => "rolled_back",
            Self::Rejected => "rejected",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "noop_replay" => Some(Self::NoopReplay),
            "recovered_fallback" => Some(Self::RecoveredFallback),
            "rolled_back" => Some(Self::RolledBack),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleEventKind {
    StoreLoaded,
    StoreRecovered,
    PolicyUpdated,
    HotSwapCommitted,
    HotSwapNoop,
    HotSwapRolledBack,
    HotSwapRejected,
    PieEntered,
    PieReset,
    PieExited,
}

impl I18nPluralRuleEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::PolicyUpdated => "policy_updated",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapNoop => "hot_swap_noop",
            Self::HotSwapRolledBack => "hot_swap_rolled_back",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
            Self::PieExited => "pie_exited",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_loaded" => Some(Self::StoreLoaded),
            "store_recovered" => Some(Self::StoreRecovered),
            "policy_updated" => Some(Self::PolicyUpdated),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "hot_swap_noop" => Some(Self::HotSwapNoop),
            "hot_swap_rolled_back" => Some(Self::HotSwapRolledBack),
            "hot_swap_rejected" => Some(Self::HotSwapRejected),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nPluralRuleDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDiagnosticCode {
    StoreRecoveredFromBackup,
    StoreRecoveredFromHistory,
    StoreFallbackToBaseline,
    IntegrityMismatch,
    GateBlocked,
    ApprovalRequired,
    AssetPreflightRejected,
    FaultInjected,
    StoreWriteRejectedDuringPie,
    RollbackCompleted,
}

impl I18nPluralRuleDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreRecoveredFromBackup => "store_recovered_from_backup",
            Self::StoreRecoveredFromHistory => "store_recovered_from_history",
            Self::StoreFallbackToBaseline => "store_fallback_to_baseline",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::GateBlocked => "gate_blocked",
            Self::ApprovalRequired => "approval_required",
            Self::AssetPreflightRejected => "asset_preflight_rejected",
            Self::FaultInjected => "fault_injected",
            Self::StoreWriteRejectedDuringPie => "store_write_rejected_during_pie",
            Self::RollbackCompleted => "rollback_completed",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_recovered_from_backup" => Some(Self::StoreRecoveredFromBackup),
            "store_recovered_from_history" => Some(Self::StoreRecoveredFromHistory),
            "store_fallback_to_baseline" => Some(Self::StoreFallbackToBaseline),
            "integrity_mismatch" => Some(Self::IntegrityMismatch),
            "gate_blocked" => Some(Self::GateBlocked),
            "approval_required" => Some(Self::ApprovalRequired),
            "asset_preflight_rejected" => Some(Self::AssetPreflightRejected),
            "fault_injected" => Some(Self::FaultInjected),
            "store_write_rejected_during_pie" => Some(Self::StoreWriteRejectedDuringPie),
            "rollback_completed" => Some(Self::RollbackCompleted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRuntimeEvent {
    pub event_seq: u64,
    pub tx_seq: u64,
    pub kind: I18nPluralRuleEventKind,
    pub patch_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRuntimeDiagnostic {
    pub diagnostic_seq: u64,
    pub tx_seq: u64,
    pub severity: I18nPluralRuleDiagnosticSeverity,
    pub code: I18nPluralRuleDiagnosticCode,
    pub subject: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleTxHistoryEntry {
    pub tx_seq: u64,
    pub kind: I18nPluralRuleTxKind,
    pub status: I18nPluralRuleTxStatus,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub patch_id: Option<String>,
    pub store_sequence: Option<u64>,
    pub previous_digest_hex: String,
    pub new_digest_hex: String,
    pub tx_digest_blake3: [u8; 32],
    pub summary: String,
}

impl I18nPluralRuleTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleTxOutcome {
    pub tx_seq: u64,
    pub kind: I18nPluralRuleTxKind,
    pub status: I18nPluralRuleTxStatus,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub patch_id: Option<String>,
    pub store_sequence: Option<u64>,
    pub recovery_source: Option<I18nPluralRuleDeltaPatchRecoverySource>,
    pub recovery_report: Option<I18nPluralRuleDeltaPatchRecoveryReport>,
    pub rollback_report: Option<I18nPluralRuleDeltaPatchRollbackReport>,
    pub asset_outcome: Option<I18nPluralRuleDeltaApplyOutcome>,
    pub state_digest_blake3: [u8; 32],
    pub tx_digest_blake3: [u8; 32],
    pub message: String,
}

impl I18nPluralRuleTxOutcome {
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct I18nPluralRuleRuntimeStats {
    pub total_transactions: u64,
    pub committed_transactions: u64,
    pub noop_replays: u64,
    pub rejected_transactions: u64,
    pub rolled_back_transactions: u64,
    pub fault_injections_triggered: u64,
    pub store_recoveries: u64,
    pub store_fallbacks: u64,
    pub pie_entries: u64,
    pub pie_resets: u64,
    pub pie_exits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleActiveLocaleSummary {
    pub locale: String,
    pub branch_count: usize,
    pub protected: bool,
    pub has_other_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleActiveContractSummary {
    pub message_key: String,
    pub slot_count: usize,
    pub plural_required: bool,
    pub protected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub pie_session_active: bool,
    pub workspace_id: String,
    pub active_revision: u64,
    pub base_locale: String,
    pub active_snapshot_digest_hex: String,
    pub active_store_patch_id: Option<String>,
    pub active_store_sequence: Option<u64>,
    pub active_store_content_blake3_hex: Option<String>,
    pub active_store_audit_hash_hex: Option<String>,
    pub protected_key_prefixes: BTreeSet<String>,
    pub policy: I18nPluralRuleRuntimePolicy,
    pub stats: I18nPluralRuleRuntimeStats,
    pub locales: Vec<I18nPluralRuleActiveLocaleSummary>,
    pub contracts: Vec<I18nPluralRuleActiveContractSummary>,
    pub rollback_stack_depth: usize,
    pub history: Vec<I18nPluralRuleTxHistoryEntry>,
    pub events: Vec<I18nPluralRuleRuntimeEvent>,
    pub diagnostics: Vec<I18nPluralRuleRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nPluralRuleRuntimeSnapshot {
    #[must_use]
    pub fn compute_snapshot_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.runtime_generation);
        hash_u64(&mut hasher, self.tx_sequence);
        hash_bool(&mut hasher, self.pie_session_active);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.active_revision);
        hash_str(&mut hasher, &self.base_locale);
        hash_str(&mut hasher, &self.active_snapshot_digest_hex);
        hash_opt_str(&mut hasher, self.active_store_patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.active_store_sequence);
        hash_opt_str(&mut hasher, self.active_store_content_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.active_store_audit_hash_hex.as_deref());
        hash_str_set(&mut hasher, &self.protected_key_prefixes);
        self.policy.hash_into(&mut hasher);
        hash_stats(&mut hasher, self.stats);
        hash_usize(&mut hasher, self.locales.len());
        for loc in &self.locales {
            hash_str(&mut hasher, &loc.locale);
            hash_usize(&mut hasher, loc.branch_count);
            hash_bool(&mut hasher, loc.protected);
            hash_bool(&mut hasher, loc.has_other_fallback);
        }
        hash_usize(&mut hasher, self.contracts.len());
        for contract in &self.contracts {
            hash_str(&mut hasher, &contract.message_key);
            hash_usize(&mut hasher, contract.slot_count);
            hash_bool(&mut hasher, contract.plural_required);
            hash_bool(&mut hasher, contract.protected);
        }
        hash_usize(&mut hasher, self.rollback_stack_depth);
        hash_usize(&mut hasher, self.history.len());
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.events.len());
        for ev in &self.events {
            hash_event(&mut hasher, ev);
        }
        hash_usize(&mut hasher, self.diagnostics.len());
        for diag in &self.diagnostics {
            hash_diagnostic(&mut hasher, diag);
        }
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_snapshot_digest_blake3() == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        write_snapshot_ron(out, self);
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nPluralRuleRuntimeBridgeError> {
        check_serialized_input_size(raw)?;
        let snapshot = parse_snapshot_ron(raw)?;
        if snapshot.schema_version != I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(I18nPluralRuleRuntimeBridgeError::UnsupportedSchemaVersion {
                found: snapshot.schema_version,
                expected: I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
            });
        }
        if !snapshot.verify_self_digest() {
            return Err(I18nPluralRuleRuntimeBridgeError::DigestMismatch {
                subject: "snapshot_digest_blake3".to_owned(),
                expected: snapshot.snapshot_digest_hex(),
                computed: hash_to_hex(&snapshot.compute_snapshot_digest_blake3()),
            });
        }
        Ok(snapshot)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        write_snapshot_json(out, self, pretty);
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nPluralRuleRuntimeBridgeError> {
        check_serialized_input_size(raw)?;
        let snapshot = parse_snapshot_json(raw)?;
        if snapshot.schema_version != I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(I18nPluralRuleRuntimeBridgeError::UnsupportedSchemaVersion {
                found: snapshot.schema_version,
                expected: I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
            });
        }
        if !snapshot.verify_self_digest() {
            return Err(I18nPluralRuleRuntimeBridgeError::DigestMismatch {
                subject: "snapshot_digest_blake3".to_owned(),
                expected: snapshot.snapshot_digest_hex(),
                computed: hash_to_hex(&snapshot.compute_snapshot_digest_blake3()),
            });
        }
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleRuntimeBridgeError {
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    InputTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    InvalidPolicy {
        reason: String,
    },
    AssetDelta {
        reason: String,
    },
    Store {
        reason: String,
    },
    DigestMismatch {
        subject: String,
        expected: String,
        computed: String,
    },
    PreflightRejected {
        summary: String,
    },
    GateBlocked {
        verdict: I18nPluralRuleGateVerdict,
        reasons: Vec<String>,
    },
    ApprovalRequired {
        patch_id: String,
        targets: Vec<String>,
        reasons: Vec<String>,
    },
    FaultInjected {
        stage: &'static str,
        reason: String,
    },
    StoreWriteRejectedDuringPie,
    RollbackStackEmpty,
    DeserializeError {
        format: &'static str,
        reason: String,
    },
}

impl I18nPluralRuleRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "unsupported_schema_version",
            Self::InputTooLarge { .. } => "input_too_large",
            Self::InvalidPolicy { .. } => "invalid_policy",
            Self::AssetDelta { .. } => "asset_delta_error",
            Self::Store { .. } => "store_error",
            Self::DigestMismatch { .. } => "digest_mismatch",
            Self::PreflightRejected { .. } => "preflight_rejected",
            Self::GateBlocked { .. } => "gate_blocked",
            Self::ApprovalRequired { .. } => "approval_required",
            Self::FaultInjected { .. } => "fault_injected",
            Self::StoreWriteRejectedDuringPie => "store_write_rejected_during_pie",
            Self::RollbackStackEmpty => "rollback_stack_empty",
            Self::DeserializeError { .. } => "deserialize_error",
        }
    }
}

impl fmt::Display for I18nPluralRuleRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema version: found {found}, expected {expected}"
                )
            }
            Self::InputTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(f, "input too large: {actual_bytes} bytes > {max_bytes}"),
            Self::InvalidPolicy { reason } => write!(f, "invalid runtime policy: {reason}"),
            Self::AssetDelta { reason } => write!(f, "asset delta error: {reason}"),
            Self::Store { reason } => write!(f, "persist store error: {reason}"),
            Self::DigestMismatch {
                subject,
                expected,
                computed,
            } => write!(
                f,
                "digest mismatch for {subject}: expected {expected}, computed {computed}"
            ),
            Self::PreflightRejected { summary } => write!(f, "preflight rejected: {summary}"),
            Self::GateBlocked { verdict, reasons } => {
                write!(f, "gate {}: {}", verdict.as_str(), reasons.join("; "))
            }
            Self::ApprovalRequired {
                patch_id,
                targets,
                reasons,
            } => write!(
                f,
                "approval required for patch '{patch_id}' (targets: {}): {}",
                targets.join(", "),
                reasons.join("; ")
            ),
            Self::FaultInjected { stage, reason } => {
                write!(f, "fault injected at stage '{stage}': {reason}")
            }
            Self::StoreWriteRejectedDuringPie => {
                write!(f, "store writes are rejected while a PIE session is active")
            }
            Self::RollbackStackEmpty => write!(f, "rollback stack is empty"),
            Self::DeserializeError { format, reason } => {
                write!(f, "failed to deserialize {format}: {reason}")
            }
        }
    }
}

impl std::error::Error for I18nPluralRuleRuntimeBridgeError {}

impl From<I18nPluralRuleDeltaError> for I18nPluralRuleRuntimeBridgeError {
    fn from(value: I18nPluralRuleDeltaError) -> Self {
        Self::AssetDelta {
            reason: value.to_string(),
        }
    }
}

impl From<I18nPluralRuleDeltaPatchStoreError> for I18nPluralRuleRuntimeBridgeError {
    fn from(value: I18nPluralRuleDeltaPatchStoreError) -> Self {
        Self::Store {
            reason: value.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct RollbackEntry {
    previous_snapshot: I18nPluralRuleSnapshot,
    previous_store_snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    rollback_plan: Option<I18nPluralRuleDeltaRollbackPlan>,
    patch_id: Option<String>,
}

#[derive(Debug, Clone)]
struct I18nPluralRulePieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nPluralRuleRuntimePolicy,
    active_snapshot: I18nPluralRuleSnapshot,
    active_store_snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    rollback_stack: Vec<RollbackEntry>,
    stats: I18nPluralRuleRuntimeStats,
    history: Vec<I18nPluralRuleTxHistoryEntry>,
    events: Vec<I18nPluralRuleRuntimeEvent>,
    diagnostics: Vec<I18nPluralRuleRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct I18nPluralRuleDeltaPatchRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nPluralRuleRuntimePolicy,
    baseline_snapshot: I18nPluralRuleSnapshot,
    active_snapshot: I18nPluralRuleSnapshot,
    active_store_snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    rollback_stack: Vec<RollbackEntry>,
    stats: I18nPluralRuleRuntimeStats,
    history: Vec<I18nPluralRuleTxHistoryEntry>,
    events: Vec<I18nPluralRuleRuntimeEvent>,
    diagnostics: Vec<I18nPluralRuleRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<I18nPluralRulePieSnapshot>,
}

impl I18nPluralRuleDeltaPatchRuntimeBridge {
    pub fn new(
        baseline: I18nPluralRuleSnapshot,
        policy: I18nPluralRuleRuntimePolicy,
    ) -> Result<Self, I18nPluralRuleRuntimeBridgeError> {
        policy.validate()?;
        baseline.validate_structure()?;
        let mut bridge = Self {
            runtime_generation: 1,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            baseline_snapshot: baseline.clone(),
            active_snapshot: baseline,
            active_store_snapshot: None,
            rollback_stack: Vec::new(),
            stats: I18nPluralRuleRuntimeStats::default(),
            history: Vec::new(),
            events: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0u8; 32],
            pie_snapshot: None,
        };
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn empty(
        workspace_id: impl Into<String>,
        base_locale: impl Into<String>,
    ) -> Result<Self, I18nPluralRuleRuntimeBridgeError> {
        let base_locale = base_locale.into();
        let baseline = I18nPluralRuleSnapshotBuilder::new(workspace_id, base_locale.clone())
            .revision(1)
            .with_plural_rule_set(LocalePluralRuleSet {
                locale: base_locale,
                branches: vec![PluralRuleBranch::other_fallback()],
                protected: false,
                notes: None,
            })
            .build()?;
        Self::new(baseline, I18nPluralRuleRuntimePolicy::default())
    }

    pub fn from_store(
        store: &I18nPluralRuleDeltaPatchStore,
        baseline: I18nPluralRuleSnapshot,
        policy: I18nPluralRuleRuntimePolicy,
    ) -> Result<(Self, I18nPluralRuleTxOutcome), I18nPluralRuleRuntimeBridgeError> {
        let mut bridge = Self::new(baseline, policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    pub fn load_from_store(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        let load_mode = self.policy.store_load_mode;

        let (loaded_snapshot, source, recovery_report) = match load_mode {
            I18nPluralRuleStoreLoadMode::Strict => match store.load_active() {
                Ok(Some(snap)) => (
                    Some(snap),
                    Some(I18nPluralRuleDeltaPatchRecoverySource::Active),
                    None,
                ),
                Ok(None) => (None, None, None),
                Err(err) => {
                    let tx_seq = self.next_tx_seq();
                    self.stats.rejected_transactions =
                        self.stats.rejected_transactions.saturating_add(1);
                    self.record_diagnostic(
                        tx_seq,
                        I18nPluralRuleDiagnosticSeverity::Error,
                        I18nPluralRuleDiagnosticCode::IntegrityMismatch,
                        None,
                        format!("strict store load failed: {err}"),
                    );
                    self.record_event(
                        tx_seq,
                        I18nPluralRuleEventKind::HotSwapRejected,
                        None,
                        format!("strict load failed: {err}"),
                    );
                    self.recompute_state_digest();
                    return Err(I18nPluralRuleRuntimeBridgeError::Store {
                        reason: err.to_string(),
                    });
                }
            },
            I18nPluralRuleStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(outcome) => (outcome.snapshot, outcome.source, Some(outcome.recovery)),
                Err(err) => {
                    let tx_seq = self.next_tx_seq();
                    self.stats.store_fallbacks = self.stats.store_fallbacks.saturating_add(1);
                    self.record_diagnostic(
                        tx_seq,
                        I18nPluralRuleDiagnosticSeverity::Warning,
                        I18nPluralRuleDiagnosticCode::StoreFallbackToBaseline,
                        None,
                        format!("safe load fell back to baseline: {err}"),
                    );
                    self.record_event(
                        tx_seq,
                        I18nPluralRuleEventKind::StoreRecovered,
                        None,
                        format!("fallback to baseline: {err}"),
                    );
                    self.recompute_state_digest();
                    let tx_digest = self.compute_tx_digest(
                        tx_seq,
                        I18nPluralRuleTxKind::LoadFromStore,
                        I18nPluralRuleTxStatus::RecoveredFallback,
                        prev_gen,
                        self.runtime_generation,
                        None,
                        None,
                        &prev_digest_hex,
                    );
                    let entry = I18nPluralRuleTxHistoryEntry {
                        tx_seq,
                        kind: I18nPluralRuleTxKind::LoadFromStore,
                        status: I18nPluralRuleTxStatus::RecoveredFallback,
                        previous_generation: prev_gen,
                        new_generation: self.runtime_generation,
                        patch_id: None,
                        store_sequence: None,
                        previous_digest_hex: prev_digest_hex,
                        new_digest_hex: self.state_digest_hex(),
                        tx_digest_blake3: tx_digest,
                        summary: format!("fallback to baseline after store error: {err}"),
                    };
                    self.push_history(entry);
                    return Ok(I18nPluralRuleTxOutcome {
                        tx_seq,
                        kind: I18nPluralRuleTxKind::LoadFromStore,
                        status: I18nPluralRuleTxStatus::RecoveredFallback,
                        previous_generation: prev_gen,
                        new_generation: self.runtime_generation,
                        patch_id: None,
                        store_sequence: None,
                        recovery_source: None,
                        recovery_report: None,
                        rollback_report: None,
                        asset_outcome: None,
                        state_digest_blake3: self.state_digest_blake3,
                        tx_digest_blake3: tx_digest,
                        message: "safe recover fell back to baseline snapshot".to_owned(),
                    });
                }
            },
        };

        if let Some(src) = source {
            match src {
                I18nPluralRuleDeltaPatchRecoverySource::Backup => {
                    self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
                    let tx_seq = self.tx_sequence.saturating_add(1);
                    self.record_diagnostic(
                        tx_seq,
                        I18nPluralRuleDiagnosticSeverity::Warning,
                        I18nPluralRuleDiagnosticCode::StoreRecoveredFromBackup,
                        None,
                        "store recovered active snapshot from backup file".to_owned(),
                    );
                }
                I18nPluralRuleDeltaPatchRecoverySource::History => {
                    self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
                    let tx_seq = self.tx_sequence.saturating_add(1);
                    self.record_diagnostic(
                        tx_seq,
                        I18nPluralRuleDiagnosticSeverity::Warning,
                        I18nPluralRuleDiagnosticCode::StoreRecoveredFromHistory,
                        None,
                        "store recovered active snapshot from history archive".to_owned(),
                    );
                }
                I18nPluralRuleDeltaPatchRecoverySource::Active => {}
            }
        }

        if let Some(ref rep) = recovery_report
            && rep.had_recovery_actions()
            && matches!(
                source,
                None | Some(I18nPluralRuleDeltaPatchRecoverySource::Active)
            )
        {
            self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
        }

        let Some(store_snap) = loaded_snapshot else {
            let tx_seq = self.next_tx_seq();
            self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
            self.record_event(
                tx_seq,
                I18nPluralRuleEventKind::StoreLoaded,
                None,
                "store is empty; keeping baseline snapshot".to_owned(),
            );
            self.recompute_state_digest();
            let tx_digest = self.compute_tx_digest(
                tx_seq,
                I18nPluralRuleTxKind::LoadFromStore,
                I18nPluralRuleTxStatus::NoopReplay,
                prev_gen,
                self.runtime_generation,
                None,
                None,
                &prev_digest_hex,
            );
            let entry = I18nPluralRuleTxHistoryEntry {
                tx_seq,
                kind: I18nPluralRuleTxKind::LoadFromStore,
                status: I18nPluralRuleTxStatus::NoopReplay,
                previous_generation: prev_gen,
                new_generation: self.runtime_generation,
                patch_id: None,
                store_sequence: None,
                previous_digest_hex: prev_digest_hex,
                new_digest_hex: self.state_digest_hex(),
                tx_digest_blake3: tx_digest,
                summary: "store empty; retained baseline snapshot".to_owned(),
            };
            self.push_history(entry);
            return Ok(I18nPluralRuleTxOutcome {
                tx_seq,
                kind: I18nPluralRuleTxKind::LoadFromStore,
                status: I18nPluralRuleTxStatus::NoopReplay,
                previous_generation: prev_gen,
                new_generation: self.runtime_generation,
                patch_id: None,
                store_sequence: None,
                recovery_source: source,
                recovery_report,
                rollback_report: None,
                asset_outcome: None,
                state_digest_blake3: self.state_digest_blake3,
                tx_digest_blake3: tx_digest,
                message: "store is empty; keeping baseline snapshot".to_owned(),
            });
        };

        let preflight = self.preflight_store_snapshot(&store_snap);
        if preflight.verdict != I18nPluralRuleGateVerdict::Allowed {
            if load_mode == I18nPluralRuleStoreLoadMode::SafeRecover {
                let tx_seq = self.next_tx_seq();
                self.stats.store_fallbacks = self.stats.store_fallbacks.saturating_add(1);
                let code = match preflight.verdict {
                    I18nPluralRuleGateVerdict::ApprovalRequired => {
                        I18nPluralRuleDiagnosticCode::ApprovalRequired
                    }
                    I18nPluralRuleGateVerdict::Blocked => I18nPluralRuleDiagnosticCode::GateBlocked,
                    I18nPluralRuleGateVerdict::Allowed => {
                        I18nPluralRuleDiagnosticCode::StoreFallbackToBaseline
                    }
                };
                self.record_diagnostic(
                    tx_seq,
                    I18nPluralRuleDiagnosticSeverity::Warning,
                    code,
                    Some(store_snap.patch_id.clone()),
                    format!(
                        "safe recover skipped store patch '{}' ({}): {}",
                        store_snap.patch_id,
                        preflight.verdict.as_str(),
                        preflight.reasons.join("; ")
                    ),
                );
                self.record_event(
                    tx_seq,
                    I18nPluralRuleEventKind::StoreRecovered,
                    Some(store_snap.patch_id.clone()),
                    "safe recover retained baseline snapshot".to_owned(),
                );
                self.recompute_state_digest();
                let tx_digest = self.compute_tx_digest(
                    tx_seq,
                    I18nPluralRuleTxKind::LoadFromStore,
                    I18nPluralRuleTxStatus::RecoveredFallback,
                    prev_gen,
                    self.runtime_generation,
                    Some(&store_snap.patch_id),
                    Some(store_snap.sequence),
                    &prev_digest_hex,
                );
                let entry = I18nPluralRuleTxHistoryEntry {
                    tx_seq,
                    kind: I18nPluralRuleTxKind::LoadFromStore,
                    status: I18nPluralRuleTxStatus::RecoveredFallback,
                    previous_generation: prev_gen,
                    new_generation: self.runtime_generation,
                    patch_id: Some(store_snap.patch_id.clone()),
                    store_sequence: Some(store_snap.sequence),
                    previous_digest_hex: prev_digest_hex,
                    new_digest_hex: self.state_digest_hex(),
                    tx_digest_blake3: tx_digest,
                    summary: "safe recover retained baseline snapshot".to_owned(),
                };
                self.push_history(entry);
                return Ok(I18nPluralRuleTxOutcome {
                    tx_seq,
                    kind: I18nPluralRuleTxKind::LoadFromStore,
                    status: I18nPluralRuleTxStatus::RecoveredFallback,
                    previous_generation: prev_gen,
                    new_generation: self.runtime_generation,
                    patch_id: Some(store_snap.patch_id),
                    store_sequence: Some(store_snap.sequence),
                    recovery_source: source,
                    recovery_report,
                    rollback_report: None,
                    asset_outcome: None,
                    state_digest_blake3: self.state_digest_blake3,
                    tx_digest_blake3: tx_digest,
                    message: "safe recover retained baseline snapshot".to_owned(),
                });
            }
            return Err(self.reject_from_preflight(&preflight, I18nPluralRuleTxKind::LoadFromStore));
        }

        let staged_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot);
        let approval_opts = self.policy.to_store_approval_options();
        let next_persist = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
            &staged_baseline,
            &store_snap,
            &approval_opts,
        );
        let next_persist = match next_persist {
            Ok(b) => b,
            Err(err) => {
                if load_mode == I18nPluralRuleStoreLoadMode::SafeRecover {
                    let tx_seq = self.next_tx_seq();
                    self.stats.store_fallbacks = self.stats.store_fallbacks.saturating_add(1);
                    self.record_diagnostic(
                        tx_seq,
                        I18nPluralRuleDiagnosticSeverity::Warning,
                        I18nPluralRuleDiagnosticCode::StoreFallbackToBaseline,
                        Some(store_snap.patch_id.clone()),
                        format!("failed to apply store patch during safe load: {err}"),
                    );
                    self.recompute_state_digest();
                    let tx_digest = self.compute_tx_digest(
                        tx_seq,
                        I18nPluralRuleTxKind::LoadFromStore,
                        I18nPluralRuleTxStatus::RecoveredFallback,
                        prev_gen,
                        self.runtime_generation,
                        Some(&store_snap.patch_id),
                        Some(store_snap.sequence),
                        &prev_digest_hex,
                    );
                    let entry = I18nPluralRuleTxHistoryEntry {
                        tx_seq,
                        kind: I18nPluralRuleTxKind::LoadFromStore,
                        status: I18nPluralRuleTxStatus::RecoveredFallback,
                        previous_generation: prev_gen,
                        new_generation: self.runtime_generation,
                        patch_id: Some(store_snap.patch_id.clone()),
                        store_sequence: Some(store_snap.sequence),
                        previous_digest_hex: prev_digest_hex,
                        new_digest_hex: self.state_digest_hex(),
                        tx_digest_blake3: tx_digest,
                        summary: format!("safe recover fallback: {err}"),
                    };
                    self.push_history(entry);
                    return Ok(I18nPluralRuleTxOutcome {
                        tx_seq,
                        kind: I18nPluralRuleTxKind::LoadFromStore,
                        status: I18nPluralRuleTxStatus::RecoveredFallback,
                        previous_generation: prev_gen,
                        new_generation: self.runtime_generation,
                        patch_id: Some(store_snap.patch_id),
                        store_sequence: Some(store_snap.sequence),
                        recovery_source: source,
                        recovery_report,
                        rollback_report: None,
                        asset_outcome: None,
                        state_digest_blake3: self.state_digest_blake3,
                        tx_digest_blake3: tx_digest,
                        message: "safe recover retained baseline after apply error".to_owned(),
                    });
                }
                return Err(I18nPluralRuleRuntimeBridgeError::Store {
                    reason: err.to_string(),
                });
            }
        };

        let next_asset = persist_baseline_to_asset_snapshot(&next_persist)?;
        let tx_seq = self.next_tx_seq();
        self.push_rollback(RollbackEntry {
            previous_snapshot: self.active_snapshot.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            rollback_plan: None,
            patch_id: Some(store_snap.patch_id.clone()),
        });
        self.active_snapshot = next_asset;
        self.active_store_snapshot = Some(store_snap.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::StoreLoaded,
            Some(store_snap.patch_id.clone()),
            format!(
                "loaded store patch '{}' seq {}",
                store_snap.patch_id, store_snap.sequence
            ),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::LoadFromStore,
            I18nPluralRuleTxStatus::Committed,
            prev_gen,
            self.runtime_generation,
            Some(&store_snap.patch_id),
            Some(store_snap.sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::LoadFromStore,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id.clone()),
            store_sequence: Some(store_snap.sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!(
                "loaded patch '{}' (seq {})",
                store_snap.patch_id, store_snap.sequence
            ),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::LoadFromStore,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id),
            store_sequence: Some(store_snap.sequence),
            recovery_source: source,
            recovery_report,
            rollback_report: None,
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "loaded active snapshot from store".to_owned(),
        })
    }

    pub fn update_policy(
        &mut self,
        policy: I18nPluralRuleRuntimePolicy,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        policy.validate()?;
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        let tx_seq = self.next_tx_seq();
        self.policy = policy;
        self.trim_buffers();
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::PolicyUpdated,
            None,
            format!(
                "policy updated: load_mode={}, audit_gate={}",
                self.policy.store_load_mode.as_str(),
                self.policy.audit_gate_policy.as_str()
            ),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::PolicyUpdate,
            I18nPluralRuleTxStatus::Committed,
            prev_gen,
            self.runtime_generation,
            None,
            None,
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::PolicyUpdate,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: None,
            store_sequence: None,
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: "runtime policy updated".to_owned(),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::PolicyUpdate,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: None,
            store_sequence: None,
            recovery_source: None,
            recovery_report: None,
            rollback_report: None,
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "runtime policy updated".to_owned(),
        })
    }

    #[must_use]
    pub fn diagnose_delta_patch(
        &self,
        patch: &I18nPluralRuleDeltaPatch,
    ) -> I18nPluralRuleDeltaDiagnosticReport {
        diagnose_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            patch,
            &self.policy.to_preflight_options(),
        )
    }

    #[must_use]
    pub fn verify_delta_patch(
        &self,
        patch: &I18nPluralRuleDeltaPatch,
    ) -> I18nPluralRuleDeltaVerificationReport {
        verify_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            patch,
            &self.policy.to_preflight_options(),
        )
    }

    #[must_use]
    pub fn preflight_store_snapshot(
        &self,
        store_snap: &I18nPluralRuleDeltaPatchSnapshot,
    ) -> I18nPluralRuleStorePreflightReport {
        let mut reasons = Vec::new();
        let mut protected_targets_hit = Vec::new();
        let mut blocked = false;
        let mut approval_required = false;

        if let Err(err) = store_snap.validate() {
            blocked = true;
            reasons.push(format!("store snapshot validation failed: {err}"));
        }

        let content_digest_verified = match store_snap.compute_content_blake3_hex() {
            Ok(computed) => {
                if computed == store_snap.content_blake3_hex {
                    true
                } else {
                    blocked = true;
                    reasons.push(format!(
                        "content_blake3_hex mismatch: expected {}, computed {computed}",
                        store_snap.content_blake3_hex
                    ));
                    false
                }
            }
            Err(err) => {
                blocked = true;
                reasons.push(format!("failed to compute content_blake3_hex: {err}"));
                false
            }
        };

        let audit_digest_verified = match store_snap.compute_audit_hash() {
            Ok(computed) => {
                if computed == store_snap.audit_hash {
                    true
                } else {
                    blocked = true;
                    reasons.push(format!(
                        "audit_hash mismatch: expected {}, computed {computed}",
                        store_snap.audit_hash
                    ));
                    false
                }
            }
            Err(err) => {
                blocked = true;
                reasons.push(format!("failed to compute audit_hash: {err}"));
                false
            }
        };

        let base_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot);
        let base_digest_matched = match base_baseline.compute_digest_hex() {
            Ok(computed) => {
                let matched = computed == store_snap.base_snapshot_blake3_hex;
                if !matched && self.policy.require_store_base_match {
                    blocked = true;
                    reasons.push(format!(
                        "base_snapshot_blake3_hex mismatch: expected {}, active {computed}",
                        store_snap.base_snapshot_blake3_hex
                    ));
                }
                matched
            }
            Err(err) => {
                if self.policy.require_store_base_match {
                    blocked = true;
                    reasons.push(format!("failed to compute active baseline digest: {err}"));
                }
                false
            }
        };

        if !self
            .policy
            .audit_gate_policy
            .allows_verdict(store_snap.preflight_audit.verdict)
        {
            match store_snap.preflight_audit.verdict {
                I18nPluralRuleDeltaPreflightVerdict::Blocked => {
                    blocked = true;
                    reasons.push("store preflight audit verdict is Blocked".to_owned());
                }
                I18nPluralRuleDeltaPreflightVerdict::Warning => {
                    approval_required = true;
                    reasons.push("store preflight audit verdict is Warning".to_owned());
                }
                I18nPluralRuleDeltaPreflightVerdict::Approved => {}
            }
        }

        let has_valid_token = self.has_valid_approval_token();
        let base_locale_mutation_detected = store_snap.base_locale_delta.is_some();
        if base_locale_mutation_detected && !self.policy.allow_base_locale_mutation {
            approval_required = true;
            protected_targets_hit.push(format!("base_locale:{}", self.active_snapshot.base_locale));
            reasons.push("base_locale mutation requires explicit approval".to_owned());
        } else if base_locale_mutation_detected && !has_valid_token {
            approval_required = true;
            protected_targets_hit.push(format!("base_locale:{}", self.active_snapshot.base_locale));
            reasons.push("base_locale mutation requires valid approval token".to_owned());
        }

        let protected_prefix_mutation_detected = !store_snap.protected_prefix_deltas.is_empty();
        if protected_prefix_mutation_detected && !self.policy.allow_protected_prefix_mutation {
            approval_required = true;
            for prefix in store_snap.protected_prefix_deltas.keys() {
                protected_targets_hit.push(format!("prefix:{prefix}"));
            }
            reasons.push("protected key prefix mutation requires explicit approval".to_owned());
        } else if protected_prefix_mutation_detected && !has_valid_token {
            approval_required = true;
            for prefix in store_snap.protected_prefix_deltas.keys() {
                protected_targets_hit.push(format!("prefix:{prefix}"));
            }
            reasons.push("protected key prefix mutation requires valid approval token".to_owned());
        }

        for locale in store_snap.locale_rule_deltas.keys() {
            let protected = self.active_snapshot.is_locale_protected(locale)
                || store_snap
                    .locale_rule_deltas
                    .get(locale)
                    .and_then(|d| d.before.as_ref())
                    .is_some_and(|r| r.protected);
            if protected && !self.policy.approved_protected_locales.contains(locale) {
                approval_required = true;
                protected_targets_hit.push(format!("locale:{locale}"));
                reasons.push(format!("protected locale '{locale}' requires approval"));
            }
        }

        for key in store_snap.placeholder_contract_deltas.keys() {
            let protected = self.active_snapshot.is_key_protected(key)
                || self
                    .policy
                    .protected_key_prefixes
                    .iter()
                    .any(|p| key.starts_with(p.as_str()));
            if protected && !self.policy.approved_protected_keys.contains(key) {
                approval_required = true;
                protected_targets_hit.push(format!("contract:{key}"));
                reasons.push(format!("protected contract key '{key}' requires approval"));
            }
        }

        let verdict = if blocked {
            I18nPluralRuleGateVerdict::Blocked
        } else if approval_required {
            I18nPluralRuleGateVerdict::ApprovalRequired
        } else {
            I18nPluralRuleGateVerdict::Allowed
        };

        I18nPluralRuleStorePreflightReport {
            patch_id: store_snap.patch_id.clone(),
            sequence: store_snap.sequence,
            verdict,
            content_digest_verified,
            audit_digest_verified,
            base_digest_matched,
            base_locale_mutation_detected,
            protected_prefix_mutation_detected,
            protected_targets_hit,
            reasons,
        }
    }

    pub fn apply_delta_patch(
        &mut self,
        patch: &I18nPluralRuleDeltaPatch,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.apply_delta_patch_with_fault(patch, I18nPluralRuleHotSwapFault::None)
    }

    pub fn apply_delta_patch_with_fault(
        &mut self,
        patch: &I18nPluralRuleDeltaPatch,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();

        let computed_payload = patch.compute_payload_digest_blake3();
        if computed_payload != patch.payload_digest_blake3 {
            let err = I18nPluralRuleRuntimeBridgeError::DigestMismatch {
                subject: "payload_digest_blake3".to_owned(),
                expected: hash_to_hex(&patch.payload_digest_blake3),
                computed: hash_to_hex(&computed_payload),
            };
            self.record_rejection(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                None,
                None,
                I18nPluralRuleDiagnosticCode::IntegrityMismatch,
                err.to_string(),
            );
            return Err(err);
        }

        let computed_patch = patch.compute_patch_digest_blake3();
        if computed_patch != patch.patch_digest_blake3 {
            let err = I18nPluralRuleRuntimeBridgeError::DigestMismatch {
                subject: "patch_digest_blake3".to_owned(),
                expected: hash_to_hex(&patch.patch_digest_blake3),
                computed: hash_to_hex(&computed_patch),
            };
            self.record_rejection(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                None,
                None,
                I18nPluralRuleDiagnosticCode::IntegrityMismatch,
                err.to_string(),
            );
            return Err(err);
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringValidation) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                fault,
                None,
                "injected fault during delta validation phase",
            ));
        }

        let options = self.policy.to_preflight_options();
        let report =
            verify_i18n_plural_rule_delta_with_options(&self.active_snapshot, patch, &options);
        if !report.verified {
            let summary = format!(
                "{} errors, {} warnings",
                report.error_count, report.warning_count
            );
            let err = I18nPluralRuleRuntimeBridgeError::PreflightRejected { summary };
            self.record_rejection(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                None,
                None,
                I18nPluralRuleDiagnosticCode::AssetPreflightRejected,
                err.to_string(),
            );
            return Err(err);
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringStaging) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                fault,
                None,
                "injected fault during delta staging phase",
            ));
        }

        let (candidate, outcome) = apply_i18n_plural_rule_delta_cloned_with_options(
            &self.active_snapshot,
            patch,
            &options,
        )?;

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyDeltaPatch,
                fault,
                None,
                "injected fault during atomic swap phase",
            ));
        }

        let tx_seq = self.next_tx_seq();
        let status = if outcome.was_noop_replay {
            self.stats.noop_replays = self.stats.noop_replays.saturating_add(1);
            self.record_event(
                tx_seq,
                I18nPluralRuleEventKind::HotSwapNoop,
                None,
                "delta patch was a no-op replay".to_owned(),
            );
            I18nPluralRuleTxStatus::NoopReplay
        } else {
            self.push_rollback(RollbackEntry {
                previous_snapshot: self.active_snapshot.clone(),
                previous_store_snapshot: self.active_store_snapshot.clone(),
                rollback_plan: None,
                patch_id: None,
            });
            self.active_snapshot = candidate;
            self.runtime_generation = self.runtime_generation.saturating_add(1);
            self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
            self.record_event(
                tx_seq,
                I18nPluralRuleEventKind::HotSwapCommitted,
                None,
                format!(
                    "committed delta patch rev {} -> {}",
                    outcome.previous_revision, outcome.new_revision
                ),
            );
            I18nPluralRuleTxStatus::Committed
        };

        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::ApplyDeltaPatch,
            status,
            prev_gen,
            self.runtime_generation,
            None,
            None,
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::ApplyDeltaPatch,
            status,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: None,
            store_sequence: None,
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!(
                "delta patch rev {} -> {}",
                outcome.previous_revision, outcome.new_revision
            ),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::ApplyDeltaPatch,
            status,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: None,
            store_sequence: None,
            recovery_source: None,
            recovery_report: None,
            rollback_report: None,
            asset_outcome: Some(outcome),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "delta patch processed".to_owned(),
        })
    }

    pub fn apply_target_snapshot(
        &mut self,
        target: &I18nPluralRuleSnapshot,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.apply_target_snapshot_with_fault(target, I18nPluralRuleHotSwapFault::None)
    }

    pub fn apply_target_snapshot_with_fault(
        &mut self,
        target: &I18nPluralRuleSnapshot,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        let patch = plan_i18n_plural_rule_delta(&self.active_snapshot, target)?;
        let mut outcome = self.apply_delta_patch_with_fault(&patch, fault)?;
        outcome.kind = I18nPluralRuleTxKind::ApplyTargetSnapshot;
        Ok(outcome)
    }

    pub fn apply_store_snapshot(
        &mut self,
        store_snap: &I18nPluralRuleDeltaPatchSnapshot,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.apply_store_snapshot_with_fault(store_snap, I18nPluralRuleHotSwapFault::None)
    }

    pub fn apply_store_snapshot_with_fault(
        &mut self,
        store_snap: &I18nPluralRuleDeltaPatchSnapshot,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();

        let preflight = self.preflight_store_snapshot(store_snap);
        if preflight.verdict != I18nPluralRuleGateVerdict::Allowed {
            return Err(
                self.reject_from_preflight(&preflight, I18nPluralRuleTxKind::ApplyStoreSnapshot)
            );
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringValidation) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during store snapshot validation phase",
            ));
        }

        let baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot);
        let approval = self.policy.to_store_approval_options();
        let next_persist = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
            &baseline, store_snap, &approval,
        )?;
        let next_asset = persist_baseline_to_asset_snapshot(&next_persist)?;

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringStaging) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during store snapshot staging phase",
            ));
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::ApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during store snapshot atomic swap phase",
            ));
        }

        let tx_seq = self.next_tx_seq();
        self.push_rollback(RollbackEntry {
            previous_snapshot: self.active_snapshot.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            rollback_plan: None,
            patch_id: Some(store_snap.patch_id.clone()),
        });
        self.active_snapshot = next_asset;
        self.active_store_snapshot = Some(store_snap.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapCommitted,
            Some(store_snap.patch_id.clone()),
            format!(
                "applied store patch '{}' (seq {})",
                store_snap.patch_id, store_snap.sequence
            ),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::ApplyStoreSnapshot,
            I18nPluralRuleTxStatus::Committed,
            prev_gen,
            self.runtime_generation,
            Some(&store_snap.patch_id),
            Some(store_snap.sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::ApplyStoreSnapshot,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id.clone()),
            store_sequence: Some(store_snap.sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!(
                "applied store patch '{}' seq {}",
                store_snap.patch_id, store_snap.sequence
            ),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::ApplyStoreSnapshot,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id.clone()),
            store_sequence: Some(store_snap.sequence),
            recovery_source: None,
            recovery_report: None,
            rollback_report: None,
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "store snapshot applied".to_owned(),
        })
    }

    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        store_snap: &I18nPluralRuleDeltaPatchSnapshot,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.persist_and_apply_store_snapshot_with_fault(
            store,
            store_snap,
            I18nPluralRuleHotSwapFault::None,
        )
    }

    pub fn persist_and_apply_store_snapshot_with_fault(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        store_snap: &I18nPluralRuleDeltaPatchSnapshot,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            self.record_rejection(
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                Some(store_snap.patch_id.clone()),
                Some(store_snap.sequence),
                I18nPluralRuleDiagnosticCode::StoreWriteRejectedDuringPie,
                "store write blocked during active PIE session".to_owned(),
            );
            return Err(I18nPluralRuleRuntimeBridgeError::StoreWriteRejectedDuringPie);
        }

        let preflight = self.preflight_store_snapshot(store_snap);
        if preflight.verdict != I18nPluralRuleGateVerdict::Allowed {
            return Err(self.reject_from_preflight(
                &preflight,
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
            ));
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringValidation) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during persist validation phase",
            ));
        }

        let baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot);
        let approval = self.policy.to_store_approval_options();
        let next_persist = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
            &baseline, store_snap, &approval,
        )?;
        let next_asset = persist_baseline_to_asset_snapshot(&next_persist)?;

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringStaging) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during persist staging phase",
            ));
        }

        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                fault,
                Some(store_snap.patch_id.clone()),
                "injected fault during persist atomic swap phase",
            ));
        }

        let store_fault = match fault {
            I18nPluralRuleHotSwapFault::FailDuringStorePersist(hook) => hook,
            _ => I18nPluralRuleDeltaPatchFaultInjection::None,
        };
        if let Err(err) =
            store.save_snapshot_with_options_and_fault(store_snap, &approval, store_fault)
        {
            if store_fault != I18nPluralRuleDeltaPatchFaultInjection::None {
                return Err(self.trigger_fault(
                    I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                    fault,
                    Some(store_snap.patch_id.clone()),
                    &format!("store persist failed: {err}"),
                ));
            }
            self.record_rejection(
                I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
                Some(store_snap.patch_id.clone()),
                Some(store_snap.sequence),
                I18nPluralRuleDiagnosticCode::GateBlocked,
                format!("store save failed: {err}"),
            );
            return Err(I18nPluralRuleRuntimeBridgeError::Store {
                reason: err.to_string(),
            });
        }

        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        let tx_seq = self.next_tx_seq();
        self.push_rollback(RollbackEntry {
            previous_snapshot: self.active_snapshot.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            rollback_plan: None,
            patch_id: Some(store_snap.patch_id.clone()),
        });
        self.active_snapshot = next_asset;
        self.active_store_snapshot = Some(store_snap.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapCommitted,
            Some(store_snap.patch_id.clone()),
            format!(
                "persisted and applied patch '{}' (seq {})",
                store_snap.patch_id, store_snap.sequence
            ),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
            I18nPluralRuleTxStatus::Committed,
            prev_gen,
            self.runtime_generation,
            Some(&store_snap.patch_id),
            Some(store_snap.sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id.clone()),
            store_sequence: Some(store_snap.sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!(
                "persisted and applied patch '{}' seq {}",
                store_snap.patch_id, store_snap.sequence
            ),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::PersistAndApplyStoreSnapshot,
            status: I18nPluralRuleTxStatus::Committed,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(store_snap.patch_id.clone()),
            store_sequence: Some(store_snap.sequence),
            recovery_source: None,
            recovery_report: None,
            rollback_report: None,
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "store snapshot persisted and applied".to_owned(),
        })
    }

    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        let Some(rollback) = self.rollback_stack.pop() else {
            return Err(I18nPluralRuleRuntimeBridgeError::RollbackStackEmpty);
        };
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        let next_snapshot = if let Some(plan) = rollback.rollback_plan.as_ref() {
            apply_i18n_plural_rule_delta_rollback_cloned(&self.active_snapshot, plan)?.0
        } else {
            rollback.previous_snapshot
        };
        self.active_snapshot = next_snapshot;
        self.active_store_snapshot = rollback.previous_store_snapshot;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        let tx_seq = self.next_tx_seq();
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            I18nPluralRuleDiagnosticSeverity::Info,
            I18nPluralRuleDiagnosticCode::RollbackCompleted,
            rollback.patch_id.clone(),
            "rolled back last runtime transaction".to_owned(),
        );
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapRolledBack,
            rollback.patch_id.clone(),
            "rolled back last transaction".to_owned(),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::RollbackLast,
            I18nPluralRuleTxStatus::RolledBack,
            prev_gen,
            self.runtime_generation,
            rollback.patch_id.as_deref(),
            self.active_store_snapshot.as_ref().map(|s| s.sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackLast,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: rollback.patch_id.clone(),
            store_sequence: self.active_store_snapshot.as_ref().map(|s| s.sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: "rolled back last transaction".to_owned(),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackLast,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: rollback.patch_id,
            store_sequence: self.active_store_snapshot.as_ref().map(|s| s.sequence),
            recovery_source: None,
            recovery_report: None,
            rollback_report: None,
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "rolled back last transaction".to_owned(),
        })
    }

    pub fn rollback_to_store_sequence(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.rollback_to_store_sequence_with_fault(
            store,
            target_sequence,
            author,
            reason,
            I18nPluralRuleHotSwapFault::None,
        )
    }

    pub fn rollback_to_store_sequence_with_fault(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            return Err(I18nPluralRuleRuntimeBridgeError::StoreWriteRejectedDuringPie);
        }
        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringValidation) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::RollbackStoreSequence,
                fault,
                None,
                "injected fault during store rollback validation phase",
            ));
        }
        let author = author.into();
        let reason = reason.into();
        let rollback_patch_id = format!(
            "rb-seq-{target_sequence}-{}",
            self.tx_sequence.saturating_add(1)
        );
        let report =
            store.rollback_to_sequence(target_sequence, &rollback_patch_id, &author, &reason)?;
        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::RollbackStoreSequence,
                fault,
                Some(report.snapshot.patch_id.clone()),
                "injected fault during store rollback atomic swap phase",
            ));
        }
        let baseline = asset_snapshot_to_persist_baseline(&self.baseline_snapshot);
        let next_persist = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
            &baseline,
            &report.snapshot,
            &I18nPluralRuleDeltaApprovalOptions::allow_all(),
        )?;
        let next_asset = persist_baseline_to_asset_snapshot(&next_persist)?;
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        self.push_rollback(RollbackEntry {
            previous_snapshot: self.active_snapshot.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            rollback_plan: None,
            patch_id: Some(report.snapshot.patch_id.clone()),
        });
        self.active_snapshot = next_asset;
        self.active_store_snapshot = Some(report.snapshot.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        let tx_seq = self.next_tx_seq();
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapRolledBack,
            Some(report.snapshot.patch_id.clone()),
            format!("rolled back store to seq {target_sequence}"),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::RollbackStoreSequence,
            I18nPluralRuleTxStatus::RolledBack,
            prev_gen,
            self.runtime_generation,
            Some(&report.snapshot.patch_id),
            Some(report.new_sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackStoreSequence,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(report.snapshot.patch_id.clone()),
            store_sequence: Some(report.new_sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!("rolled back store to sequence {target_sequence}"),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackStoreSequence,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(report.snapshot.patch_id.clone()),
            store_sequence: Some(report.new_sequence),
            recovery_source: None,
            recovery_report: None,
            rollback_report: Some(report),
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "rolled back store to sequence".to_owned(),
        })
    }

    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_patch_id: &str,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        self.rollback_to_store_patch_id_with_fault(
            store,
            target_patch_id,
            author,
            reason,
            I18nPluralRuleHotSwapFault::None,
        )
    }

    pub fn rollback_to_store_patch_id_with_fault(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_patch_id: &str,
        author: impl Into<String>,
        reason: impl Into<String>,
        fault: I18nPluralRuleHotSwapFault,
    ) -> Result<I18nPluralRuleTxOutcome, I18nPluralRuleRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            return Err(I18nPluralRuleRuntimeBridgeError::StoreWriteRejectedDuringPie);
        }
        let author = author.into();
        let reason = reason.into();
        let rollback_patch_id = format!(
            "rb-id-{}-{}",
            target_patch_id,
            self.tx_sequence.saturating_add(1)
        );
        let report =
            store.rollback_to_patch_id(target_patch_id, &rollback_patch_id, &author, &reason)?;
        if matches!(fault, I18nPluralRuleHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.trigger_fault(
                I18nPluralRuleTxKind::RollbackStorePatchId,
                fault,
                Some(report.snapshot.patch_id.clone()),
                "injected fault during store patch_id rollback atomic swap phase",
            ));
        }
        let baseline = asset_snapshot_to_persist_baseline(&self.baseline_snapshot);
        let next_persist = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
            &baseline,
            &report.snapshot,
            &I18nPluralRuleDeltaApprovalOptions::allow_all(),
        )?;
        let next_asset = persist_baseline_to_asset_snapshot(&next_persist)?;
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        self.push_rollback(RollbackEntry {
            previous_snapshot: self.active_snapshot.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            rollback_plan: None,
            patch_id: Some(report.snapshot.patch_id.clone()),
        });
        self.active_snapshot = next_asset;
        self.active_store_snapshot = Some(report.snapshot.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        let tx_seq = self.next_tx_seq();
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapRolledBack,
            Some(report.snapshot.patch_id.clone()),
            format!("rolled back store to patch_id '{target_patch_id}'"),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            I18nPluralRuleTxKind::RollbackStorePatchId,
            I18nPluralRuleTxStatus::RolledBack,
            prev_gen,
            self.runtime_generation,
            Some(&report.snapshot.patch_id),
            Some(report.new_sequence),
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackStorePatchId,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(report.snapshot.patch_id.clone()),
            store_sequence: Some(report.new_sequence),
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: format!("rolled back store to patch_id '{target_patch_id}'"),
        };
        self.push_history(entry);
        Ok(I18nPluralRuleTxOutcome {
            tx_seq,
            kind: I18nPluralRuleTxKind::RollbackStorePatchId,
            status: I18nPluralRuleTxStatus::RolledBack,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id: Some(report.snapshot.patch_id.clone()),
            store_sequence: Some(report.new_sequence),
            recovery_source: None,
            recovery_report: None,
            rollback_report: Some(report),
            asset_outcome: None,
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3: tx_digest,
            message: "rolled back store to patch_id".to_owned(),
        })
    }

    pub fn enter_pie_session(&mut self) {
        if self.pie_snapshot.is_some() {
            return;
        }
        self.capture_pie_snapshot();
        self.stats.pie_entries = self.stats.pie_entries.saturating_add(1);
        let tx_seq = self.tx_sequence;
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::PieEntered,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            "entered PIE session".to_owned(),
        );
        self.recompute_state_digest();
    }

    pub fn exit_pie_session(&mut self) {
        if self.pie_snapshot.is_none() {
            return;
        }
        self.restore_pie_snapshot();
        self.stats.pie_exits = self.stats.pie_exits.saturating_add(1);
        let tx_seq = self.tx_sequence;
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::PieExited,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            "exited PIE session and restored editor state".to_owned(),
        );
        self.recompute_state_digest();
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> I18nPluralRuleRuntimeSnapshot {
        let locales = self
            .active_snapshot
            .plural_rules
            .values()
            .map(|rule| I18nPluralRuleActiveLocaleSummary {
                locale: rule.locale.clone(),
                branch_count: rule.branches.len(),
                protected: rule.protected,
                has_other_fallback: rule.has_other_fallback(),
            })
            .collect();
        let contracts = self
            .active_snapshot
            .placeholder_contracts
            .values()
            .map(|contract| I18nPluralRuleActiveContractSummary {
                message_key: contract.message_key.clone(),
                slot_count: contract.slots.len(),
                plural_required: contract.plural_required,
                protected: contract.protected,
            })
            .collect();
        let mut snapshot = I18nPluralRuleRuntimeSnapshot {
            schema_version: I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            pie_session_active: self.is_pie_session_active(),
            workspace_id: self.active_snapshot.workspace_id.clone(),
            active_revision: self.active_snapshot.revision,
            base_locale: self.active_snapshot.base_locale.clone(),
            active_snapshot_digest_hex: hash_to_hex(&self.active_snapshot.snapshot_digest_blake3),
            active_store_patch_id: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            active_store_sequence: self.active_store_snapshot.as_ref().map(|s| s.sequence),
            active_store_content_blake3_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            active_store_audit_hash_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.audit_hash.clone()),
            protected_key_prefixes: self.active_snapshot.protected_key_prefixes.clone(),
            policy: self.policy.clone(),
            stats: self.stats,
            locales,
            contracts,
            rollback_stack_depth: self.rollback_stack.len(),
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.snapshot_digest_blake3 = snapshot.compute_snapshot_digest_blake3();
        snapshot
    }

    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[must_use]
    pub const fn tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nPluralRuleRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_snapshot(&self) -> &I18nPluralRuleSnapshot {
        &self.active_snapshot
    }

    #[must_use]
    pub const fn baseline_snapshot(&self) -> &I18nPluralRuleSnapshot {
        &self.baseline_snapshot
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&I18nPluralRuleDeltaPatchSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub fn active_locale_rule_set(&self, locale: &str) -> Option<&LocalePluralRuleSet> {
        self.active_snapshot.plural_rules.get(locale)
    }

    #[must_use]
    pub fn active_locales(&self) -> Vec<String> {
        self.active_snapshot.plural_rules.keys().cloned().collect()
    }

    #[must_use]
    pub fn active_placeholder_contract(
        &self,
        message_key: &str,
    ) -> Option<&PlaceholderFormatContract> {
        self.active_snapshot.placeholder_contracts.get(message_key)
    }

    #[must_use]
    pub fn active_contract_keys(&self) -> Vec<String> {
        self.active_snapshot
            .placeholder_contracts
            .keys()
            .cloned()
            .collect()
    }

    #[must_use]
    pub const fn rollback_stack_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> &I18nPluralRuleRuntimeStats {
        &self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[I18nPluralRuleTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[I18nPluralRuleRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[I18nPluralRuleRuntimeDiagnostic] {
        &self.diagnostics
    }

    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    fn has_valid_approval_token(&self) -> bool {
        match (
            &self.policy.required_approval_token,
            &self.policy.approval_token,
        ) {
            (Some(required), Some(provided)) => required == provided,
            (Some(_), None) => false,
            (None, Some(provided)) => !provided.is_empty(),
            (None, None) => false,
        }
    }

    fn reject_from_preflight(
        &mut self,
        preflight: &I18nPluralRuleStorePreflightReport,
        kind: I18nPluralRuleTxKind,
    ) -> I18nPluralRuleRuntimeBridgeError {
        let (code, err) = match preflight.verdict {
            I18nPluralRuleGateVerdict::ApprovalRequired => (
                I18nPluralRuleDiagnosticCode::ApprovalRequired,
                I18nPluralRuleRuntimeBridgeError::ApprovalRequired {
                    patch_id: preflight.patch_id.clone(),
                    targets: preflight.protected_targets_hit.clone(),
                    reasons: preflight.reasons.clone(),
                },
            ),
            _ => (
                I18nPluralRuleDiagnosticCode::GateBlocked,
                I18nPluralRuleRuntimeBridgeError::GateBlocked {
                    verdict: preflight.verdict,
                    reasons: preflight.reasons.clone(),
                },
            ),
        };
        self.record_rejection(
            kind,
            Some(preflight.patch_id.clone()),
            Some(preflight.sequence),
            code,
            err.to_string(),
        );
        err
    }

    fn trigger_fault(
        &mut self,
        kind: I18nPluralRuleTxKind,
        fault: I18nPluralRuleHotSwapFault,
        patch_id: Option<String>,
        reason: &str,
    ) -> I18nPluralRuleRuntimeBridgeError {
        self.stats.fault_injections_triggered =
            self.stats.fault_injections_triggered.saturating_add(1);
        self.record_rejection(
            kind,
            patch_id,
            None,
            I18nPluralRuleDiagnosticCode::FaultInjected,
            format!("fault injected at {}: {reason}", fault.stage_name()),
        );
        I18nPluralRuleRuntimeBridgeError::FaultInjected {
            stage: fault.stage_name(),
            reason: reason.to_owned(),
        }
    }

    fn record_rejection(
        &mut self,
        kind: I18nPluralRuleTxKind,
        patch_id: Option<String>,
        store_sequence: Option<u64>,
        code: I18nPluralRuleDiagnosticCode,
        message: String,
    ) {
        let prev_gen = self.runtime_generation;
        let prev_digest_hex = self.state_digest_hex();
        let tx_seq = self.next_tx_seq();
        self.stats.rejected_transactions = self.stats.rejected_transactions.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            I18nPluralRuleDiagnosticSeverity::Error,
            code,
            patch_id.clone(),
            message.clone(),
        );
        self.record_event(
            tx_seq,
            I18nPluralRuleEventKind::HotSwapRejected,
            patch_id.clone(),
            message.clone(),
        );
        self.recompute_state_digest();
        let tx_digest = self.compute_tx_digest(
            tx_seq,
            kind,
            I18nPluralRuleTxStatus::Rejected,
            prev_gen,
            self.runtime_generation,
            patch_id.as_deref(),
            store_sequence,
            &prev_digest_hex,
        );
        let entry = I18nPluralRuleTxHistoryEntry {
            tx_seq,
            kind,
            status: I18nPluralRuleTxStatus::Rejected,
            previous_generation: prev_gen,
            new_generation: self.runtime_generation,
            patch_id,
            store_sequence,
            previous_digest_hex: prev_digest_hex,
            new_digest_hex: self.state_digest_hex(),
            tx_digest_blake3: tx_digest,
            summary: message,
        };
        self.push_history(entry);
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.tx_sequence
    }

    fn push_rollback(&mut self, entry: RollbackEntry) {
        self.rollback_stack.push(entry);
        let limit = self.policy.max_rollback_stack_len;
        if self.rollback_stack.len() > limit {
            let drain = self.rollback_stack.len() - limit;
            self.rollback_stack.drain(0..drain);
        }
    }

    fn push_history(&mut self, entry: I18nPluralRuleTxHistoryEntry) {
        self.history.push(entry);
        let limit = self.policy.max_history_len;
        if self.history.len() > limit {
            let drain = self.history.len() - limit;
            self.history.drain(0..drain);
        }
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: I18nPluralRuleEventKind,
        patch_id: Option<String>,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(I18nPluralRuleRuntimeEvent {
            event_seq: self.event_sequence,
            tx_seq,
            kind,
            patch_id,
            detail,
        });
        let limit = self.policy.max_events_len;
        if self.events.len() > limit {
            let drain = self.events.len() - limit;
            self.events.drain(0..drain);
        }
    }

    fn record_diagnostic(
        &mut self,
        tx_seq: u64,
        severity: I18nPluralRuleDiagnosticSeverity,
        code: I18nPluralRuleDiagnosticCode,
        subject: Option<String>,
        message: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(I18nPluralRuleRuntimeDiagnostic {
            diagnostic_seq: self.diagnostic_sequence,
            tx_seq,
            severity,
            code,
            subject,
            message,
        });
        let limit = self.policy.max_diagnostics_len;
        if self.diagnostics.len() > limit {
            let drain = self.diagnostics.len() - limit;
            self.diagnostics.drain(0..drain);
        }
    }

    fn trim_buffers(&mut self) {
        if self.history.len() > self.policy.max_history_len {
            let d = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..d);
        }
        if self.events.len() > self.policy.max_events_len {
            let d = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..d);
        }
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let d = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..d);
        }
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let d = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..d);
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn compute_tx_digest(
        &self,
        tx_seq: u64,
        kind: I18nPluralRuleTxKind,
        status: I18nPluralRuleTxStatus,
        prev_gen: u64,
        new_gen: u64,
        patch_id: Option<&str>,
        store_sequence: Option<u64>,
        prev_digest_hex: &str,
    ) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        hash_u64(&mut hasher, tx_seq);
        hash_str(&mut hasher, kind.as_str());
        hash_str(&mut hasher, status.as_str());
        hash_u64(&mut hasher, prev_gen);
        hash_u64(&mut hasher, new_gen);
        hash_opt_str(&mut hasher, patch_id);
        hash_opt_u64(&mut hasher, store_sequence);
        hash_str(&mut hasher, prev_digest_hex);
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.runtime_generation);
        hash_u64(&mut hasher, self.tx_sequence);
        hash_u64(&mut hasher, self.event_sequence);
        hash_u64(&mut hasher, self.diagnostic_sequence);
        hash_bool(&mut hasher, self.is_pie_session_active());
        self.policy.hash_into(&mut hasher);
        hasher.write_bytes(&self.active_snapshot.snapshot_digest_blake3);
        if let Some(store_snap) = self.active_store_snapshot.as_ref() {
            hash_bool(&mut hasher, true);
            hash_str(&mut hasher, &store_snap.patch_id);
            hash_u64(&mut hasher, store_snap.sequence);
            hash_str(&mut hasher, &store_snap.content_blake3_hex);
            hash_str(&mut hasher, &store_snap.audit_hash);
        } else {
            hash_bool(&mut hasher, false);
        }
        hash_stats(&mut hasher, self.stats);
        hash_usize(&mut hasher, self.history.len());
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.events.len());
        for ev in &self.events {
            hash_event(&mut hasher, ev);
        }
        hash_usize(&mut hasher, self.diagnostics.len());
        for diag in &self.diagnostics {
            hash_diagnostic(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for I18nPluralRuleDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nPluralRulePieSnapshot {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            policy: self.policy.clone(),
            active_snapshot: self.active_snapshot.clone(),
            active_store_snapshot: self.active_store_snapshot.clone(),
            rollback_stack: self.rollback_stack.clone(),
            stats: self.stats,
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.event_sequence = saved.event_sequence;
            self.diagnostic_sequence = saved.diagnostic_sequence;
            self.policy = saved.policy.clone();
            self.active_snapshot = saved.active_snapshot.clone();
            self.active_store_snapshot = saved.active_store_snapshot.clone();
            self.rollback_stack = saved.rollback_stack.clone();
            self.stats = saved.stats;
            self.history = saved.history.clone();
            self.events = saved.events.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.stats.pie_resets = self.stats.pie_resets.saturating_add(1);
            let tx_seq = self.tx_sequence;
            self.record_event(
                tx_seq,
                I18nPluralRuleEventKind::PieReset,
                self.active_store_snapshot
                    .as_ref()
                    .map(|s| s.patch_id.clone()),
                "reset PIE session state back to captured snapshot".to_owned(),
            );
            self.recompute_state_digest();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.event_sequence = saved.event_sequence;
            self.diagnostic_sequence = saved.diagnostic_sequence;
            self.policy = saved.policy;
            self.active_snapshot = saved.active_snapshot;
            self.active_store_snapshot = saved.active_store_snapshot;
            self.rollback_stack = saved.rollback_stack;
            self.stats = saved.stats;
            self.history = saved.history;
            self.events = saved.events;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }
}

fn asset_category_to_store(cat: PluralRuleCategory) -> StorePluralCategory {
    match cat {
        PluralRuleCategory::Zero => StorePluralCategory::Zero,
        PluralRuleCategory::One => StorePluralCategory::One,
        PluralRuleCategory::Two => StorePluralCategory::Two,
        PluralRuleCategory::Few => StorePluralCategory::Few,
        PluralRuleCategory::Many => StorePluralCategory::Many,
        PluralRuleCategory::Other => StorePluralCategory::Other,
    }
}

fn store_category_to_asset(cat: StorePluralCategory) -> PluralRuleCategory {
    match cat {
        StorePluralCategory::Zero => PluralRuleCategory::Zero,
        StorePluralCategory::One => PluralRuleCategory::One,
        StorePluralCategory::Two => PluralRuleCategory::Two,
        StorePluralCategory::Few => PluralRuleCategory::Few,
        StorePluralCategory::Many => PluralRuleCategory::Many,
        StorePluralCategory::Other => PluralRuleCategory::Other,
    }
}

fn asset_value_type_to_store(vt: PlaceholderValueType) -> StorePlaceholderValueType {
    match vt {
        PlaceholderValueType::String => StorePlaceholderValueType::String,
        PlaceholderValueType::Int => StorePlaceholderValueType::Int,
        PlaceholderValueType::Uint => StorePlaceholderValueType::Uint,
        PlaceholderValueType::FixedDecimal => StorePlaceholderValueType::FixedDecimal,
        PlaceholderValueType::Identifier => StorePlaceholderValueType::Identifier,
        PlaceholderValueType::LocaleTag => StorePlaceholderValueType::LocaleTag,
    }
}

fn store_value_type_to_asset(vt: StorePlaceholderValueType) -> PlaceholderValueType {
    match vt {
        StorePlaceholderValueType::String => PlaceholderValueType::String,
        StorePlaceholderValueType::Int => PlaceholderValueType::Int,
        StorePlaceholderValueType::Uint => PlaceholderValueType::Uint,
        StorePlaceholderValueType::FixedDecimal => PlaceholderValueType::FixedDecimal,
        StorePlaceholderValueType::Identifier => PlaceholderValueType::Identifier,
        StorePlaceholderValueType::LocaleTag => PlaceholderValueType::LocaleTag,
    }
}

fn asset_snapshot_to_persist_baseline(snapshot: &I18nPluralRuleSnapshot) -> StoreBaselineSnapshot {
    let plural_rules = snapshot
        .plural_rules
        .iter()
        .map(|(k, rule)| {
            let branches = rule
                .branches
                .iter()
                .map(|b| StorePluralRuleBranch {
                    category: asset_category_to_store(b.category),
                    clauses: b
                        .clauses
                        .iter()
                        .map(|c| StorePluralPredicateClause {
                            conditions: c
                                .conditions
                                .iter()
                                .map(|cond| StorePluralModuloCondition {
                                    divisor: cond.divisor,
                                    ranges: cond
                                        .ranges
                                        .iter()
                                        .map(|r| StorePluralIntRange {
                                            min: r.min,
                                            max: r.max,
                                        })
                                        .collect(),
                                    negated: cond.negated,
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect();
            (
                k.clone(),
                StoreLocalePluralRuleSet {
                    locale: rule.locale.clone(),
                    branches,
                    protected: rule.protected,
                    custom_overrides: BTreeMap::new(),
                    notes: rule.notes.clone(),
                },
            )
        })
        .collect();

    let placeholder_contracts = snapshot
        .placeholder_contracts
        .iter()
        .map(|(k, contract)| {
            let slots = contract
                .slots
                .iter()
                .map(|(sk, slot)| {
                    (
                        sk.clone(),
                        StorePlaceholderSlotSpec {
                            name: slot.name.clone(),
                            value_type: asset_value_type_to_store(slot.value_type),
                            required: slot.required,
                            plural_driver: slot.plural_driver,
                            format_hint: slot.format_hint.clone(),
                        },
                    )
                })
                .collect();
            (
                k.clone(),
                StorePlaceholderContract {
                    message_key: contract.message_key.clone(),
                    slots,
                    plural_required: contract.plural_required,
                    allow_extra_placeholders: contract.allow_extra_placeholders,
                    protected: contract.protected,
                    custom_overrides: BTreeMap::new(),
                    tags: contract.tags.clone(),
                },
            )
        })
        .collect();

    StoreBaselineSnapshot {
        workspace_id: snapshot.workspace_id.clone(),
        revision: snapshot.revision,
        base_locale: snapshot.base_locale.clone(),
        protected_key_prefixes: snapshot.protected_key_prefixes.clone(),
        plural_rules,
        placeholder_contracts,
        metadata: snapshot.metadata.clone(),
    }
}

fn persist_baseline_to_asset_snapshot(
    baseline: &StoreBaselineSnapshot,
) -> Result<I18nPluralRuleSnapshot, I18nPluralRuleRuntimeBridgeError> {
    let mut builder = I18nPluralRuleSnapshotBuilder::new(
        baseline.workspace_id.clone(),
        baseline.base_locale.clone(),
    )
    .revision(baseline.revision);
    for prefix in &baseline.protected_key_prefixes {
        builder = builder.with_protected_key_prefix(prefix.clone());
    }
    for rule in baseline.plural_rules.values() {
        let branches = rule
            .branches
            .iter()
            .map(|b| PluralRuleBranch {
                category: store_category_to_asset(b.category),
                clauses: b
                    .clauses
                    .iter()
                    .map(|c| PluralPredicateClause {
                        conditions: c
                            .conditions
                            .iter()
                            .map(|cond| PluralModuloCondition {
                                divisor: cond.divisor,
                                ranges: cond
                                    .ranges
                                    .iter()
                                    .map(|r| PluralIntRange {
                                        min: r.min,
                                        max: r.max,
                                    })
                                    .collect(),
                                negated: cond.negated,
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        builder = builder.with_plural_rule_set(LocalePluralRuleSet {
            locale: rule.locale.clone(),
            branches,
            protected: rule.protected,
            notes: rule.notes.clone(),
        });
    }
    for contract in baseline.placeholder_contracts.values() {
        let slots = contract
            .slots
            .iter()
            .map(|(sk, slot)| {
                (
                    sk.clone(),
                    PlaceholderSlotSpec {
                        name: slot.name.clone(),
                        value_type: store_value_type_to_asset(slot.value_type),
                        required: slot.required,
                        plural_driver: slot.plural_driver,
                        format_hint: slot.format_hint.clone(),
                    },
                )
            })
            .collect();
        builder = builder.with_placeholder_contract(PlaceholderFormatContract {
            message_key: contract.message_key.clone(),
            slots,
            plural_required: contract.plural_required,
            allow_extra_placeholders: contract.allow_extra_placeholders,
            protected: contract.protected,
            tags: contract.tags.clone(),
        });
    }
    for (k, v) in &baseline.metadata {
        builder = builder.with_metadata(k.clone(), v.clone());
    }
    Ok(builder.build()?)
}

fn check_serialized_input_size(raw: &str) -> Result<(), I18nPluralRuleRuntimeBridgeError> {
    if raw.len() > MAX_SERIALIZED_INPUT_BYTES {
        return Err(I18nPluralRuleRuntimeBridgeError::InputTooLarge {
            actual_bytes: raw.len(),
            max_bytes: MAX_SERIALIZED_INPUT_BYTES,
        });
    }
    Ok(())
}

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bytes(&[u8::from(v)]);
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(val) => {
            hash_bool(hasher, true);
            hash_str(hasher, val);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, v: Option<u64>) {
    match v {
        Some(val) => {
            hash_bool(hasher, true);
            hash_u64(hasher, val);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_str_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: I18nPluralRuleRuntimeStats) {
    hash_u64(hasher, stats.total_transactions);
    hash_u64(hasher, stats.committed_transactions);
    hash_u64(hasher, stats.noop_replays);
    hash_u64(hasher, stats.rejected_transactions);
    hash_u64(hasher, stats.rolled_back_transactions);
    hash_u64(hasher, stats.fault_injections_triggered);
    hash_u64(hasher, stats.store_recoveries);
    hash_u64(hasher, stats.store_fallbacks);
    hash_u64(hasher, stats.pie_entries);
    hash_u64(hasher, stats.pie_resets);
    hash_u64(hasher, stats.pie_exits);
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &I18nPluralRuleTxHistoryEntry) {
    hash_u64(hasher, entry.tx_seq);
    hash_str(hasher, entry.kind.as_str());
    hash_str(hasher, entry.status.as_str());
    hash_u64(hasher, entry.previous_generation);
    hash_u64(hasher, entry.new_generation);
    hash_opt_str(hasher, entry.patch_id.as_deref());
    hash_opt_u64(hasher, entry.store_sequence);
    hash_str(hasher, &entry.previous_digest_hex);
    hash_str(hasher, &entry.new_digest_hex);
    hasher.write_bytes(&entry.tx_digest_blake3);
    hash_str(hasher, &entry.summary);
}

fn hash_event(hasher: &mut Blake3Hasher, ev: &I18nPluralRuleRuntimeEvent) {
    hash_u64(hasher, ev.event_seq);
    hash_u64(hasher, ev.tx_seq);
    hash_str(hasher, ev.kind.as_str());
    hash_opt_str(hasher, ev.patch_id.as_deref());
    hash_str(hasher, &ev.detail);
}

fn hash_diagnostic(hasher: &mut Blake3Hasher, diag: &I18nPluralRuleRuntimeDiagnostic) {
    hash_u64(hasher, diag.diagnostic_seq);
    hash_u64(hasher, diag.tx_seq);
    hash_str(hasher, diag.severity.as_str());
    hash_str(hasher, diag.code.as_str());
    hash_opt_str(hasher, diag.subject.as_deref());
    hash_str(hasher, &diag.message);
}

fn write_quoted(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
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

fn write_snapshot_ron(out: &mut String, s: &I18nPluralRuleRuntimeSnapshot) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", s.schema_version);
    let _ = writeln!(out, "    runtime_generation: {},", s.runtime_generation);
    let _ = writeln!(out, "    tx_sequence: {},", s.tx_sequence);
    let _ = writeln!(out, "    pie_session_active: {},", s.pie_session_active);
    out.push_str("    workspace_id: ");
    write_quoted(out, &s.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "    active_revision: {},", s.active_revision);
    out.push_str("    base_locale: ");
    write_quoted(out, &s.base_locale);
    out.push_str(",\n");
    out.push_str("    active_snapshot_digest_hex: ");
    write_quoted(out, &s.active_snapshot_digest_hex);
    out.push_str(",\n");
    write_ron_opt_str(
        out,
        "active_store_patch_id",
        s.active_store_patch_id.as_deref(),
    );
    write_ron_opt_u64(out, "active_store_sequence", s.active_store_sequence);
    write_ron_opt_str(
        out,
        "active_store_content_blake3_hex",
        s.active_store_content_blake3_hex.as_deref(),
    );
    write_ron_opt_str(
        out,
        "active_store_audit_hash_hex",
        s.active_store_audit_hash_hex.as_deref(),
    );
    out.push_str("    protected_key_prefixes: [");
    for (i, p) in s.protected_key_prefixes.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write_quoted(out, p);
    }
    out.push_str("],\n");
    out.push_str("    policy: (\n");
    let p = &s.policy;
    out.push_str("        store_load_mode: ");
    write_quoted(out, p.store_load_mode.as_str());
    out.push_str(",\n");
    out.push_str("        audit_gate_policy: ");
    write_quoted(out, p.audit_gate_policy.as_str());
    out.push_str(",\n");
    let _ = writeln!(out, "        allow_noop_replay: {},", p.allow_noop_replay);
    let _ = writeln!(
        out,
        "        allow_base_locale_mutation: {},",
        p.allow_base_locale_mutation
    );
    let _ = writeln!(
        out,
        "        allow_protected_prefix_mutation: {},",
        p.allow_protected_prefix_mutation
    );
    let _ = writeln!(
        out,
        "        allow_protected_mutation: {},",
        p.allow_protected_mutation
    );
    write_ron_str_list(
        out,
        "        ",
        "approved_protected_locales",
        &p.approved_protected_locales,
    );
    write_ron_str_list(
        out,
        "        ",
        "approved_protected_keys",
        &p.approved_protected_keys,
    );
    write_ron_str_list(
        out,
        "        ",
        "protected_key_prefixes",
        &p.protected_key_prefixes,
    );
    write_ron_opt_str_indented(
        out,
        "        ",
        "approval_token",
        p.approval_token.as_deref(),
    );
    write_ron_opt_str_indented(
        out,
        "        ",
        "required_approval_token",
        p.required_approval_token.as_deref(),
    );
    let _ = writeln!(
        out,
        "        strict_revision_step: {},",
        p.strict_revision_step
    );
    let _ = writeln!(
        out,
        "        disallow_downgrade_required_slots: {},",
        p.disallow_downgrade_required_slots
    );
    let _ = writeln!(
        out,
        "        allow_revision_regression: {},",
        p.allow_revision_regression
    );
    let _ = writeln!(
        out,
        "        reject_store_writes_during_pie: {},",
        p.reject_store_writes_during_pie
    );
    let _ = writeln!(
        out,
        "        require_store_base_match: {},",
        p.require_store_base_match
    );
    let _ = writeln!(out, "        max_history_len: {},", p.max_history_len);
    let _ = writeln!(
        out,
        "        max_diagnostics_len: {},",
        p.max_diagnostics_len
    );
    let _ = writeln!(out, "        max_events_len: {},", p.max_events_len);
    let _ = writeln!(
        out,
        "        max_rollback_stack_len: {},",
        p.max_rollback_stack_len
    );
    out.push_str("    ),\n");
    out.push_str("    stats: (\n");
    let st = s.stats;
    let _ = writeln!(
        out,
        "        total_transactions: {},",
        st.total_transactions
    );
    let _ = writeln!(
        out,
        "        committed_transactions: {},",
        st.committed_transactions
    );
    let _ = writeln!(out, "        noop_replays: {},", st.noop_replays);
    let _ = writeln!(
        out,
        "        rejected_transactions: {},",
        st.rejected_transactions
    );
    let _ = writeln!(
        out,
        "        rolled_back_transactions: {},",
        st.rolled_back_transactions
    );
    let _ = writeln!(
        out,
        "        fault_injections_triggered: {},",
        st.fault_injections_triggered
    );
    let _ = writeln!(out, "        store_recoveries: {},", st.store_recoveries);
    let _ = writeln!(out, "        store_fallbacks: {},", st.store_fallbacks);
    let _ = writeln!(out, "        pie_entries: {},", st.pie_entries);
    let _ = writeln!(out, "        pie_resets: {},", st.pie_resets);
    let _ = writeln!(out, "        pie_exits: {},", st.pie_exits);
    out.push_str("    ),\n");
    out.push_str("    locales: [\n");
    for loc in &s.locales {
        out.push_str("        (locale: ");
        write_quoted(out, &loc.locale);
        let _ = writeln!(
            out,
            ", branch_count: {}, protected: {}, has_other_fallback: {}),",
            loc.branch_count, loc.protected, loc.has_other_fallback
        );
    }
    out.push_str("    ],\n");
    out.push_str("    contracts: [\n");
    for c in &s.contracts {
        out.push_str("        (message_key: ");
        write_quoted(out, &c.message_key);
        let _ = writeln!(
            out,
            ", slot_count: {}, plural_required: {}, protected: {}),",
            c.slot_count, c.plural_required, c.protected
        );
    }
    out.push_str("    ],\n");
    let _ = writeln!(out, "    rollback_stack_depth: {},", s.rollback_stack_depth);
    out.push_str("    history: [\n");
    for h in &s.history {
        out.push_str("        (tx_seq: ");
        let _ = write!(out, "{}, kind: ", h.tx_seq);
        write_quoted(out, h.kind.as_str());
        out.push_str(", status: ");
        write_quoted(out, h.status.as_str());
        let _ = write!(
            out,
            ", previous_generation: {}, new_generation: {}, patch_id: ",
            h.previous_generation, h.new_generation
        );
        match h.patch_id.as_deref() {
            Some(v) => {
                out.push_str("Some(");
                write_quoted(out, v);
                out.push(')');
            }
            None => out.push_str("None"),
        }
        out.push_str(", store_sequence: ");
        match h.store_sequence {
            Some(v) => {
                let _ = write!(out, "Some({v})");
            }
            None => out.push_str("None"),
        }
        out.push_str(", previous_digest_hex: ");
        write_quoted(out, &h.previous_digest_hex);
        out.push_str(", new_digest_hex: ");
        write_quoted(out, &h.new_digest_hex);
        out.push_str(", tx_digest_hex: ");
        write_quoted(out, &h.tx_digest_hex());
        out.push_str(", summary: ");
        write_quoted(out, &h.summary);
        out.push_str("),\n");
    }
    out.push_str("    ],\n");
    out.push_str("    events: [\n");
    for ev in &s.events {
        let _ = write!(
            out,
            "        (event_seq: {}, tx_seq: {}, kind: ",
            ev.event_seq, ev.tx_seq
        );
        write_quoted(out, ev.kind.as_str());
        out.push_str(", patch_id: ");
        match ev.patch_id.as_deref() {
            Some(v) => {
                out.push_str("Some(");
                write_quoted(out, v);
                out.push(')');
            }
            None => out.push_str("None"),
        }
        out.push_str(", detail: ");
        write_quoted(out, &ev.detail);
        out.push_str("),\n");
    }
    out.push_str("    ],\n");
    out.push_str("    diagnostics: [\n");
    for d in &s.diagnostics {
        let _ = write!(
            out,
            "        (diagnostic_seq: {}, tx_seq: {}, severity: ",
            d.diagnostic_seq, d.tx_seq
        );
        write_quoted(out, d.severity.as_str());
        out.push_str(", code: ");
        write_quoted(out, d.code.as_str());
        out.push_str(", subject: ");
        match d.subject.as_deref() {
            Some(v) => {
                out.push_str("Some(");
                write_quoted(out, v);
                out.push(')');
            }
            None => out.push_str("None"),
        }
        out.push_str(", message: ");
        write_quoted(out, &d.message);
        out.push_str("),\n");
    }
    out.push_str("    ],\n");
    out.push_str("    state_digest_hex: ");
    write_quoted(out, &s.state_digest_hex());
    out.push_str(",\n");
    out.push_str("    snapshot_digest_hex: ");
    write_quoted(out, &s.snapshot_digest_hex());
    out.push_str(",\n");
    out.push_str(")\n");
}

fn write_ron_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    write_ron_opt_str_indented(out, "    ", key, val);
}

fn write_ron_opt_str_indented(out: &mut String, indent: &str, key: &str, val: Option<&str>) {
    out.push_str(indent);
    out.push_str(key);
    out.push_str(": ");
    match val {
        Some(v) => {
            out.push_str("Some(");
            write_quoted(out, v);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
}

fn write_ron_opt_u64(out: &mut String, key: &str, val: Option<u64>) {
    out.push_str("    ");
    out.push_str(key);
    out.push_str(": ");
    match val {
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
}

fn write_ron_str_list(out: &mut String, indent: &str, key: &str, set: &BTreeSet<String>) {
    out.push_str(indent);
    out.push_str(key);
    out.push_str(": [");
    for (i, item) in set.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write_quoted(out, item);
    }
    out.push_str("],\n");
}

fn write_snapshot_json(out: &mut String, s: &I18nPluralRuleRuntimeSnapshot, pretty: bool) {
    let nl = if pretty { "\n" } else { "" };
    let i1 = if pretty { "  " } else { "" };
    let i2 = if pretty { "    " } else { "" };
    let sp = if pretty { " " } else { "" };
    out.push('{');
    out.push_str(nl);
    let _ = write!(out, "{i1}\"schema_version\":{sp}{},{nl}", s.schema_version);
    let _ = write!(
        out,
        "{i1}\"runtime_generation\":{sp}{},{nl}",
        s.runtime_generation
    );
    let _ = write!(out, "{i1}\"tx_sequence\":{sp}{},{nl}", s.tx_sequence);
    let _ = write!(
        out,
        "{i1}\"pie_session_active\":{sp}{},{nl}",
        s.pie_session_active
    );
    let _ = write!(out, "{i1}\"workspace_id\":{sp}");
    write_quoted(out, &s.workspace_id);
    let _ = write!(out, ",{nl}");
    let _ = write!(
        out,
        "{i1}\"active_revision\":{sp}{},{nl}",
        s.active_revision
    );
    let _ = write!(out, "{i1}\"base_locale\":{sp}");
    write_quoted(out, &s.base_locale);
    let _ = write!(out, ",{nl}");
    let _ = write!(out, "{i1}\"active_snapshot_digest_hex\":{sp}");
    write_quoted(out, &s.active_snapshot_digest_hex);
    let _ = write!(out, ",{nl}");
    write_json_opt_str(
        out,
        i1,
        sp,
        nl,
        "active_store_patch_id",
        s.active_store_patch_id.as_deref(),
    );
    write_json_opt_u64(
        out,
        i1,
        sp,
        nl,
        "active_store_sequence",
        s.active_store_sequence,
    );
    write_json_opt_str(
        out,
        i1,
        sp,
        nl,
        "active_store_content_blake3_hex",
        s.active_store_content_blake3_hex.as_deref(),
    );
    write_json_opt_str(
        out,
        i1,
        sp,
        nl,
        "active_store_audit_hash_hex",
        s.active_store_audit_hash_hex.as_deref(),
    );
    write_json_str_set(
        out,
        i1,
        sp,
        nl,
        "protected_key_prefixes",
        &s.protected_key_prefixes,
    );
    let _ = write!(out, "{i1}\"policy\":{sp}{{{nl}");
    let p = &s.policy;
    let _ = write!(out, "{i2}\"store_load_mode\":{sp}");
    write_quoted(out, p.store_load_mode.as_str());
    let _ = write!(out, ",{nl}");
    let _ = write!(out, "{i2}\"audit_gate_policy\":{sp}");
    write_quoted(out, p.audit_gate_policy.as_str());
    let _ = write!(out, ",{nl}");
    let _ = write!(
        out,
        "{i2}\"allow_noop_replay\":{sp}{},{nl}",
        p.allow_noop_replay
    );
    let _ = write!(
        out,
        "{i2}\"allow_base_locale_mutation\":{sp}{},{nl}",
        p.allow_base_locale_mutation
    );
    let _ = write!(
        out,
        "{i2}\"allow_protected_prefix_mutation\":{sp}{},{nl}",
        p.allow_protected_prefix_mutation
    );
    let _ = write!(
        out,
        "{i2}\"allow_protected_mutation\":{sp}{},{nl}",
        p.allow_protected_mutation
    );
    write_json_str_set(
        out,
        i2,
        sp,
        nl,
        "approved_protected_locales",
        &p.approved_protected_locales,
    );
    write_json_str_set(
        out,
        i2,
        sp,
        nl,
        "approved_protected_keys",
        &p.approved_protected_keys,
    );
    write_json_str_set(
        out,
        i2,
        sp,
        nl,
        "protected_key_prefixes",
        &p.protected_key_prefixes,
    );
    write_json_opt_str(
        out,
        i2,
        sp,
        nl,
        "approval_token",
        p.approval_token.as_deref(),
    );
    write_json_opt_str(
        out,
        i2,
        sp,
        nl,
        "required_approval_token",
        p.required_approval_token.as_deref(),
    );
    let _ = write!(
        out,
        "{i2}\"strict_revision_step\":{sp}{},{nl}",
        p.strict_revision_step
    );
    let _ = write!(
        out,
        "{i2}\"disallow_downgrade_required_slots\":{sp}{},{nl}",
        p.disallow_downgrade_required_slots
    );
    let _ = write!(
        out,
        "{i2}\"allow_revision_regression\":{sp}{},{nl}",
        p.allow_revision_regression
    );
    let _ = write!(
        out,
        "{i2}\"reject_store_writes_during_pie\":{sp}{},{nl}",
        p.reject_store_writes_during_pie
    );
    let _ = write!(
        out,
        "{i2}\"require_store_base_match\":{sp}{},{nl}",
        p.require_store_base_match
    );
    let _ = write!(
        out,
        "{i2}\"max_history_len\":{sp}{},{nl}",
        p.max_history_len
    );
    let _ = write!(
        out,
        "{i2}\"max_diagnostics_len\":{sp}{},{nl}",
        p.max_diagnostics_len
    );
    let _ = write!(out, "{i2}\"max_events_len\":{sp}{},{nl}", p.max_events_len);
    let _ = write!(
        out,
        "{i2}\"max_rollback_stack_len\":{sp}{}{nl}",
        p.max_rollback_stack_len
    );
    let _ = write!(out, "{i1}}},{nl}");
    let st = s.stats;
    let _ = write!(out, "{i1}\"stats\":{sp}{{{nl}");
    let _ = write!(
        out,
        "{i2}\"total_transactions\":{sp}{},{nl}",
        st.total_transactions
    );
    let _ = write!(
        out,
        "{i2}\"committed_transactions\":{sp}{},{nl}",
        st.committed_transactions
    );
    let _ = write!(out, "{i2}\"noop_replays\":{sp}{},{nl}", st.noop_replays);
    let _ = write!(
        out,
        "{i2}\"rejected_transactions\":{sp}{},{nl}",
        st.rejected_transactions
    );
    let _ = write!(
        out,
        "{i2}\"rolled_back_transactions\":{sp}{},{nl}",
        st.rolled_back_transactions
    );
    let _ = write!(
        out,
        "{i2}\"fault_injections_triggered\":{sp}{},{nl}",
        st.fault_injections_triggered
    );
    let _ = write!(
        out,
        "{i2}\"store_recoveries\":{sp}{},{nl}",
        st.store_recoveries
    );
    let _ = write!(
        out,
        "{i2}\"store_fallbacks\":{sp}{},{nl}",
        st.store_fallbacks
    );
    let _ = write!(out, "{i2}\"pie_entries\":{sp}{},{nl}", st.pie_entries);
    let _ = write!(out, "{i2}\"pie_resets\":{sp}{},{nl}", st.pie_resets);
    let _ = write!(out, "{i2}\"pie_exits\":{sp}{}{nl}", st.pie_exits);
    let _ = write!(out, "{i1}}},{nl}");
    let _ = write!(out, "{i1}\"locales\":{sp}[");
    for (idx, loc) in s.locales.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"locale\":{sp}");
        write_quoted(out, &loc.locale);
        let _ = write!(
            out,
            ",\"branch_count\":{sp}{},\"protected\":{sp}{},\"has_other_fallback\":{sp}{}}}",
            loc.branch_count, loc.protected, loc.has_other_fallback
        );
    }
    let _ = write!(out, "],{nl}");
    let _ = write!(out, "{i1}\"contracts\":{sp}[");
    for (idx, c) in s.contracts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"message_key\":{sp}");
        write_quoted(out, &c.message_key);
        let _ = write!(
            out,
            ",\"slot_count\":{sp}{},\"plural_required\":{sp}{},\"protected\":{sp}{}}}",
            c.slot_count, c.plural_required, c.protected
        );
    }
    let _ = write!(out, "],{nl}");
    let _ = write!(
        out,
        "{i1}\"rollback_stack_depth\":{sp}{},{nl}",
        s.rollback_stack_depth
    );
    let _ = write!(out, "{i1}\"history\":{sp}[");
    for (idx, h) in s.history.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"tx_seq\":{sp}{},\"kind\":{sp}", h.tx_seq);
        write_quoted(out, h.kind.as_str());
        let _ = write!(out, ",\"status\":{sp}");
        write_quoted(out, h.status.as_str());
        let _ = write!(
            out,
            ",\"previous_generation\":{sp}{},\"new_generation\":{sp}{},\"patch_id\":{sp}",
            h.previous_generation, h.new_generation
        );
        write_json_opt_str_val(out, h.patch_id.as_deref());
        let _ = write!(out, ",\"store_sequence\":{sp}");
        match h.store_sequence {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(out, ",\"previous_digest_hex\":{sp}");
        write_quoted(out, &h.previous_digest_hex);
        let _ = write!(out, ",\"new_digest_hex\":{sp}");
        write_quoted(out, &h.new_digest_hex);
        let _ = write!(out, ",\"tx_digest_hex\":{sp}");
        write_quoted(out, &h.tx_digest_hex());
        let _ = write!(out, ",\"summary\":{sp}");
        write_quoted(out, &h.summary);
        out.push('}');
    }
    let _ = write!(out, "],{nl}");
    let _ = write!(out, "{i1}\"events\":{sp}[");
    for (idx, ev) in s.events.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"event_seq\":{sp}{},\"tx_seq\":{sp}{},\"kind\":{sp}",
            ev.event_seq, ev.tx_seq
        );
        write_quoted(out, ev.kind.as_str());
        let _ = write!(out, ",\"patch_id\":{sp}");
        write_json_opt_str_val(out, ev.patch_id.as_deref());
        let _ = write!(out, ",\"detail\":{sp}");
        write_quoted(out, &ev.detail);
        out.push('}');
    }
    let _ = write!(out, "],{nl}");
    let _ = write!(out, "{i1}\"diagnostics\":{sp}[");
    for (idx, d) in s.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"diagnostic_seq\":{sp}{},\"tx_seq\":{sp}{},\"severity\":{sp}",
            d.diagnostic_seq, d.tx_seq
        );
        write_quoted(out, d.severity.as_str());
        let _ = write!(out, ",\"code\":{sp}");
        write_quoted(out, d.code.as_str());
        let _ = write!(out, ",\"subject\":{sp}");
        write_json_opt_str_val(out, d.subject.as_deref());
        let _ = write!(out, ",\"message\":{sp}");
        write_quoted(out, &d.message);
        out.push('}');
    }
    let _ = write!(out, "],{nl}");
    let _ = write!(out, "{i1}\"state_digest_hex\":{sp}");
    write_quoted(out, &s.state_digest_hex());
    let _ = write!(out, ",{nl}");
    let _ = write!(out, "{i1}\"snapshot_digest_hex\":{sp}");
    write_quoted(out, &s.snapshot_digest_hex());
    out.push_str(nl);
    out.push('}');
    if pretty {
        out.push('\n');
    }
}

fn write_json_opt_str(
    out: &mut String,
    indent: &str,
    sp: &str,
    nl: &str,
    key: &str,
    val: Option<&str>,
) {
    let _ = write!(out, "{indent}\"{key}\":{sp}");
    write_json_opt_str_val(out, val);
    let _ = write!(out, ",{nl}");
}

fn write_json_opt_str_val(out: &mut String, val: Option<&str>) {
    match val {
        Some(v) => write_quoted(out, v),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u64(
    out: &mut String,
    indent: &str,
    sp: &str,
    nl: &str,
    key: &str,
    val: Option<u64>,
) {
    let _ = write!(out, "{indent}\"{key}\":{sp}");
    match val {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
    let _ = write!(out, ",{nl}");
}

fn write_json_str_set(
    out: &mut String,
    indent: &str,
    sp: &str,
    nl: &str,
    key: &str,
    set: &BTreeSet<String>,
) {
    let _ = write!(out, "{indent}\"{key}\":{sp}[");
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_quoted(out, item);
    }
    let _ = write!(out, "],{nl}");
}

#[derive(Debug, Clone)]
enum Val {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    List(Vec<Val>),
    Map(BTreeMap<String, Val>),
}

impl Val {
    fn as_bool(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<bool, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Bool(v) => Ok(*v),
            _ => Err(deser_err(fmt, format!("expected bool for '{field}'"))),
        }
    }

    fn as_u64(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<u64, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Num(v) => Ok(*v),
            _ => Err(deser_err(fmt, format!("expected u64 for '{field}'"))),
        }
    }

    fn as_u32(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<u32, I18nPluralRuleRuntimeBridgeError> {
        u32::try_from(self.as_u64(field, fmt)?)
            .map_err(|_| deser_err(fmt, format!("u32 overflow for '{field}'")))
    }

    fn as_usize(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<usize, I18nPluralRuleRuntimeBridgeError> {
        usize::try_from(self.as_u64(field, fmt)?)
            .map_err(|_| deser_err(fmt, format!("usize overflow for '{field}'")))
    }

    fn as_str(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<&str, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(deser_err(fmt, format!("expected string for '{field}'"))),
        }
    }

    fn as_opt_str(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<Option<String>, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::Str(s) => Ok(Some(s.clone())),
            _ => Err(deser_err(
                fmt,
                format!("expected optional string for '{field}'"),
            )),
        }
    }

    fn as_opt_u64(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<Option<u64>, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::Num(v) => Ok(Some(*v)),
            _ => Err(deser_err(
                fmt,
                format!("expected optional u64 for '{field}'"),
            )),
        }
    }

    fn as_list(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<&[Val], I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::List(items) => Ok(items.as_slice()),
            _ => Err(deser_err(fmt, format!("expected list for '{field}'"))),
        }
    }

    fn as_map(
        &self,
        field: &str,
        fmt: &'static str,
    ) -> Result<&BTreeMap<String, Val>, I18nPluralRuleRuntimeBridgeError> {
        match self {
            Self::Map(m) => Ok(m),
            _ => Err(deser_err(fmt, format!("expected map/struct for '{field}'"))),
        }
    }
}

fn deser_err(format: &'static str, reason: String) -> I18nPluralRuleRuntimeBridgeError {
    I18nPluralRuleRuntimeBridgeError::DeserializeError { format, reason }
}

fn req<'a>(
    map: &'a BTreeMap<String, Val>,
    key: &str,
    fmt: &'static str,
) -> Result<&'a Val, I18nPluralRuleRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| deser_err(fmt, format!("missing required field '{key}'")))
}

fn parse_hash32(
    hex: &str,
    field: &str,
    fmt: &'static str,
) -> Result<[u8; 32], I18nPluralRuleRuntimeBridgeError> {
    hex_to_hash(hex)
        .ok_or_else(|| deser_err(fmt, format!("invalid 64-char hex digest for '{field}'")))
}

fn parse_str_set(
    val: &Val,
    field: &str,
    fmt: &'static str,
) -> Result<BTreeSet<String>, I18nPluralRuleRuntimeBridgeError> {
    let mut set = BTreeSet::new();
    for item in val.as_list(field, fmt)? {
        set.insert(item.as_str(field, fmt)?.to_owned());
    }
    Ok(set)
}

fn val_to_snapshot(
    root: &Val,
    fmt: &'static str,
) -> Result<I18nPluralRuleRuntimeSnapshot, I18nPluralRuleRuntimeBridgeError> {
    let m = root.as_map("root", fmt)?;
    let pm = req(m, "policy", fmt)?.as_map("policy", fmt)?;
    let load_mode_str = req(pm, "store_load_mode", fmt)?.as_str("store_load_mode", fmt)?;
    let audit_gate_str = req(pm, "audit_gate_policy", fmt)?.as_str("audit_gate_policy", fmt)?;
    let policy = I18nPluralRuleRuntimePolicy {
        store_load_mode: I18nPluralRuleStoreLoadMode::parse_str(load_mode_str)
            .ok_or_else(|| deser_err(fmt, format!("unknown store_load_mode '{load_mode_str}'")))?,
        audit_gate_policy: I18nPluralRuleAuditGatePolicy::parse_str(audit_gate_str).ok_or_else(
            || deser_err(fmt, format!("unknown audit_gate_policy '{audit_gate_str}'")),
        )?,
        allow_noop_replay: req(pm, "allow_noop_replay", fmt)?.as_bool("allow_noop_replay", fmt)?,
        allow_base_locale_mutation: req(pm, "allow_base_locale_mutation", fmt)?
            .as_bool("allow_base_locale_mutation", fmt)?,
        allow_protected_prefix_mutation: req(pm, "allow_protected_prefix_mutation", fmt)?
            .as_bool("allow_protected_prefix_mutation", fmt)?,
        allow_protected_mutation: req(pm, "allow_protected_mutation", fmt)?
            .as_bool("allow_protected_mutation", fmt)?,
        approved_protected_locales: parse_str_set(
            req(pm, "approved_protected_locales", fmt)?,
            "approved_protected_locales",
            fmt,
        )?,
        approved_protected_keys: parse_str_set(
            req(pm, "approved_protected_keys", fmt)?,
            "approved_protected_keys",
            fmt,
        )?,
        protected_key_prefixes: parse_str_set(
            req(pm, "protected_key_prefixes", fmt)?,
            "protected_key_prefixes",
            fmt,
        )?,
        approval_token: req(pm, "approval_token", fmt)?.as_opt_str("approval_token", fmt)?,
        required_approval_token: req(pm, "required_approval_token", fmt)?
            .as_opt_str("required_approval_token", fmt)?,
        strict_revision_step: req(pm, "strict_revision_step", fmt)?
            .as_bool("strict_revision_step", fmt)?,
        disallow_downgrade_required_slots: req(pm, "disallow_downgrade_required_slots", fmt)?
            .as_bool("disallow_downgrade_required_slots", fmt)?,
        allow_revision_regression: req(pm, "allow_revision_regression", fmt)?
            .as_bool("allow_revision_regression", fmt)?,
        reject_store_writes_during_pie: req(pm, "reject_store_writes_during_pie", fmt)?
            .as_bool("reject_store_writes_during_pie", fmt)?,
        require_store_base_match: req(pm, "require_store_base_match", fmt)?
            .as_bool("require_store_base_match", fmt)?,
        max_history_len: req(pm, "max_history_len", fmt)?.as_usize("max_history_len", fmt)?,
        max_diagnostics_len: req(pm, "max_diagnostics_len", fmt)?
            .as_usize("max_diagnostics_len", fmt)?,
        max_events_len: req(pm, "max_events_len", fmt)?.as_usize("max_events_len", fmt)?,
        max_rollback_stack_len: req(pm, "max_rollback_stack_len", fmt)?
            .as_usize("max_rollback_stack_len", fmt)?,
    };

    let stm = req(m, "stats", fmt)?.as_map("stats", fmt)?;
    let stats = I18nPluralRuleRuntimeStats {
        total_transactions: req(stm, "total_transactions", fmt)?
            .as_u64("total_transactions", fmt)?,
        committed_transactions: req(stm, "committed_transactions", fmt)?
            .as_u64("committed_transactions", fmt)?,
        noop_replays: req(stm, "noop_replays", fmt)?.as_u64("noop_replays", fmt)?,
        rejected_transactions: req(stm, "rejected_transactions", fmt)?
            .as_u64("rejected_transactions", fmt)?,
        rolled_back_transactions: req(stm, "rolled_back_transactions", fmt)?
            .as_u64("rolled_back_transactions", fmt)?,
        fault_injections_triggered: req(stm, "fault_injections_triggered", fmt)?
            .as_u64("fault_injections_triggered", fmt)?,
        store_recoveries: req(stm, "store_recoveries", fmt)?.as_u64("store_recoveries", fmt)?,
        store_fallbacks: req(stm, "store_fallbacks", fmt)?.as_u64("store_fallbacks", fmt)?,
        pie_entries: req(stm, "pie_entries", fmt)?.as_u64("pie_entries", fmt)?,
        pie_resets: req(stm, "pie_resets", fmt)?.as_u64("pie_resets", fmt)?,
        pie_exits: req(stm, "pie_exits", fmt)?.as_u64("pie_exits", fmt)?,
    };

    let mut locales = Vec::new();
    for item in req(m, "locales", fmt)?.as_list("locales", fmt)? {
        let lm = item.as_map("locale_entry", fmt)?;
        locales.push(I18nPluralRuleActiveLocaleSummary {
            locale: req(lm, "locale", fmt)?.as_str("locale", fmt)?.to_owned(),
            branch_count: req(lm, "branch_count", fmt)?.as_usize("branch_count", fmt)?,
            protected: req(lm, "protected", fmt)?.as_bool("protected", fmt)?,
            has_other_fallback: req(lm, "has_other_fallback", fmt)?
                .as_bool("has_other_fallback", fmt)?,
        });
    }

    let mut contracts = Vec::new();
    for item in req(m, "contracts", fmt)?.as_list("contracts", fmt)? {
        let cm = item.as_map("contract_entry", fmt)?;
        contracts.push(I18nPluralRuleActiveContractSummary {
            message_key: req(cm, "message_key", fmt)?
                .as_str("message_key", fmt)?
                .to_owned(),
            slot_count: req(cm, "slot_count", fmt)?.as_usize("slot_count", fmt)?,
            plural_required: req(cm, "plural_required", fmt)?.as_bool("plural_required", fmt)?,
            protected: req(cm, "protected", fmt)?.as_bool("protected", fmt)?,
        });
    }

    let mut history = Vec::new();
    for item in req(m, "history", fmt)?.as_list("history", fmt)? {
        let hm = item.as_map("history_entry", fmt)?;
        let kind_s = req(hm, "kind", fmt)?.as_str("kind", fmt)?;
        let status_s = req(hm, "status", fmt)?.as_str("status", fmt)?;
        history.push(I18nPluralRuleTxHistoryEntry {
            tx_seq: req(hm, "tx_seq", fmt)?.as_u64("tx_seq", fmt)?,
            kind: I18nPluralRuleTxKind::parse_str(kind_s)
                .ok_or_else(|| deser_err(fmt, format!("unknown tx kind '{kind_s}'")))?,
            status: I18nPluralRuleTxStatus::parse_str(status_s)
                .ok_or_else(|| deser_err(fmt, format!("unknown tx status '{status_s}'")))?,
            previous_generation: req(hm, "previous_generation", fmt)?
                .as_u64("previous_generation", fmt)?,
            new_generation: req(hm, "new_generation", fmt)?.as_u64("new_generation", fmt)?,
            patch_id: req(hm, "patch_id", fmt)?.as_opt_str("patch_id", fmt)?,
            store_sequence: req(hm, "store_sequence", fmt)?.as_opt_u64("store_sequence", fmt)?,
            previous_digest_hex: req(hm, "previous_digest_hex", fmt)?
                .as_str("previous_digest_hex", fmt)?
                .to_owned(),
            new_digest_hex: req(hm, "new_digest_hex", fmt)?
                .as_str("new_digest_hex", fmt)?
                .to_owned(),
            tx_digest_blake3: parse_hash32(
                req(hm, "tx_digest_hex", fmt)?.as_str("tx_digest_hex", fmt)?,
                "tx_digest_hex",
                fmt,
            )?,
            summary: req(hm, "summary", fmt)?.as_str("summary", fmt)?.to_owned(),
        });
    }

    let mut events = Vec::new();
    for item in req(m, "events", fmt)?.as_list("events", fmt)? {
        let em = item.as_map("event_entry", fmt)?;
        let kind_s = req(em, "kind", fmt)?.as_str("kind", fmt)?;
        events.push(I18nPluralRuleRuntimeEvent {
            event_seq: req(em, "event_seq", fmt)?.as_u64("event_seq", fmt)?,
            tx_seq: req(em, "tx_seq", fmt)?.as_u64("tx_seq", fmt)?,
            kind: I18nPluralRuleEventKind::parse_str(kind_s)
                .ok_or_else(|| deser_err(fmt, format!("unknown event kind '{kind_s}'")))?,
            patch_id: req(em, "patch_id", fmt)?.as_opt_str("patch_id", fmt)?,
            detail: req(em, "detail", fmt)?.as_str("detail", fmt)?.to_owned(),
        });
    }

    let mut diagnostics = Vec::new();
    for item in req(m, "diagnostics", fmt)?.as_list("diagnostics", fmt)? {
        let dm = item.as_map("diagnostic_entry", fmt)?;
        let sev_s = req(dm, "severity", fmt)?.as_str("severity", fmt)?;
        let code_s = req(dm, "code", fmt)?.as_str("code", fmt)?;
        diagnostics.push(I18nPluralRuleRuntimeDiagnostic {
            diagnostic_seq: req(dm, "diagnostic_seq", fmt)?.as_u64("diagnostic_seq", fmt)?,
            tx_seq: req(dm, "tx_seq", fmt)?.as_u64("tx_seq", fmt)?,
            severity: I18nPluralRuleDiagnosticSeverity::parse_str(sev_s)
                .ok_or_else(|| deser_err(fmt, format!("unknown severity '{sev_s}'")))?,
            code: I18nPluralRuleDiagnosticCode::parse_str(code_s)
                .ok_or_else(|| deser_err(fmt, format!("unknown diagnostic code '{code_s}'")))?,
            subject: req(dm, "subject", fmt)?.as_opt_str("subject", fmt)?,
            message: req(dm, "message", fmt)?.as_str("message", fmt)?.to_owned(),
        });
    }

    Ok(I18nPluralRuleRuntimeSnapshot {
        schema_version: req(m, "schema_version", fmt)?.as_u32("schema_version", fmt)?,
        runtime_generation: req(m, "runtime_generation", fmt)?.as_u64("runtime_generation", fmt)?,
        tx_sequence: req(m, "tx_sequence", fmt)?.as_u64("tx_sequence", fmt)?,
        pie_session_active: req(m, "pie_session_active", fmt)?
            .as_bool("pie_session_active", fmt)?,
        workspace_id: req(m, "workspace_id", fmt)?
            .as_str("workspace_id", fmt)?
            .to_owned(),
        active_revision: req(m, "active_revision", fmt)?.as_u64("active_revision", fmt)?,
        base_locale: req(m, "base_locale", fmt)?
            .as_str("base_locale", fmt)?
            .to_owned(),
        active_snapshot_digest_hex: req(m, "active_snapshot_digest_hex", fmt)?
            .as_str("active_snapshot_digest_hex", fmt)?
            .to_owned(),
        active_store_patch_id: req(m, "active_store_patch_id", fmt)?
            .as_opt_str("active_store_patch_id", fmt)?,
        active_store_sequence: req(m, "active_store_sequence", fmt)?
            .as_opt_u64("active_store_sequence", fmt)?,
        active_store_content_blake3_hex: req(m, "active_store_content_blake3_hex", fmt)?
            .as_opt_str("active_store_content_blake3_hex", fmt)?,
        active_store_audit_hash_hex: req(m, "active_store_audit_hash_hex", fmt)?
            .as_opt_str("active_store_audit_hash_hex", fmt)?,
        protected_key_prefixes: parse_str_set(
            req(m, "protected_key_prefixes", fmt)?,
            "protected_key_prefixes",
            fmt,
        )?,
        policy,
        stats,
        locales,
        contracts,
        rollback_stack_depth: req(m, "rollback_stack_depth", fmt)?
            .as_usize("rollback_stack_depth", fmt)?,
        history,
        events,
        diagnostics,
        state_digest_blake3: parse_hash32(
            req(m, "state_digest_hex", fmt)?.as_str("state_digest_hex", fmt)?,
            "state_digest_hex",
            fmt,
        )?,
        snapshot_digest_blake3: parse_hash32(
            req(m, "snapshot_digest_hex", fmt)?.as_str("snapshot_digest_hex", fmt)?,
            "snapshot_digest_hex",
            fmt,
        )?,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    fmt: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(raw: &'a str, fmt: &'static str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            fmt,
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nPluralRuleRuntimeBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(deser_err(
                self.fmt,
                format!("expected '{}', found '{}'", expected as char, b as char),
            )),
            None => Err(deser_err(
                self.fmt,
                format!("unexpected EOF waiting for '{}'", expected as char),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nPluralRuleRuntimeBridgeError> {
        self.skip_ws();
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| deser_err(self.fmt, "unterminated escape".to_owned()))?;
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(deser_err(self.fmt, "truncated unicode escape".to_owned()));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| {
                                deser_err(self.fmt, "invalid unicode escape".to_owned())
                            })?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| deser_err(self.fmt, "invalid unicode hex".to_owned()))?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            deser_err(self.fmt, "invalid unicode scalar".to_owned())
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(deser_err(
                            self.fmt,
                            format!("unsupported escape '\\{}'", esc as char),
                        ));
                    }
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                let mut end = self.pos;
                while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                    end += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..end])
                    .map_err(|_| deser_err(self.fmt, "invalid utf-8 in string".to_owned()))?;
                out.push_str(s);
                self.pos = end;
            }
        }
        Err(deser_err(self.fmt, "unterminated string".to_owned()))
    }

    fn parse_u64(&mut self) -> Result<u64, I18nPluralRuleRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(deser_err(self.fmt, "expected unsigned integer".to_owned()));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| deser_err(self.fmt, "invalid integer utf-8".to_owned()))?;
        s.parse::<u64>()
            .map_err(|_| deser_err(self.fmt, format!("invalid u64 '{s}'")))
    }

    fn parse_ident(&mut self) -> Result<&'a str, I18nPluralRuleRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(deser_err(self.fmt, "expected identifier".to_owned()));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| deser_err(self.fmt, "invalid ident utf-8".to_owned()))
    }
}

fn parse_snapshot_ron(
    raw: &str,
) -> Result<I18nPluralRuleRuntimeSnapshot, I18nPluralRuleRuntimeBridgeError> {
    let mut c = Cursor::new(raw, "ron");
    let root = parse_ron_val(&mut c, 0)?;
    c.skip_ws();
    if c.pos != c.bytes.len() {
        return Err(deser_err(
            "ron",
            "trailing tokens after RON root".to_owned(),
        ));
    }
    val_to_snapshot(&root, "ron")
}

fn parse_ron_val(
    c: &mut Cursor<'_>,
    depth: usize,
) -> Result<Val, I18nPluralRuleRuntimeBridgeError> {
    if depth > MAX_JSON_DEPTH {
        return Err(deser_err(
            "ron",
            "maximum nesting depth exceeded".to_owned(),
        ));
    }
    c.skip_ws();
    match c.peek() {
        Some(b'(') => {
            c.pos += 1;
            let mut map = BTreeMap::new();
            loop {
                c.skip_ws();
                if c.peek() == Some(b')') {
                    c.pos += 1;
                    break;
                }
                let key = c.parse_ident()?.to_owned();
                c.expect_byte(b':')?;
                let val = parse_ron_val(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(deser_err("ron", format!("duplicate field '{key}'")));
                }
                c.skip_ws();
                if c.peek() == Some(b',') {
                    c.pos += 1;
                } else {
                    c.expect_byte(b')')?;
                    break;
                }
            }
            Ok(Val::Map(map))
        }
        Some(b'[') => {
            c.pos += 1;
            let mut items = Vec::new();
            loop {
                c.skip_ws();
                if c.peek() == Some(b']') {
                    c.pos += 1;
                    break;
                }
                items.push(parse_ron_val(c, depth + 1)?);
                c.skip_ws();
                if c.peek() == Some(b',') {
                    c.pos += 1;
                } else {
                    c.expect_byte(b']')?;
                    break;
                }
            }
            Ok(Val::List(items))
        }
        Some(b'"') => Ok(Val::Str(c.parse_string()?)),
        Some(b) if b.is_ascii_digit() => Ok(Val::Num(c.parse_u64()?)),
        Some(_) => {
            let ident = c.parse_ident()?;
            match ident {
                "true" => Ok(Val::Bool(true)),
                "false" => Ok(Val::Bool(false)),
                "None" => Ok(Val::Null),
                "Some" => {
                    c.expect_byte(b'(')?;
                    let inner = parse_ron_val(c, depth + 1)?;
                    c.expect_byte(b')')?;
                    Ok(inner)
                }
                _ => Err(deser_err("ron", format!("unexpected identifier '{ident}'"))),
            }
        }
        None => Err(deser_err("ron", "unexpected EOF".to_owned())),
    }
}

fn parse_snapshot_json(
    raw: &str,
) -> Result<I18nPluralRuleRuntimeSnapshot, I18nPluralRuleRuntimeBridgeError> {
    let mut c = Cursor::new(raw, "json");
    let root = parse_json_val(&mut c, 0)?;
    c.skip_ws();
    if c.pos != c.bytes.len() {
        return Err(deser_err(
            "json",
            "trailing tokens after JSON root".to_owned(),
        ));
    }
    val_to_snapshot(&root, "json")
}

fn parse_json_val(
    c: &mut Cursor<'_>,
    depth: usize,
) -> Result<Val, I18nPluralRuleRuntimeBridgeError> {
    if depth > MAX_JSON_DEPTH {
        return Err(deser_err(
            "json",
            "maximum nesting depth exceeded".to_owned(),
        ));
    }
    c.skip_ws();
    match c.peek() {
        Some(b'{') => {
            c.pos += 1;
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b'}') {
                c.pos += 1;
                return Ok(Val::Map(map));
            }
            loop {
                let key = c.parse_string()?;
                c.expect_byte(b':')?;
                let val = parse_json_val(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(deser_err("json", format!("duplicate field '{key}'")));
                }
                c.skip_ws();
                if c.peek() == Some(b',') {
                    c.pos += 1;
                } else {
                    c.expect_byte(b'}')?;
                    break;
                }
            }
            Ok(Val::Map(map))
        }
        Some(b'[') => {
            c.pos += 1;
            let mut items = Vec::new();
            c.skip_ws();
            if c.peek() == Some(b']') {
                c.pos += 1;
                return Ok(Val::List(items));
            }
            loop {
                items.push(parse_json_val(c, depth + 1)?);
                c.skip_ws();
                if c.peek() == Some(b',') {
                    c.pos += 1;
                } else {
                    c.expect_byte(b']')?;
                    break;
                }
            }
            Ok(Val::List(items))
        }
        Some(b'"') => Ok(Val::Str(c.parse_string()?)),
        Some(b) if b.is_ascii_digit() => Ok(Val::Num(c.parse_u64()?)),
        Some(_) => {
            let ident = c.parse_ident()?;
            match ident {
                "true" => Ok(Val::Bool(true)),
                "false" => Ok(Val::Bool(false)),
                "null" => Ok(Val::Null),
                _ => Err(deser_err("json", format!("unexpected token '{ident}'"))),
            }
        }
        None => Err(deser_err("json", "unexpected EOF".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(revision: u64, with_fr: bool) -> I18nPluralRuleSnapshot {
        let mut builder = I18nPluralRuleSnapshotBuilder::new("ws_unit", "en-US")
            .revision(revision)
            .with_protected_key_prefix("sys.")
            .with_plural_rule_set(LocalePluralRuleSet {
                locale: "en-US".to_owned(),
                branches: vec![
                    PluralRuleBranch {
                        category: PluralRuleCategory::One,
                        clauses: vec![PluralPredicateClause::all_of(vec![
                            PluralModuloCondition::exact(1),
                        ])],
                    },
                    PluralRuleBranch::other_fallback(),
                ],
                protected: true,
                notes: Some("base".to_owned()),
            });
        if with_fr {
            builder = builder.with_plural_rule_set(LocalePluralRuleSet {
                locale: "fr-FR".to_owned(),
                branches: vec![PluralRuleBranch::other_fallback()],
                protected: false,
                notes: None,
            });
        }
        builder.build().expect("valid sample snapshot")
    }

    #[test]
    fn unit_hot_swap_and_rollback() {
        let base = sample_snapshot(1, false);
        let target = sample_snapshot(2, true);
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nPluralRuleRuntimePolicy::default(),
        )
        .expect("bridge");

        let outcome = bridge.apply_target_snapshot(&target).expect("hot swap");
        assert_eq!(outcome.status, I18nPluralRuleTxStatus::Committed);
        assert_eq!(bridge.active_snapshot().revision, 2);
        assert!(bridge.active_locale_rule_set("fr-FR").is_some());

        bridge.rollback_last_transaction().expect("rollback");
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert!(bridge.active_locale_rule_set("fr-FR").is_none());
    }

    #[test]
    fn unit_pie_isolation_restores_exact_digest() {
        let base = sample_snapshot(1, false);
        let target = sample_snapshot(2, true);
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base,
            I18nPluralRuleRuntimePolicy::default(),
        )
        .expect("bridge");
        let before_digest = bridge.state_digest_hex();

        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());
        bridge.apply_target_snapshot(&target).expect("pie mutation");
        assert_ne!(bridge.state_digest_hex(), before_digest);

        bridge.exit_pie_session();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.active_snapshot().revision, 1);
    }

    #[test]
    fn unit_canonical_lf_ron_and_json_roundtrip() {
        let base = sample_snapshot(1, true);
        let bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base,
            I18nPluralRuleRuntimePolicy::default(),
        )
        .expect("bridge");
        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron = String::new();
        snap.to_canonical_ron_into(&mut ron);
        assert!(!ron.contains('\r'));
        let parsed_ron = I18nPluralRuleRuntimeSnapshot::from_ron_str(&ron).expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let mut json = String::new();
        snap.to_deterministic_json_into(&mut json, true);
        assert!(!json.contains('\r'));
        let parsed_json = I18nPluralRuleRuntimeSnapshot::from_json_str(&json).expect("parse json");
        assert_eq!(parsed_json, snap);
    }
}
