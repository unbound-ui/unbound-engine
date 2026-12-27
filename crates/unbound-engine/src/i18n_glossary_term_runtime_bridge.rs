use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    GlossaryConsistencyRule, GlossaryRuleKind, GlossaryRuleSeverity,
    GlossaryTermDeltaDiagnosticCode, GlossaryTermDeltaDiagnosticReport,
    GlossaryTermDeltaDiagnosticSeverity, GlossaryTermDeltaError, GlossaryTermDeltaPatch,
    GlossaryTermDeltaPreflightOptions, GlossaryTermDeltaRollbackPlan,
    GlossaryTermDeltaVerificationReport, GlossaryTermEntry, GlossaryTermLockPolicy,
    GlossaryTermManifest, apply_i18n_glossary_term_delta_cloned_with_options,
    apply_i18n_glossary_term_delta_rollback_cloned, diagnose_i18n_glossary_term_delta_with_options,
    plan_i18n_glossary_term_delta,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::{
    I18N_GLOSSARY_TERM_MAX_RULES, I18N_GLOSSARY_TERM_MAX_TERMS, I18nGlossaryComplianceVerdict,
    I18nGlossaryConsistencyRule, I18nGlossaryLockPolicy, I18nGlossaryRuleKind,
    I18nGlossaryRuleSeverity, I18nGlossaryTermEntry, I18nGlossaryTermFaultInjection,
    I18nGlossaryTermRecoveryReport, I18nGlossaryTermRollbackReport, I18nGlossaryTermSnapshot,
    I18nGlossaryTermStore, I18nGlossaryTermStoreError,
};

pub const I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME: &str = "i18n_glossary_term_runtime_bridge";
pub const I18N_GLOSSARY_TERM_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-glossary-term-runtime-state:v1\0";
pub const I18N_GLOSSARY_TERM_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-glossary-term-runtime-snapshot:v1\0";
pub const I18N_GLOSSARY_TERM_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-glossary-term-runtime-tx:v1\0";

pub const DEFAULT_MAX_I18N_GLOSSARY_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_I18N_GLOSSARY_DIAGNOSTICS_LEN: usize = 128;
pub const DEFAULT_MAX_I18N_GLOSSARY_EVENTS_LEN: usize = 128;
pub const DEFAULT_MAX_I18N_GLOSSARY_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nGlossaryComplianceGatePolicy {
    StrictCompliantOnly,
    #[default]
    AllowWarnings,
    AllowRequireReview,
    AllowAllValidated,
}

impl I18nGlossaryComplianceGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictCompliantOnly => "strict_compliant_only",
            Self::AllowWarnings => "allow_warnings",
            Self::AllowRequireReview => "allow_require_review",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "strict_compliant_only" => Ok(Self::StrictCompliantOnly),
            "allow_warnings" => Ok(Self::AllowWarnings),
            "allow_require_review" => Ok(Self::AllowRequireReview),
            "allow_all_validated" => Ok(Self::AllowAllValidated),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryComplianceGatePolicy `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn allows_verdict(self, verdict: I18nGlossaryComplianceVerdict) -> bool {
        match self {
            Self::StrictCompliantOnly => {
                matches!(verdict, I18nGlossaryComplianceVerdict::Compliant)
            }
            Self::AllowWarnings => matches!(
                verdict,
                I18nGlossaryComplianceVerdict::Compliant
                    | I18nGlossaryComplianceVerdict::CompliantWithWarnings
            ),
            Self::AllowRequireReview => matches!(
                verdict,
                I18nGlossaryComplianceVerdict::Compliant
                    | I18nGlossaryComplianceVerdict::CompliantWithWarnings
                    | I18nGlossaryComplianceVerdict::RequireReview
            ),
            Self::AllowAllValidated => true,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StrictCompliantOnly => 0,
            Self::AllowWarnings => 1,
            Self::AllowRequireReview => 2,
            Self::AllowAllValidated => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nGlossaryStoreLoadMode {
    Strict,
    #[default]
    SafeRecover,
}

impl I18nGlossaryStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "strict" => Ok(Self::Strict),
            "safe_recover" => Ok(Self::SafeRecover),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryStoreLoadMode `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::SafeRecover => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermRuntimePolicy {
    pub allow_locked_term_mutation: bool,
    pub approved_locked_term_ids: BTreeSet<String>,
    pub max_active_terms: usize,
    pub max_active_rules: usize,
    pub compliance_gate_policy: I18nGlossaryComplianceGatePolicy,
    pub reject_blocking_violations: bool,
    pub reject_store_writes_during_pie: bool,
    pub store_load_mode: I18nGlossaryStoreLoadMode,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
    pub max_events_len: usize,
    pub max_rollback_stack_len: usize,
}

impl Default for I18nGlossaryTermRuntimePolicy {
    fn default() -> Self {
        Self {
            allow_locked_term_mutation: false,
            approved_locked_term_ids: BTreeSet::new(),
            max_active_terms: I18N_GLOSSARY_TERM_MAX_TERMS,
            max_active_rules: I18N_GLOSSARY_TERM_MAX_RULES,
            compliance_gate_policy: I18nGlossaryComplianceGatePolicy::AllowWarnings,
            reject_blocking_violations: true,
            reject_store_writes_during_pie: true,
            store_load_mode: I18nGlossaryStoreLoadMode::SafeRecover,
            max_history_len: DEFAULT_MAX_I18N_GLOSSARY_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_I18N_GLOSSARY_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_I18N_GLOSSARY_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_I18N_GLOSSARY_ROLLBACK_STACK_LEN,
        }
    }
}

impl I18nGlossaryTermRuntimePolicy {
    #[must_use]
    pub const fn with_allow_locked_term_mutation(mut self, allow: bool) -> Self {
        self.allow_locked_term_mutation = allow;
        self
    }

    #[must_use]
    pub fn with_approved_locked_term_ids<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.approved_locked_term_ids = ids.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub const fn with_max_active_terms(mut self, max_active_terms: usize) -> Self {
        self.max_active_terms = max_active_terms;
        self
    }

    #[must_use]
    pub const fn with_max_active_rules(mut self, max_active_rules: usize) -> Self {
        self.max_active_rules = max_active_rules;
        self
    }

    #[must_use]
    pub const fn with_compliance_gate_policy(
        mut self,
        policy: I18nGlossaryComplianceGatePolicy,
    ) -> Self {
        self.compliance_gate_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_reject_blocking_violations(mut self, reject: bool) -> Self {
        self.reject_blocking_violations = reject;
        self
    }

    #[must_use]
    pub const fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub const fn with_store_load_mode(mut self, mode: I18nGlossaryStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }

    #[must_use]
    pub const fn with_max_diagnostics_len(mut self, max_diagnostics_len: usize) -> Self {
        self.max_diagnostics_len = max_diagnostics_len;
        self
    }

    #[must_use]
    pub const fn with_max_events_len(mut self, max_events_len: usize) -> Self {
        self.max_events_len = max_events_len;
        self
    }

    #[must_use]
    pub const fn with_max_rollback_stack_len(mut self, max_rollback_stack_len: usize) -> Self {
        self.max_rollback_stack_len = max_rollback_stack_len;
        self
    }

    #[must_use]
    pub fn to_preflight_options(&self) -> GlossaryTermDeltaPreflightOptions {
        GlossaryTermDeltaPreflightOptions {
            allow_locked_term_mutation: self.allow_locked_term_mutation,
            approved_locked_term_ids: self.approved_locked_term_ids.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
        if self.max_active_terms == 0 || self.max_active_terms > I18N_GLOSSARY_TERM_MAX_TERMS {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: format!("max_active_terms must be in 1..={I18N_GLOSSARY_TERM_MAX_TERMS}"),
            });
        }
        if self.max_active_rules == 0 || self.max_active_rules > I18N_GLOSSARY_TERM_MAX_RULES {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: format!("max_active_rules must be in 1..={I18N_GLOSSARY_TERM_MAX_RULES}"),
            });
        }
        if self.max_history_len == 0 {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        if self.max_events_len == 0 {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_events_len must be greater than 0"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_rollback_stack_len must be greater than 0"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nGlossaryTermHotSwapFault {
    #[default]
    None,
    FailBeforeCommit,
    FailDuringStorePersist(I18nGlossaryTermFaultInjection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryTermTxKind {
    Bootstrap,
    LoadFromStore,
    HotSwapPatch,
    HotSwapTargetManifest,
    HotSwapStoreSnapshot,
    RollbackLastTx,
    RollbackToStoreSequence,
    RollbackToStoreGlossaryId,
    PolicyUpdate,
    PieEnter,
    PieReset,
    PieExit,
}

impl I18nGlossaryTermTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::LoadFromStore => "load_from_store",
            Self::HotSwapPatch => "hot_swap_patch",
            Self::HotSwapTargetManifest => "hot_swap_target_manifest",
            Self::HotSwapStoreSnapshot => "hot_swap_store_snapshot",
            Self::RollbackLastTx => "rollback_last_tx",
            Self::RollbackToStoreSequence => "rollback_to_store_sequence",
            Self::RollbackToStoreGlossaryId => "rollback_to_store_glossary_id",
            Self::PolicyUpdate => "policy_update",
            Self::PieEnter => "pie_enter",
            Self::PieReset => "pie_reset",
            Self::PieExit => "pie_exit",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "bootstrap" => Ok(Self::Bootstrap),
            "load_from_store" => Ok(Self::LoadFromStore),
            "hot_swap_patch" => Ok(Self::HotSwapPatch),
            "hot_swap_target_manifest" => Ok(Self::HotSwapTargetManifest),
            "hot_swap_store_snapshot" => Ok(Self::HotSwapStoreSnapshot),
            "rollback_last_tx" => Ok(Self::RollbackLastTx),
            "rollback_to_store_sequence" => Ok(Self::RollbackToStoreSequence),
            "rollback_to_store_glossary_id" => Ok(Self::RollbackToStoreGlossaryId),
            "policy_update" => Ok(Self::PolicyUpdate),
            "pie_enter" => Ok(Self::PieEnter),
            "pie_reset" => Ok(Self::PieReset),
            "pie_exit" => Ok(Self::PieExit),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryTermTxKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Bootstrap => 0,
            Self::LoadFromStore => 1,
            Self::HotSwapPatch => 2,
            Self::HotSwapTargetManifest => 3,
            Self::HotSwapStoreSnapshot => 4,
            Self::RollbackLastTx => 5,
            Self::RollbackToStoreSequence => 6,
            Self::RollbackToStoreGlossaryId => 7,
            Self::PolicyUpdate => 8,
            Self::PieEnter => 9,
            Self::PieReset => 10,
            Self::PieExit => 11,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryTermTxStatus {
    Committed,
    NoOp,
    Rejected,
    RolledBack,
}

impl I18nGlossaryTermTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "committed" => Ok(Self::Committed),
            "no_op" => Ok(Self::NoOp),
            "rejected" => Ok(Self::Rejected),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryTermTxStatus `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::NoOp => 1,
            Self::Rejected => 2,
            Self::RolledBack => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryTermEventKind {
    Initialized,
    StoreSnapshotLoaded,
    StoreRecoveredOnLoad,
    HotSwapCommitted,
    HotSwapNoOp,
    HotSwapRejected,
    HotSwapRolledBack,
    RollbackCommitted,
    PolicyUpdated,
    PieSessionEntered,
    PieSessionReset,
    PieSessionExited,
}

impl I18nGlossaryTermEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "initialized",
            Self::StoreSnapshotLoaded => "store_snapshot_loaded",
            Self::StoreRecoveredOnLoad => "store_recovered_on_load",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapNoOp => "hot_swap_no_op",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::HotSwapRolledBack => "hot_swap_rolled_back",
            Self::RollbackCommitted => "rollback_committed",
            Self::PolicyUpdated => "policy_updated",
            Self::PieSessionEntered => "pie_session_entered",
            Self::PieSessionReset => "pie_session_reset",
            Self::PieSessionExited => "pie_session_exited",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "initialized" => Ok(Self::Initialized),
            "store_snapshot_loaded" => Ok(Self::StoreSnapshotLoaded),
            "store_recovered_on_load" => Ok(Self::StoreRecoveredOnLoad),
            "hot_swap_committed" => Ok(Self::HotSwapCommitted),
            "hot_swap_no_op" => Ok(Self::HotSwapNoOp),
            "hot_swap_rejected" => Ok(Self::HotSwapRejected),
            "hot_swap_rolled_back" => Ok(Self::HotSwapRolledBack),
            "rollback_committed" => Ok(Self::RollbackCommitted),
            "policy_updated" => Ok(Self::PolicyUpdated),
            "pie_session_entered" => Ok(Self::PieSessionEntered),
            "pie_session_reset" => Ok(Self::PieSessionReset),
            "pie_session_exited" => Ok(Self::PieSessionExited),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryTermEventKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Initialized => 0,
            Self::StoreSnapshotLoaded => 1,
            Self::StoreRecoveredOnLoad => 2,
            Self::HotSwapCommitted => 3,
            Self::HotSwapNoOp => 4,
            Self::HotSwapRejected => 5,
            Self::HotSwapRolledBack => 6,
            Self::RollbackCommitted => 7,
            Self::PolicyUpdated => 8,
            Self::PieSessionEntered => 9,
            Self::PieSessionReset => 10,
            Self::PieSessionExited => 11,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryTermDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nGlossaryTermDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryTermDiagnosticSeverity `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryTermDiagnosticCode {
    StoreLoadFailed,
    StoreRecovered,
    TamperDetected,
    ComplianceVerdictRejected,
    BlockingViolationRejected,
    ForbiddenTermViolation,
    LockedTermMutationUnapproved,
    InvalidLocale,
    TermConflict,
    InvalidConsistencyRule,
    LimitExceeded,
    PreconditionDrift,
    FaultInjectedRollback,
    PieStoreWriteBlocked,
    RollbackUnavailable,
    InvalidPolicy,
    InvalidPayload,
}

impl I18nGlossaryTermDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadFailed => "store_load_failed",
            Self::StoreRecovered => "store_recovered",
            Self::TamperDetected => "tamper_detected",
            Self::ComplianceVerdictRejected => "compliance_verdict_rejected",
            Self::BlockingViolationRejected => "blocking_violation_rejected",
            Self::ForbiddenTermViolation => "forbidden_term_violation",
            Self::LockedTermMutationUnapproved => "locked_term_mutation_unapproved",
            Self::InvalidLocale => "invalid_locale",
            Self::TermConflict => "term_conflict",
            Self::InvalidConsistencyRule => "invalid_consistency_rule",
            Self::LimitExceeded => "limit_exceeded",
            Self::PreconditionDrift => "precondition_drift",
            Self::FaultInjectedRollback => "fault_injected_rollback",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackUnavailable => "rollback_unavailable",
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidPayload => "invalid_payload",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        match raw {
            "store_load_failed" => Ok(Self::StoreLoadFailed),
            "store_recovered" => Ok(Self::StoreRecovered),
            "tamper_detected" => Ok(Self::TamperDetected),
            "compliance_verdict_rejected" => Ok(Self::ComplianceVerdictRejected),
            "blocking_violation_rejected" => Ok(Self::BlockingViolationRejected),
            "forbidden_term_violation" => Ok(Self::ForbiddenTermViolation),
            "locked_term_mutation_unapproved" => Ok(Self::LockedTermMutationUnapproved),
            "invalid_locale" => Ok(Self::InvalidLocale),
            "term_conflict" => Ok(Self::TermConflict),
            "invalid_consistency_rule" => Ok(Self::InvalidConsistencyRule),
            "limit_exceeded" => Ok(Self::LimitExceeded),
            "precondition_drift" => Ok(Self::PreconditionDrift),
            "fault_injected_rollback" => Ok(Self::FaultInjectedRollback),
            "pie_store_write_blocked" => Ok(Self::PieStoreWriteBlocked),
            "rollback_unavailable" => Ok(Self::RollbackUnavailable),
            "invalid_policy" => Ok(Self::InvalidPolicy),
            "invalid_payload" => Ok(Self::InvalidPayload),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nGlossaryTermDiagnosticCode `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StoreLoadFailed => 0,
            Self::StoreRecovered => 1,
            Self::TamperDetected => 2,
            Self::ComplianceVerdictRejected => 3,
            Self::BlockingViolationRejected => 4,
            Self::ForbiddenTermViolation => 5,
            Self::LockedTermMutationUnapproved => 6,
            Self::InvalidLocale => 7,
            Self::TermConflict => 8,
            Self::InvalidConsistencyRule => 9,
            Self::LimitExceeded => 10,
            Self::PreconditionDrift => 11,
            Self::FaultInjectedRollback => 12,
            Self::PieStoreWriteBlocked => 13,
            Self::RollbackUnavailable => 14,
            Self::InvalidPolicy => 15,
            Self::InvalidPayload => 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermRuntimeEvent {
    pub event_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub kind: I18nGlossaryTermEventKind,
    pub glossary_id: Option<String>,
    pub from_manifest_digest_hex: String,
    pub to_manifest_digest_hex: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermRuntimeDiagnostic {
    pub diag_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub severity: I18nGlossaryTermDiagnosticSeverity,
    pub code: I18nGlossaryTermDiagnosticCode,
    pub subject: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermTxHistoryEntry {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: I18nGlossaryTermTxKind,
    pub status: I18nGlossaryTermTxStatus,
    pub glossary_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub from_manifest_digest_hex: String,
    pub to_manifest_digest_hex: String,
    pub active_term_count: usize,
    pub active_rule_count: usize,
    pub diagnostic_count: usize,
    pub tx_digest_blake3: [u8; 32],
}

impl I18nGlossaryTermTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermTxOutcome {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: I18nGlossaryTermTxKind,
    pub status: I18nGlossaryTermTxStatus,
    pub glossary_id: String,
    pub base_locale: String,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub current_manifest_digest_hex: String,
    pub active_term_count: usize,
    pub active_rule_count: usize,
    pub rollback_available: bool,
    pub verification_report: Option<GlossaryTermDeltaVerificationReport>,
    pub recovery_report: Option<I18nGlossaryTermRecoveryReport>,
    pub tx_digest_blake3: [u8; 32],
}

impl I18nGlossaryTermTxOutcome {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct I18nGlossaryTermRuntimeStats {
    pub total_transactions: u64,
    pub committed_hot_swaps: u64,
    pub noop_hot_swaps: u64,
    pub rejected_hot_swaps: u64,
    pub fault_rollbacks: u64,
    pub explicit_rollbacks: u64,
    pub store_loads: u64,
    pub store_recoveries: u64,
    pub pie_sessions_entered: u64,
    pub pie_sessions_exited: u64,
    pub pie_resets: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryActiveTermSummary {
    pub term_id: String,
    pub source_locale: String,
    pub source_text: String,
    pub lock_policy: String,
    pub target_translations: BTreeMap<String, String>,
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    pub ambiguous_terms: BTreeSet<String>,
    pub domain_tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryActiveRuleSummary {
    pub rule_id: String,
    pub kind: String,
    pub severity: String,
    pub enabled: bool,
    pub target_locales: BTreeSet<String>,
    pub domain_tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub event_sequence: u64,
    pub diagnostic_sequence: u64,
    pub pie_session_active: bool,
    pub active_glossary_id: String,
    pub active_base_locale: String,
    pub active_manifest_digest_hex: String,
    pub active_store_snapshot_seq: Option<u64>,
    pub active_store_glossary_id: Option<String>,
    pub active_store_content_digest_hex: Option<String>,
    pub active_terms: BTreeMap<String, I18nGlossaryActiveTermSummary>,
    pub active_rules: BTreeMap<String, I18nGlossaryActiveRuleSummary>,
    pub rollback_stack_depth: usize,
    pub policy: I18nGlossaryTermRuntimePolicy,
    pub stats: I18nGlossaryTermRuntimeStats,
    pub history: Vec<I18nGlossaryTermTxHistoryEntry>,
    pub events: Vec<I18nGlossaryTermRuntimeEvent>,
    pub diagnostics: Vec<I18nGlossaryTermRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nGlossaryTermRuntimeSnapshot {
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.snapshot_digest_blake3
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
        let mut writer = RonWriter::new(out);
        write_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_ron_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "RON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "JSON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_GLOSSARY_TERM_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_session_active);
        hasher.write_str(&self.active_glossary_id);
        hasher.write_str(&self.active_base_locale);
        hasher.write_str(&self.active_manifest_digest_hex);
        hash_opt_u64(&mut hasher, self.active_store_snapshot_seq);
        hash_opt_str(&mut hasher, self.active_store_glossary_id.as_deref());
        hash_opt_str(&mut hasher, self.active_store_content_digest_hex.as_deref());
        hasher.write_u64(self.active_terms.len() as u64);
        for (term_id, summary) in &self.active_terms {
            hasher.write_str(term_id);
            hash_active_term_summary(&mut hasher, summary);
        }
        hasher.write_u64(self.active_rules.len() as u64);
        for (rule_id, summary) in &self.active_rules {
            hasher.write_str(rule_id);
            hash_active_rule_summary(&mut hasher, summary);
        }
        hasher.write_u64(self.rollback_stack_depth as u64);
        hash_policy(&mut hasher, &self.policy);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            hash_event_entry(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
        if self.schema_version != I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION {
            return Err(
                I18nGlossaryTermRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        self.policy.validate()?;
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(I18nGlossaryTermRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    DeltaPatch(GlossaryTermDeltaError),
    Store(I18nGlossaryTermStoreError),
    TamperedSnapshot {
        context: String,
        expected_hex: String,
        actual_hex: String,
    },
    ComplianceVerdictRejected {
        glossary_id: String,
        verdict: I18nGlossaryComplianceVerdict,
        policy: I18nGlossaryComplianceGatePolicy,
    },
    BlockingViolationRejected {
        glossary_id: String,
        blocking_count: u32,
        reason: String,
    },
    HotSwapPreflightRejected {
        code: GlossaryTermDeltaDiagnosticCode,
        error_count: usize,
        first_detail: String,
    },
    HotSwapRolledBack {
        reason: String,
    },
    NoRollbackAvailable,
    StoreSnapshotMissing,
    StoreWriteBlockedInPie {
        operation: &'static str,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    SelfDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
}

impl I18nGlossaryTermRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "E_I18N_GLOSSARY_BRIDGE_INVALID_POLICY",
            Self::DeltaPatch(_) => "E_I18N_GLOSSARY_BRIDGE_DELTA_PATCH",
            Self::Store(_) => "E_I18N_GLOSSARY_BRIDGE_STORE",
            Self::TamperedSnapshot { .. } => "E_I18N_GLOSSARY_BRIDGE_TAMPERED_SNAPSHOT",
            Self::ComplianceVerdictRejected { .. } => "E_I18N_GLOSSARY_BRIDGE_COMPLIANCE_REJECTED",
            Self::BlockingViolationRejected { .. } => "E_I18N_GLOSSARY_BRIDGE_BLOCKING_VIOLATION",
            Self::HotSwapPreflightRejected { .. } => "E_I18N_GLOSSARY_BRIDGE_PREFLIGHT_REJECTED",
            Self::HotSwapRolledBack { .. } => "E_I18N_GLOSSARY_BRIDGE_ROLLED_BACK",
            Self::NoRollbackAvailable => "E_I18N_GLOSSARY_BRIDGE_NO_ROLLBACK",
            Self::StoreSnapshotMissing => "E_I18N_GLOSSARY_BRIDGE_STORE_SNAPSHOT_MISSING",
            Self::StoreWriteBlockedInPie { .. } => "E_I18N_GLOSSARY_BRIDGE_PIE_STORE_WRITE_BLOCKED",
            Self::PieSessionAlreadyActive => "E_I18N_GLOSSARY_BRIDGE_PIE_ALREADY_ACTIVE",
            Self::PieSessionNotActive => "E_I18N_GLOSSARY_BRIDGE_PIE_NOT_ACTIVE",
            Self::UnsupportedSchemaVersion { .. } => "E_I18N_GLOSSARY_BRIDGE_UNSUPPORTED_SCHEMA",
            Self::SizeLimitExceeded { .. } => "E_I18N_GLOSSARY_BRIDGE_SIZE_LIMIT",
            Self::SelfDigestMismatch { .. } => "E_I18N_GLOSSARY_BRIDGE_SELF_DIGEST_MISMATCH",
            Self::Deserialize { .. } => "E_I18N_GLOSSARY_BRIDGE_DESERIALIZE",
        }
    }
}

impl fmt::Display for I18nGlossaryTermRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid i18n glossary runtime policy: {reason}")
            }
            Self::DeltaPatch(err) => write!(f, "i18n glossary delta patch error: {err}"),
            Self::Store(err) => write!(f, "i18n glossary store error: {err}"),
            Self::TamperedSnapshot {
                context,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "tampered i18n glossary snapshot ({context}): expected {expected_hex}, actual {actual_hex}"
            ),
            Self::ComplianceVerdictRejected {
                glossary_id,
                verdict,
                policy,
            } => write!(
                f,
                "store glossary `{glossary_id}` verdict `{}` rejected by policy `{}`",
                verdict.as_str(),
                policy.as_str()
            ),
            Self::BlockingViolationRejected {
                glossary_id,
                blocking_count,
                reason,
            } => write!(
                f,
                "store glossary `{glossary_id}` blocked with {blocking_count} blocking violations: {reason}"
            ),
            Self::HotSwapPreflightRejected {
                code,
                error_count,
                first_detail,
            } => write!(
                f,
                "i18n glossary hot-swap preflight rejected ({error_count} errors, first={code:?}): {first_detail}"
            ),
            Self::HotSwapRolledBack { reason } => {
                write!(f, "i18n glossary hot-swap rolled back: {reason}")
            }
            Self::NoRollbackAvailable => {
                write!(f, "no i18n glossary rollback checkpoint available")
            }
            Self::StoreSnapshotMissing => {
                write!(f, "no active snapshot present in i18n glossary term store")
            }
            Self::StoreWriteBlockedInPie { operation } => write!(
                f,
                "persistent store operation `{operation}` is blocked while PIE session is active"
            ),
            Self::PieSessionAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "serialized payload {bytes} bytes exceeds limit {max_bytes}"
            ),
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "self digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
        }
    }
}

impl std::error::Error for I18nGlossaryTermRuntimeBridgeError {}

impl From<GlossaryTermDeltaError> for I18nGlossaryTermRuntimeBridgeError {
    fn from(value: GlossaryTermDeltaError) -> Self {
        Self::DeltaPatch(value)
    }
}

impl From<I18nGlossaryTermStoreError> for I18nGlossaryTermRuntimeBridgeError {
    fn from(value: I18nGlossaryTermStoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone)]
struct I18nGlossaryRollbackRecord {
    plan: Option<GlossaryTermDeltaRollbackPlan>,
    previous_manifest: GlossaryTermManifest,
    previous_store_snapshot: Option<I18nGlossaryTermSnapshot>,
    glossary_id: String,
}

#[derive(Debug, Clone)]
struct I18nGlossaryPieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nGlossaryTermRuntimePolicy,
    active_manifest: GlossaryTermManifest,
    active_store_snapshot: Option<I18nGlossaryTermSnapshot>,
    rollback_stack: Vec<I18nGlossaryRollbackRecord>,
    stats: I18nGlossaryTermRuntimeStats,
    history: Vec<I18nGlossaryTermTxHistoryEntry>,
    events: Vec<I18nGlossaryTermRuntimeEvent>,
    diagnostics: Vec<I18nGlossaryTermRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

struct HistoryRecordInput<'a> {
    tx_seq: u64,
    kind: I18nGlossaryTermTxKind,
    status: I18nGlossaryTermTxStatus,
    glossary_id: Option<String>,
    store_snapshot_seq: Option<u64>,
    from_digest: &'a str,
    to_digest: &'a str,
    active_term_count: usize,
    active_rule_count: usize,
    diagnostic_count: usize,
}

#[derive(Debug, Clone)]
pub struct I18nGlossaryTermRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nGlossaryTermRuntimePolicy,
    active_manifest: GlossaryTermManifest,
    active_store_snapshot: Option<I18nGlossaryTermSnapshot>,
    rollback_stack: Vec<I18nGlossaryRollbackRecord>,
    stats: I18nGlossaryTermRuntimeStats,
    history: Vec<I18nGlossaryTermTxHistoryEntry>,
    events: Vec<I18nGlossaryTermRuntimeEvent>,
    diagnostics: Vec<I18nGlossaryTermRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<I18nGlossaryPieSnapshot>,
}

impl I18nGlossaryTermRuntimeBridge {
    pub fn new(
        initial_manifest: GlossaryTermManifest,
        policy: I18nGlossaryTermRuntimePolicy,
    ) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        policy.validate()?;
        verify_manifest_integrity(&initial_manifest, "bootstrap_glossary_manifest")?;
        check_manifest_limits(&initial_manifest, &policy)?;

        let digest_hex = initial_manifest.manifest_digest_hex();
        let glossary_id = initial_manifest.glossary_id.clone();
        let active_term_count = initial_manifest.terms.len();
        let active_rule_count = initial_manifest.rules.len();
        let mut bridge = Self {
            runtime_generation: 1,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            active_manifest: initial_manifest,
            active_store_snapshot: None,
            rollback_stack: Vec::new(),
            stats: I18nGlossaryTermRuntimeStats::default(),
            history: Vec::new(),
            events: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };

        let tx_seq = bridge.next_tx_seq();
        bridge.stats.total_transactions = bridge.stats.total_transactions.saturating_add(1);
        bridge.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::Initialized,
            Some(glossary_id.clone()),
            &digest_hex,
            &digest_hex,
            format!(
                "bootstrapped glossary runtime bridge `{glossary_id}` with {active_term_count} terms and {active_rule_count} rules"
            ),
        );
        bridge.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::Bootstrap,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id),
            store_snapshot_seq: None,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn empty(
        glossary_id: impl Into<String>,
        base_locale: impl Into<String>,
        policy: I18nGlossaryTermRuntimePolicy,
    ) -> Result<Self, I18nGlossaryTermRuntimeBridgeError> {
        let manifest = GlossaryTermManifest::builder()
            .with_glossary_id(glossary_id)
            .with_base_locale(base_locale)
            .build()?;
        Self::new(manifest, policy)
    }

    pub fn from_store(
        store: &I18nGlossaryTermStore,
        policy: I18nGlossaryTermRuntimePolicy,
    ) -> Result<(Self, I18nGlossaryTermTxOutcome), I18nGlossaryTermRuntimeBridgeError> {
        let mut bridge = Self::empty("bootstrap-glossary", "en-US", policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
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
    pub const fn event_sequence(&self) -> u64 {
        self.event_sequence
    }

    #[must_use]
    pub const fn diagnostic_sequence(&self) -> u64 {
        self.diagnostic_sequence
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nGlossaryTermRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &GlossaryTermManifest {
        &self.active_manifest
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&I18nGlossaryTermSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub fn active_term(&self, term_id: &str) -> Option<&GlossaryTermEntry> {
        self.active_manifest.terms.get(term_id)
    }

    #[must_use]
    pub fn resolve_translation(&self, term_id: &str, locale: &str) -> Option<&str> {
        self.active_manifest
            .terms
            .get(term_id)
            .and_then(|entry| entry.target_translations.get(locale))
            .map(String::as_str)
    }

    #[must_use]
    pub fn active_term_ids(&self) -> BTreeSet<String> {
        self.active_manifest.terms.keys().cloned().collect()
    }

    #[must_use]
    pub fn active_rule_ids(&self) -> BTreeSet<String> {
        self.active_manifest.rules.keys().cloned().collect()
    }

    #[must_use]
    pub fn is_term_active(&self, term_id: &str) -> bool {
        self.active_manifest.terms.contains_key(term_id)
    }

    #[must_use]
    pub fn is_rule_active(&self, rule_id: &str) -> bool {
        self.active_manifest.rules.contains_key(rule_id)
    }

    #[must_use]
    pub fn is_term_locked(&self, term_id: &str) -> bool {
        self.active_manifest
            .terms
            .get(term_id)
            .is_some_and(|entry| entry.lock_policy.is_locked())
    }

    #[must_use]
    pub fn rollback_stack_len(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> I18nGlossaryTermRuntimeStats {
        self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[I18nGlossaryTermTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[I18nGlossaryTermRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[I18nGlossaryTermRuntimeDiagnostic] {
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

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    #[must_use]
    pub fn preflight_glossary_patch(
        &self,
        patch: &GlossaryTermDeltaPatch,
    ) -> GlossaryTermDeltaDiagnosticReport {
        diagnose_i18n_glossary_term_delta_with_options(
            &self.active_manifest,
            patch,
            &self.policy.to_preflight_options(),
        )
    }

    pub fn update_policy(
        &mut self,
        policy: I18nGlossaryTermRuntimePolicy,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let digest_hex = self.active_manifest.manifest_digest_hex();
        let glossary_id = self.active_manifest.glossary_id.clone();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        if let Err(err) = policy.validate() {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                I18nGlossaryTermDiagnosticSeverity::Error,
                I18nGlossaryTermDiagnosticCode::InvalidPolicy,
                None,
                err.to_string(),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: I18nGlossaryTermTxKind::PolicyUpdate,
                status: I18nGlossaryTermTxStatus::Rejected,
                glossary_id: Some(glossary_id),
                store_snapshot_seq: store_seq,
                from_digest: &digest_hex,
                to_digest: &digest_hex,
                active_term_count: self.active_manifest.terms.len(),
                active_rule_count: self.active_manifest.rules.len(),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(err);
        }

        if let Err(err) = check_manifest_limits(&self.active_manifest, &policy) {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                I18nGlossaryTermDiagnosticSeverity::Error,
                I18nGlossaryTermDiagnosticCode::LimitExceeded,
                None,
                err.to_string(),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: I18nGlossaryTermTxKind::PolicyUpdate,
                status: I18nGlossaryTermTxStatus::Rejected,
                glossary_id: Some(glossary_id),
                store_snapshot_seq: store_seq,
                from_digest: &digest_hex,
                to_digest: &digest_hex,
                active_term_count: self.active_manifest.terms.len(),
                active_rule_count: self.active_manifest.rules.len(),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(I18nGlossaryTermRuntimeBridgeError::InvalidPolicy {
                reason: err.to_string(),
            });
        }

        let tx_seq = self.next_tx_seq();
        self.policy = policy;
        self.trim_buffers_to_policy();
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::PolicyUpdated,
            Some(glossary_id.clone()),
            &digest_hex,
            &digest_hex,
            format!(
                "updated policy (allow_locked_term_mutation={}, compliance_gate={}, load_mode={})",
                self.policy.allow_locked_term_mutation,
                self.policy.compliance_gate_policy.as_str(),
                self.policy.store_load_mode.as_str()
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::PolicyUpdate,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: store_seq,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: I18nGlossaryTermTxKind::PolicyUpdate,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale: self.active_manifest.base_locale.clone(),
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: digest_hex.clone(),
            current_manifest_digest_hex: digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report: None,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn load_from_store(
        &mut self,
        store: &I18nGlossaryTermStore,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let (loaded_snapshot_opt, recovery_report) = match self.policy.store_load_mode {
            I18nGlossaryStoreLoadMode::Strict => match store.load_active() {
                Ok(snapshot) => (snapshot, None),
                Err(err) => {
                    self.record_store_load_error(tx_seq, &prev_digest_hex, "strict", &err);
                    return Err(I18nGlossaryTermRuntimeBridgeError::Store(err));
                }
            },
            I18nGlossaryStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(outcome) => (outcome.snapshot, outcome.recovery_report),
                Err(err) => {
                    self.record_store_load_error(tx_seq, &prev_digest_hex, "safe", &err);
                    return Err(I18nGlossaryTermRuntimeBridgeError::Store(err));
                }
            },
        };

        let Some(store_snapshot) = loaded_snapshot_opt else {
            self.record_diagnostic(
                tx_seq,
                I18nGlossaryTermDiagnosticSeverity::Error,
                I18nGlossaryTermDiagnosticCode::StoreLoadFailed,
                None,
                String::from("no active snapshot present in store"),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: I18nGlossaryTermTxKind::LoadFromStore,
                status: I18nGlossaryTermTxStatus::Rejected,
                glossary_id: None,
                store_snapshot_seq: None,
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_term_count: self.active_manifest.terms.len(),
                active_rule_count: self.active_manifest.rules.len(),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(I18nGlossaryTermRuntimeBridgeError::StoreSnapshotMissing);
        };

        let mut diag_count = 0_usize;
        if let Some(ref recovery) = recovery_report {
            self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
            diag_count = diag_count.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                I18nGlossaryTermDiagnosticSeverity::Warning,
                I18nGlossaryTermDiagnosticCode::StoreRecovered,
                Some(store_snapshot.glossary_id.clone()),
                format!(
                    "recovered store active snapshot from {:?} (quarantined={})",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
            self.record_event(
                tx_seq,
                I18nGlossaryTermEventKind::StoreRecoveredOnLoad,
                Some(store_snapshot.glossary_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                format!(
                    "store recovered via {:?} with {} quarantined files",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
        }

        let target_manifest = match self.validate_and_project_store_snapshot(&store_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    I18nGlossaryTermTxKind::LoadFromStore,
                    Some(store_snapshot.glossary_id.clone()),
                    Some(store_snapshot.snapshot_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let (next_manifest, verification_report, rollback_plan) =
            if self.active_manifest.glossary_id == target_manifest.glossary_id
                && self.active_manifest.base_locale == target_manifest.base_locale
            {
                let patch = match plan_i18n_glossary_term_delta(
                    &self.active_manifest,
                    &target_manifest,
                    store_snapshot.snapshot_seq.max(1),
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        let wrapped = wrap_delta_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            I18nGlossaryTermTxKind::LoadFromStore,
                            Some(store_snapshot.glossary_id.clone()),
                            Some(store_snapshot.snapshot_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                };
                match apply_i18n_glossary_term_delta_cloned_with_options(
                    &self.active_manifest,
                    &patch,
                    &GlossaryTermDeltaPreflightOptions::for_rollback(),
                ) {
                    Ok((applied, outcome)) => {
                        (applied, Some(outcome.verification), Some(outcome.rollback))
                    }
                    Err(err) => {
                        let wrapped = wrap_delta_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            I18nGlossaryTermTxKind::LoadFromStore,
                            Some(store_snapshot.glossary_id.clone()),
                            Some(store_snapshot.snapshot_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                }
            } else {
                (target_manifest, None, None)
            };

        let glossary_id = store_snapshot.glossary_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let next_digest_hex = next_manifest.manifest_digest_hex();
        let base_locale = next_manifest.base_locale.clone();

        self.push_rollback_record(I18nGlossaryRollbackRecord {
            plan: rollback_plan,
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            glossary_id: glossary_id.clone(),
        });
        self.active_manifest = next_manifest;
        self.active_store_snapshot = Some(store_snapshot);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.store_loads = self.stats.store_loads.saturating_add(1);

        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::StoreSnapshotLoaded,
            Some(glossary_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "loaded store snapshot seq={store_seq} glossary_id=`{glossary_id}` ({active_term_count} terms, {active_rule_count} rules)"
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::LoadFromStore,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: Some(store_seq),
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: diag_count,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: I18nGlossaryTermTxKind::LoadFromStore,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale,
            store_snapshot_seq: Some(store_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report,
            recovery_report,
            tx_digest_blake3,
        })
    }

    pub fn apply_glossary_patch(
        &mut self,
        patch: &GlossaryTermDeltaPatch,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        self.apply_glossary_patch_with_fault(patch, I18nGlossaryTermHotSwapFault::None)
    }

    pub fn apply_glossary_patch_with_fault(
        &mut self,
        patch: &GlossaryTermDeltaPatch,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        self.execute_glossary_patch_tx(
            I18nGlossaryTermTxKind::HotSwapPatch,
            patch,
            None,
            None,
            fault,
        )
    }

    pub fn apply_target_manifest(
        &mut self,
        target: &GlossaryTermManifest,
        logical_patch_version: u64,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        self.apply_target_manifest_with_fault(
            target,
            logical_patch_version,
            I18nGlossaryTermHotSwapFault::None,
        )
    }

    pub fn apply_target_manifest_with_fault(
        &mut self,
        target: &GlossaryTermManifest,
        logical_patch_version: u64,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if let Err(err) = verify_manifest_integrity(target, "hot_swap_target_manifest") {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::HotSwapTargetManifest,
                Some(target.glossary_id.clone()),
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        if let Err(err) = check_manifest_limits(target, &self.policy) {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::HotSwapTargetManifest,
                Some(target.glossary_id.clone()),
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let patch = match plan_i18n_glossary_term_delta(
            &self.active_manifest,
            target,
            logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = wrap_delta_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    I18nGlossaryTermTxKind::HotSwapTargetManifest,
                    Some(target.glossary_id.clone()),
                    None,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_glossary_patch_tx(
            I18nGlossaryTermTxKind::HotSwapTargetManifest,
            &patch,
            None,
            None,
            fault,
        )
    }

    pub fn apply_store_snapshot(
        &mut self,
        store_snapshot: I18nGlossaryTermSnapshot,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        self.execute_store_snapshot_tx(store_snapshot, None, fault)
    }

    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &I18nGlossaryTermStore,
        store_snapshot: I18nGlossaryTermSnapshot,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            let prev_digest_hex = self.active_manifest.manifest_digest_hex();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = I18nGlossaryTermRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "persist_and_apply_store_snapshot",
            };
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                Some(store_snapshot.glossary_id),
                Some(store_snapshot.snapshot_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }
        self.execute_store_snapshot_tx(store_snapshot, Some(store), fault)
    }

    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let Some(record) = self.rollback_stack.last().cloned() else {
            self.record_diagnostic(
                tx_seq,
                I18nGlossaryTermDiagnosticSeverity::Error,
                I18nGlossaryTermDiagnosticCode::RollbackUnavailable,
                None,
                String::from("rollback stack is empty"),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: I18nGlossaryTermTxKind::RollbackLastTx,
                status: I18nGlossaryTermTxStatus::Rejected,
                glossary_id: Some(self.active_manifest.glossary_id.clone()),
                store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_term_count: self.active_manifest.terms.len(),
                active_rule_count: self.active_manifest.rules.len(),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(I18nGlossaryTermRuntimeBridgeError::NoRollbackAvailable);
        };

        let (restored_manifest, verification_report) = match &record.plan {
            Some(plan) => {
                match apply_i18n_glossary_term_delta_rollback_cloned(&self.active_manifest, plan) {
                    Ok((restored, report)) => (restored, Some(report)),
                    Err(err) => {
                        let wrapped = wrap_delta_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            I18nGlossaryTermTxKind::RollbackLastTx,
                            Some(record.glossary_id.clone()),
                            record
                                .previous_store_snapshot
                                .as_ref()
                                .map(|s| s.snapshot_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                }
            }
            None => {
                if let Err(err) = verify_manifest_integrity(
                    &record.previous_manifest,
                    "rollback_previous_manifest",
                ) {
                    self.record_rejection_for_error(
                        tx_seq,
                        I18nGlossaryTermTxKind::RollbackLastTx,
                        Some(record.glossary_id.clone()),
                        record
                            .previous_store_snapshot
                            .as_ref()
                            .map(|s| s.snapshot_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
                (record.previous_manifest.clone(), None)
            }
        };

        let _ = self.rollback_stack.pop();
        let next_digest_hex = restored_manifest.manifest_digest_hex();
        let glossary_id = restored_manifest.glossary_id.clone();
        let base_locale = restored_manifest.base_locale.clone();

        self.active_manifest = restored_manifest;
        self.active_store_snapshot = record.previous_store_snapshot;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::RollbackCommitted,
            Some(glossary_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back last transaction to manifest digest {next_digest_hex}"),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::RollbackLastTx,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: store_seq,
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: I18nGlossaryTermTxKind::RollbackLastTx,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn rollback_to_store_sequence(
        &mut self,
        store: &I18nGlossaryTermStore,
        target_seq: u64,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = I18nGlossaryTermRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_sequence",
            };
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::RollbackToStoreSequence,
                None,
                Some(target_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match store.load_history_sequence(target_seq) {
            Ok(snap) => snap,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = I18nGlossaryTermRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    I18nGlossaryTermTxKind::RollbackToStoreSequence,
                    None,
                    Some(target_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_store_rollback_tx(
            store,
            target_snapshot,
            I18nGlossaryTermTxKind::RollbackToStoreSequence,
            fault,
            |s, snap, store_fault| {
                s.rollback_to_sequence_with_fault(snap.snapshot_seq, store_fault)
            },
        )
    }

    pub fn rollback_to_store_glossary_id(
        &mut self,
        store: &I18nGlossaryTermStore,
        glossary_id: &str,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = I18nGlossaryTermRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_glossary_id",
            };
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::RollbackToStoreGlossaryId,
                Some(glossary_id.to_owned()),
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match store.load_history_by_glossary_id(glossary_id) {
            Ok(snap) => snap,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = I18nGlossaryTermRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    I18nGlossaryTermTxKind::RollbackToStoreGlossaryId,
                    Some(glossary_id.to_owned()),
                    None,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_store_rollback_tx(
            store,
            target_snapshot,
            I18nGlossaryTermTxKind::RollbackToStoreGlossaryId,
            fault,
            |s, snap, store_fault| {
                s.rollback_to_glossary_id_with_fault(&snap.glossary_id, store_fault)
            },
        )
    }

    pub fn enter_pie_session(&mut self) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(I18nGlossaryTermRuntimeBridgeError::PieSessionAlreadyActive);
        }
        self.capture_pie_snapshot();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.pie_sessions_entered = self.stats.pie_sessions_entered.saturating_add(1);
        let digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let glossary_id = self.active_manifest.glossary_id.clone();
        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::PieSessionEntered,
            Some(glossary_id.clone()),
            &digest_hex,
            &digest_hex,
            String::from("entered isolated PIE session"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::PieEnter,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id),
            store_snapshot_seq: store_seq,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();
        Ok(())
    }

    pub fn exit_pie_session(&mut self) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(I18nGlossaryTermRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(())
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> I18nGlossaryTermRuntimeSnapshot {
        let mut active_terms = BTreeMap::new();
        for (term_id, entry) in &self.active_manifest.terms {
            active_terms.insert(
                term_id.clone(),
                I18nGlossaryActiveTermSummary {
                    term_id: entry.term_id.clone(),
                    source_locale: entry.source_locale.clone(),
                    source_text: entry.source_text.clone(),
                    lock_policy: entry.lock_policy.as_str().to_owned(),
                    target_translations: entry.target_translations.clone(),
                    forbidden_terms: entry.forbidden_terms.clone(),
                    ambiguous_terms: entry.ambiguous_terms.clone(),
                    domain_tags: entry.domain_tags.clone(),
                },
            );
        }

        let mut active_rules = BTreeMap::new();
        for (rule_id, rule) in &self.active_manifest.rules {
            active_rules.insert(
                rule_id.clone(),
                I18nGlossaryActiveRuleSummary {
                    rule_id: rule.rule_id.clone(),
                    kind: rule.kind.as_str().to_owned(),
                    severity: rule.severity.as_str().to_owned(),
                    enabled: rule.enabled,
                    target_locales: rule.target_locales.clone(),
                    domain_tags: rule.domain_tags.clone(),
                },
            );
        }

        let mut snapshot = I18nGlossaryTermRuntimeSnapshot {
            schema_version: I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            pie_session_active: self.is_pie_session_active(),
            active_glossary_id: self.active_manifest.glossary_id.clone(),
            active_base_locale: self.active_manifest.base_locale.clone(),
            active_manifest_digest_hex: self.active_manifest.manifest_digest_hex(),
            active_store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            active_store_glossary_id: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.glossary_id.clone()),
            active_store_content_digest_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            active_terms,
            active_rules,
            rollback_stack_depth: self.rollback_stack.len(),
            policy: self.policy.clone(),
            stats: self.stats,
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3();
        snapshot
    }

    fn execute_store_snapshot_tx(
        &mut self,
        store_snapshot: I18nGlossaryTermSnapshot,
        persist_store: Option<&I18nGlossaryTermStore>,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let glossary_id = store_snapshot.glossary_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();

        let target_manifest = match self.validate_and_project_store_snapshot(&store_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                self.record_rejection_for_error(
                    tx_seq,
                    I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                    Some(glossary_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        if self.active_manifest.glossary_id == target_manifest.glossary_id
            && self.active_manifest.base_locale == target_manifest.base_locale
        {
            let patch = match plan_i18n_glossary_term_delta(
                &self.active_manifest,
                &target_manifest,
                store_seq.max(1),
            ) {
                Ok(p) => p,
                Err(err) => {
                    let tx_seq = self.next_tx_seq();
                    self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                    let wrapped = wrap_delta_error(err);
                    self.record_rejection_for_error(
                        tx_seq,
                        I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                        Some(glossary_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };
            return self.execute_glossary_patch_tx(
                I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                &patch,
                Some(store_snapshot),
                persist_store,
                fault,
            );
        }

        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        if let Err(err) = check_cross_glossary_locked_terms(
            &self.active_manifest,
            &target_manifest,
            &self.policy.to_preflight_options(),
        ) {
            self.record_rejection_for_error(
                tx_seq,
                I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                Some(glossary_id),
                Some(store_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        if let Some(store) = persist_store {
            let store_fault = match fault {
                I18nGlossaryTermHotSwapFault::FailDuringStorePersist(injected) => injected,
                _ => I18nGlossaryTermFaultInjection::None,
            };
            if let Err(err) = store.save_snapshot_with_fault(&store_snapshot, store_fault) {
                self.record_store_persist_rollback(
                    tx_seq,
                    I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                    Some(glossary_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(I18nGlossaryTermRuntimeBridgeError::Store(err));
            }
        }

        if matches!(fault, I18nGlossaryTermHotSwapFault::FailBeforeCommit) {
            let reason = String::from("injected fault before runtime hot-swap commit");
            self.record_injected_fault_rollback(
                tx_seq,
                I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
                Some(glossary_id),
                Some(store_seq),
                &prev_digest_hex,
                &reason,
            );
            return Err(I18nGlossaryTermRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let next_digest_hex = target_manifest.manifest_digest_hex();
        let base_locale = target_manifest.base_locale.clone();
        self.push_rollback_record(I18nGlossaryRollbackRecord {
            plan: None,
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            glossary_id: glossary_id.clone(),
        });
        self.active_manifest = target_manifest;
        self.active_store_snapshot = Some(store_snapshot);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_hot_swaps = self.stats.committed_hot_swaps.saturating_add(1);

        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapCommitted,
            Some(glossary_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "committed cross-glossary store hot-swap (generation={}, glossary_id=`{glossary_id}`, terms={active_term_count})",
                self.runtime_generation
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: Some(store_seq),
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: I18nGlossaryTermTxKind::HotSwapStoreSnapshot,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale,
            store_snapshot_seq: Some(store_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report: None,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn execute_glossary_patch_tx(
        &mut self,
        kind: I18nGlossaryTermTxKind,
        patch: &GlossaryTermDeltaPatch,
        store_snapshot: Option<I18nGlossaryTermSnapshot>,
        persist_store: Option<&I18nGlossaryTermStore>,
        fault: I18nGlossaryTermHotSwapFault,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let glossary_id = store_snapshot
            .as_ref()
            .map(|s| s.glossary_id.clone())
            .unwrap_or_else(|| patch.target_glossary_id.clone());
        let store_seq = store_snapshot.as_ref().map(|s| s.snapshot_seq);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        if let Err(err) = verify_glossary_patch_integrity(patch) {
            self.record_rejection_for_error(
                tx_seq,
                kind,
                Some(glossary_id),
                store_seq,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let options = self.policy.to_preflight_options();
        let diag_report =
            diagnose_i18n_glossary_term_delta_with_options(&self.active_manifest, patch, &options);
        if diag_report.has_errors() {
            let mut diag_count = 0_usize;
            for diag in &diag_report.diagnostics {
                let sev = match diag.severity {
                    GlossaryTermDeltaDiagnosticSeverity::Info => {
                        I18nGlossaryTermDiagnosticSeverity::Info
                    }
                    GlossaryTermDeltaDiagnosticSeverity::Warning => {
                        I18nGlossaryTermDiagnosticSeverity::Warning
                    }
                    GlossaryTermDeltaDiagnosticSeverity::Error => {
                        I18nGlossaryTermDiagnosticSeverity::Error
                    }
                };
                self.record_diagnostic(
                    tx_seq,
                    sev,
                    map_delta_diag_code(diag.code),
                    Some(diag.subject.clone()),
                    diag.detail.clone(),
                );
                diag_count = diag_count.saturating_add(1);
            }
            let first = diag_report
                .diagnostics
                .iter()
                .find(|diag| diag.severity == GlossaryTermDeltaDiagnosticSeverity::Error);
            let (first_code, first_detail) = match first {
                Some(diag) => (diag.code, diag.detail.clone()),
                None => (
                    GlossaryTermDeltaDiagnosticCode::InvalidDeltaEntry,
                    String::from("preflight failed without error diagnostic"),
                ),
            };
            self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
            self.record_event(
                tx_seq,
                I18nGlossaryTermEventKind::HotSwapRejected,
                Some(glossary_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                format!("preflight rejected ({first_code:?}): {first_detail}"),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind,
                status: I18nGlossaryTermTxStatus::Rejected,
                glossary_id: Some(glossary_id),
                store_snapshot_seq: store_seq,
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_term_count: self.active_manifest.terms.len(),
                active_rule_count: self.active_manifest.rules.len(),
                diagnostic_count: diag_count,
            });
            self.recompute_state_digest();
            return Err(
                I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                    code: first_code,
                    error_count: diag_report.summary.error_count,
                    first_detail,
                },
            );
        }

        let (next_manifest, apply_outcome) =
            match apply_i18n_glossary_term_delta_cloned_with_options(
                &self.active_manifest,
                patch,
                &options,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let wrapped = wrap_delta_error(err);
                    self.record_rejection_for_error(
                        tx_seq,
                        kind,
                        Some(glossary_id),
                        store_seq,
                        &prev_digest_hex,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };

        if let Err(err) = check_manifest_limits(&next_manifest, &self.policy) {
            self.record_rejection_for_error(
                tx_seq,
                kind,
                Some(glossary_id),
                store_seq,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        if let (Some(store), Some(snap)) = (persist_store, &store_snapshot) {
            let store_fault = match fault {
                I18nGlossaryTermHotSwapFault::FailDuringStorePersist(injected) => injected,
                _ => I18nGlossaryTermFaultInjection::None,
            };
            if let Err(err) = store.save_snapshot_with_fault(snap, store_fault) {
                self.record_store_persist_rollback(
                    tx_seq,
                    kind,
                    Some(glossary_id),
                    store_seq,
                    &prev_digest_hex,
                    &err,
                );
                return Err(I18nGlossaryTermRuntimeBridgeError::Store(err));
            }
        }

        if matches!(fault, I18nGlossaryTermHotSwapFault::FailBeforeCommit) {
            let reason = String::from("injected fault before runtime hot-swap commit");
            self.record_injected_fault_rollback(
                tx_seq,
                kind,
                Some(glossary_id),
                store_seq,
                &prev_digest_hex,
                &reason,
            );
            return Err(I18nGlossaryTermRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let is_noop = patch.is_no_op() && store_snapshot.is_none();
        if is_noop {
            self.stats.noop_hot_swaps = self.stats.noop_hot_swaps.saturating_add(1);
            let active_term_count = self.active_manifest.terms.len();
            let active_rule_count = self.active_manifest.rules.len();
            self.record_event(
                tx_seq,
                I18nGlossaryTermEventKind::HotSwapNoOp,
                Some(glossary_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                String::from("hot-swap patch produced no state change"),
            );
            let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                tx_seq,
                kind,
                status: I18nGlossaryTermTxStatus::NoOp,
                glossary_id: Some(glossary_id.clone()),
                store_snapshot_seq: store_seq,
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_term_count,
                active_rule_count,
                diagnostic_count: 0,
            });
            self.recompute_state_digest();
            return Ok(I18nGlossaryTermTxOutcome {
                tx_seq,
                runtime_generation: self.runtime_generation,
                kind,
                status: I18nGlossaryTermTxStatus::NoOp,
                glossary_id,
                base_locale: self.active_manifest.base_locale.clone(),
                store_snapshot_seq: store_seq,
                previous_manifest_digest_hex: prev_digest_hex.clone(),
                current_manifest_digest_hex: prev_digest_hex,
                active_term_count,
                active_rule_count,
                rollback_available: !self.rollback_stack.is_empty(),
                verification_report: Some(apply_outcome.verification),
                recovery_report: None,
                tx_digest_blake3,
            });
        }

        let next_digest_hex = next_manifest.manifest_digest_hex();
        let base_locale = next_manifest.base_locale.clone();
        self.push_rollback_record(I18nGlossaryRollbackRecord {
            plan: Some(apply_outcome.rollback),
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            glossary_id: glossary_id.clone(),
        });
        self.active_manifest = next_manifest;
        if let Some(snap) = store_snapshot {
            self.active_store_snapshot = Some(snap);
        }
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_hot_swaps = self.stats.committed_hot_swaps.saturating_add(1);

        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapCommitted,
            Some(glossary_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "committed hot-swap transaction (generation={}, active_terms={active_term_count}, active_rules={active_rule_count})",
                self.runtime_generation
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: store_seq,
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report: Some(apply_outcome.verification),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn execute_store_rollback_tx<F>(
        &mut self,
        store: &I18nGlossaryTermStore,
        target_snapshot: I18nGlossaryTermSnapshot,
        kind: I18nGlossaryTermTxKind,
        fault: I18nGlossaryTermHotSwapFault,
        store_rollback_fn: F,
    ) -> Result<I18nGlossaryTermTxOutcome, I18nGlossaryTermRuntimeBridgeError>
    where
        F: FnOnce(
            &I18nGlossaryTermStore,
            &I18nGlossaryTermSnapshot,
            I18nGlossaryTermFaultInjection,
        ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError>,
    {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let glossary_id = target_snapshot.glossary_id.clone();
        let store_seq = target_snapshot.snapshot_seq;
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let target_manifest = match self.validate_and_project_store_snapshot(&target_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(glossary_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let (next_manifest, verification_report, rollback_plan) =
            if self.active_manifest.glossary_id == target_manifest.glossary_id
                && self.active_manifest.base_locale == target_manifest.base_locale
            {
                let patch = match plan_i18n_glossary_term_delta(
                    &self.active_manifest,
                    &target_manifest,
                    store_seq.max(1),
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        let wrapped = wrap_delta_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            kind,
                            Some(glossary_id),
                            Some(store_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                };
                match apply_i18n_glossary_term_delta_cloned_with_options(
                    &self.active_manifest,
                    &patch,
                    &GlossaryTermDeltaPreflightOptions::for_rollback(),
                ) {
                    Ok((applied, outcome)) => {
                        (applied, Some(outcome.verification), Some(outcome.rollback))
                    }
                    Err(err) => {
                        let wrapped = wrap_delta_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            kind,
                            Some(glossary_id),
                            Some(store_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                }
            } else {
                (target_manifest, None, None)
            };

        let store_fault = match fault {
            I18nGlossaryTermHotSwapFault::FailDuringStorePersist(injected) => injected,
            _ => I18nGlossaryTermFaultInjection::None,
        };
        if let Err(err) = store_rollback_fn(store, &target_snapshot, store_fault) {
            self.record_store_persist_rollback(
                tx_seq,
                kind,
                Some(glossary_id),
                Some(store_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(I18nGlossaryTermRuntimeBridgeError::Store(err));
        }

        if matches!(fault, I18nGlossaryTermHotSwapFault::FailBeforeCommit) {
            let reason = String::from("injected fault before store rollback commit");
            self.record_injected_fault_rollback(
                tx_seq,
                kind,
                Some(glossary_id),
                Some(store_seq),
                &prev_digest_hex,
                &reason,
            );
            return Err(I18nGlossaryTermRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let next_digest_hex = next_manifest.manifest_digest_hex();
        let base_locale = next_manifest.base_locale.clone();
        self.push_rollback_record(I18nGlossaryRollbackRecord {
            plan: rollback_plan,
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            glossary_id: glossary_id.clone(),
        });
        self.active_manifest = next_manifest;
        self.active_store_snapshot = Some(target_snapshot);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let active_term_count = self.active_manifest.terms.len();
        let active_rule_count = self.active_manifest.rules.len();
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::RollbackCommitted,
            Some(glossary_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back store and runtime to seq={store_seq} glossary_id=`{glossary_id}`"),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id: Some(glossary_id.clone()),
            store_snapshot_seq: Some(store_seq),
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_term_count,
            active_rule_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(I18nGlossaryTermTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: I18nGlossaryTermTxStatus::Committed,
            glossary_id,
            base_locale,
            store_snapshot_seq: Some(store_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_term_count,
            active_rule_count,
            rollback_available: !self.rollback_stack.is_empty(),
            verification_report,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn validate_and_project_store_snapshot(
        &self,
        store_snapshot: &I18nGlossaryTermSnapshot,
    ) -> Result<GlossaryTermManifest, I18nGlossaryTermRuntimeBridgeError> {
        let computed_payload = store_snapshot.compute_payload_blake3_hex();
        if computed_payload != store_snapshot.payload_blake3_hex {
            return Err(I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` payload", store_snapshot.glossary_id),
                expected_hex: store_snapshot.payload_blake3_hex.clone(),
                actual_hex: computed_payload,
            });
        }
        let computed_content = store_snapshot.compute_content_blake3_hex();
        if computed_content != store_snapshot.content_blake3_hex {
            return Err(I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` envelope", store_snapshot.glossary_id),
                expected_hex: store_snapshot.content_blake3_hex.clone(),
                actual_hex: computed_content,
            });
        }
        store_snapshot.validate()?;

        if !self
            .policy
            .compliance_gate_policy
            .allows_verdict(store_snapshot.compliance_review.verdict)
        {
            return Err(
                I18nGlossaryTermRuntimeBridgeError::ComplianceVerdictRejected {
                    glossary_id: store_snapshot.glossary_id.clone(),
                    verdict: store_snapshot.compliance_review.verdict,
                    policy: self.policy.compliance_gate_policy,
                },
            );
        }

        if self.policy.reject_blocking_violations
            && (store_snapshot.compliance_review.blocking_count > 0
                || store_snapshot.compliance_review.verdict
                    == I18nGlossaryComplianceVerdict::Rejected)
        {
            let reason = store_snapshot
                .compliance_review
                .findings
                .first()
                .cloned()
                .unwrap_or_else(|| String::from("blocking compliance violation detected"));
            return Err(
                I18nGlossaryTermRuntimeBridgeError::BlockingViolationRejected {
                    glossary_id: store_snapshot.glossary_id.clone(),
                    blocking_count: store_snapshot.compliance_review.blocking_count,
                    reason,
                },
            );
        }

        let manifest = project_store_snapshot_to_manifest(store_snapshot)?;
        check_manifest_limits(&manifest, &self.policy)?;
        Ok(manifest)
    }

    fn record_store_load_error(
        &mut self,
        tx_seq: u64,
        prev_digest_hex: &str,
        mode: &str,
        err: &I18nGlossaryTermStoreError,
    ) {
        let diag_code = map_store_error_to_diag_code(err);
        self.record_diagnostic(
            tx_seq,
            I18nGlossaryTermDiagnosticSeverity::Error,
            diag_code,
            None,
            err.to_string(),
        );
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapRejected,
            None,
            prev_digest_hex,
            prev_digest_hex,
            format!("{mode} store load failed: {err}"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nGlossaryTermTxKind::LoadFromStore,
            status: I18nGlossaryTermTxStatus::Rejected,
            glossary_id: None,
            store_snapshot_seq: None,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_term_count: self.active_manifest.terms.len(),
            active_rule_count: self.active_manifest.rules.len(),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_store_persist_rollback(
        &mut self,
        tx_seq: u64,
        kind: I18nGlossaryTermTxKind,
        glossary_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        err: &I18nGlossaryTermStoreError,
    ) {
        self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
        let diag_code = if matches!(
            err,
            I18nGlossaryTermStoreError::RolledBack { .. }
                | I18nGlossaryTermStoreError::CrashSimulated { .. }
        ) {
            I18nGlossaryTermDiagnosticCode::FaultInjectedRollback
        } else {
            map_store_error_to_diag_code(err)
        };
        self.record_diagnostic(
            tx_seq,
            I18nGlossaryTermDiagnosticSeverity::Error,
            diag_code,
            glossary_id.clone(),
            format!("store operation failed, runtime state rolled back: {err}"),
        );
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapRolledBack,
            glossary_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            format!("rolled back transaction after store error: {err}"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nGlossaryTermTxStatus::RolledBack,
            glossary_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_term_count: self.active_manifest.terms.len(),
            active_rule_count: self.active_manifest.rules.len(),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_injected_fault_rollback(
        &mut self,
        tx_seq: u64,
        kind: I18nGlossaryTermTxKind,
        glossary_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        reason: &str,
    ) {
        self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            I18nGlossaryTermDiagnosticSeverity::Error,
            I18nGlossaryTermDiagnosticCode::FaultInjectedRollback,
            glossary_id.clone(),
            reason.to_owned(),
        );
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapRolledBack,
            glossary_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            reason.to_owned(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nGlossaryTermTxStatus::RolledBack,
            glossary_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_term_count: self.active_manifest.terms.len(),
            active_rule_count: self.active_manifest.rules.len(),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_rejection_for_error(
        &mut self,
        tx_seq: u64,
        kind: I18nGlossaryTermTxKind,
        glossary_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        err: &I18nGlossaryTermRuntimeBridgeError,
    ) {
        self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
        let (code, subject) = match err {
            I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot { context, .. } => (
                I18nGlossaryTermDiagnosticCode::TamperDetected,
                Some(context.clone()),
            ),
            I18nGlossaryTermRuntimeBridgeError::ComplianceVerdictRejected {
                glossary_id, ..
            } => (
                I18nGlossaryTermDiagnosticCode::ComplianceVerdictRejected,
                Some(glossary_id.clone()),
            ),
            I18nGlossaryTermRuntimeBridgeError::BlockingViolationRejected {
                glossary_id, ..
            } => (
                I18nGlossaryTermDiagnosticCode::BlockingViolationRejected,
                Some(glossary_id.clone()),
            ),
            I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected { code, .. } => {
                (map_delta_diag_code(*code), glossary_id.clone())
            }
            I18nGlossaryTermRuntimeBridgeError::StoreWriteBlockedInPie { operation } => (
                I18nGlossaryTermDiagnosticCode::PieStoreWriteBlocked,
                Some((*operation).to_owned()),
            ),
            I18nGlossaryTermRuntimeBridgeError::Store(store_err) => {
                (map_store_error_to_diag_code(store_err), glossary_id.clone())
            }
            I18nGlossaryTermRuntimeBridgeError::DeltaPatch(delta_err) => {
                (map_delta_error_to_diag_code(delta_err), glossary_id.clone())
            }
            I18nGlossaryTermRuntimeBridgeError::InvalidPolicy { .. } => {
                (I18nGlossaryTermDiagnosticCode::InvalidPolicy, None)
            }
            _ => (I18nGlossaryTermDiagnosticCode::InvalidPayload, None),
        };
        self.record_diagnostic(
            tx_seq,
            I18nGlossaryTermDiagnosticSeverity::Error,
            code,
            subject,
            err.to_string(),
        );
        self.record_event(
            tx_seq,
            I18nGlossaryTermEventKind::HotSwapRejected,
            glossary_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            err.to_string(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nGlossaryTermTxStatus::Rejected,
            glossary_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_term_count: self.active_manifest.terms.len(),
            active_rule_count: self.active_manifest.rules.len(),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.tx_sequence
    }

    fn push_rollback_record(&mut self, record: I18nGlossaryRollbackRecord) {
        self.rollback_stack.push(record);
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: I18nGlossaryTermEventKind,
        glossary_id: Option<String>,
        from_digest: &str,
        to_digest: &str,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(I18nGlossaryTermRuntimeEvent {
            event_seq: self.event_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            kind,
            glossary_id,
            from_manifest_digest_hex: from_digest.to_owned(),
            to_manifest_digest_hex: to_digest.to_owned(),
            detail,
        });
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
    }

    fn record_diagnostic(
        &mut self,
        tx_seq: u64,
        severity: I18nGlossaryTermDiagnosticSeverity,
        code: I18nGlossaryTermDiagnosticCode,
        subject: Option<String>,
        detail: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(I18nGlossaryTermRuntimeDiagnostic {
            diag_seq: self.diagnostic_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            severity,
            code,
            subject,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn record_history(&mut self, input: HistoryRecordInput<'_>) -> [u8; 32] {
        let tx_digest_blake3 = compute_tx_digest(self.runtime_generation, &input);
        self.history.push(I18nGlossaryTermTxHistoryEntry {
            tx_seq: input.tx_seq,
            runtime_generation: self.runtime_generation,
            kind: input.kind,
            status: input.status,
            glossary_id: input.glossary_id,
            store_snapshot_seq: input.store_snapshot_seq,
            from_manifest_digest_hex: input.from_digest.to_owned(),
            to_manifest_digest_hex: input.to_digest.to_owned(),
            active_term_count: input.active_term_count,
            active_rule_count: input.active_rule_count,
            diagnostic_count: input.diagnostic_count,
            tx_digest_blake3,
        });
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        tx_digest_blake3
    }

    fn trim_buffers_to_policy(&mut self) {
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_GLOSSARY_TERM_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_snapshot.is_some());
        hasher.write_str(&self.active_manifest.glossary_id);
        hasher.write_str(&self.active_manifest.base_locale);
        hasher.write_bytes(&self.active_manifest.manifest_digest_blake3);
        hash_opt_u64(
            &mut hasher,
            self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.glossary_id.as_str()),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.as_str()),
        );
        hasher.write_u64(self.rollback_stack.len() as u64);
        for rec in &self.rollback_stack {
            hasher.write_str(&rec.glossary_id);
            hasher.write_bytes(&rec.previous_manifest.manifest_digest_blake3);
            match &rec.plan {
                Some(plan) => {
                    hasher.write_bool(true);
                    hasher.write_bytes(&plan.rollback_digest_blake3);
                }
                None => hasher.write_bool(false),
            }
        }
        hash_policy(&mut hasher, &self.policy);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            hash_event_entry(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for I18nGlossaryTermRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nGlossaryPieSnapshot {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            policy: self.policy.clone(),
            active_manifest: self.active_manifest.clone(),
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
            self.active_manifest = saved.active_manifest.clone();
            self.active_store_snapshot = saved.active_store_snapshot.clone();
            self.rollback_stack = saved.rollback_stack.clone();
            self.stats = saved.stats;
            self.history = saved.history.clone();
            self.events = saved.events.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.event_sequence = saved.event_sequence;
            self.diagnostic_sequence = saved.diagnostic_sequence;
            self.policy = saved.policy;
            self.active_manifest = saved.active_manifest;
            self.active_store_snapshot = saved.active_store_snapshot;
            self.rollback_stack = saved.rollback_stack;
            self.stats = saved.stats;
            self.history = saved.history;
            self.events = saved.events;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

fn verify_manifest_integrity(
    manifest: &GlossaryTermManifest,
    context: &str,
) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
    if !manifest.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = manifest.compute_digest_blake3_into(&mut scratch);
        return Err(I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot {
            context: context.to_owned(),
            expected_hex: manifest.manifest_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    manifest.validate_integrity().map_err(wrap_delta_error)?;
    Ok(())
}

fn verify_glossary_patch_integrity(
    patch: &GlossaryTermDeltaPatch,
) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
    if !patch.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = patch.compute_digest_blake3_into(&mut scratch);
        return Err(I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot {
            context: String::from("hot_swap_glossary_patch"),
            expected_hex: patch.patch_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    patch.validate_integrity().map_err(wrap_delta_error)?;
    Ok(())
}

fn check_manifest_limits(
    manifest: &GlossaryTermManifest,
    policy: &I18nGlossaryTermRuntimePolicy,
) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
    if manifest.terms.len() > policy.max_active_terms {
        return Err(
            I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                code: GlossaryTermDeltaDiagnosticCode::LimitExceeded,
                error_count: 1,
                first_detail: format!(
                    "glossary manifest has {} active terms, exceeding max_active_terms {}",
                    manifest.terms.len(),
                    policy.max_active_terms
                ),
            },
        );
    }
    if manifest.rules.len() > policy.max_active_rules {
        return Err(
            I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                code: GlossaryTermDeltaDiagnosticCode::LimitExceeded,
                error_count: 1,
                first_detail: format!(
                    "glossary manifest has {} active rules, exceeding max_active_rules {}",
                    manifest.rules.len(),
                    policy.max_active_rules
                ),
            },
        );
    }
    Ok(())
}

fn check_cross_glossary_locked_terms(
    current: &GlossaryTermManifest,
    target: &GlossaryTermManifest,
    options: &GlossaryTermDeltaPreflightOptions,
) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
    if options.allow_locked_term_mutation {
        return Ok(());
    }
    for (term_id, existing) in &current.terms {
        if !existing.lock_policy.is_locked() {
            continue;
        }
        if options.approved_locked_term_ids.contains(term_id) {
            continue;
        }
        match target.terms.get(term_id) {
            Some(next) if next == existing => {}
            Some(_) => {
                return Err(
                    I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                        code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
                        error_count: 1,
                        first_detail: format!(
                            "locked term `{term_id}` ({}) cannot be modified without explicit approval",
                            existing.lock_policy.as_str()
                        ),
                    },
                );
            }
            None => {
                return Err(
                    I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                        code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
                        error_count: 1,
                        first_detail: format!(
                            "locked term `{term_id}` ({}) cannot be removed without explicit approval",
                            existing.lock_policy.as_str()
                        ),
                    },
                );
            }
        }
    }
    Ok(())
}

fn project_store_snapshot_to_manifest(
    snapshot: &I18nGlossaryTermSnapshot,
) -> Result<GlossaryTermManifest, I18nGlossaryTermRuntimeBridgeError> {
    let mut builder = GlossaryTermManifest::builder()
        .with_glossary_id(snapshot.glossary_id.clone())
        .with_base_locale(snapshot.base_locale.clone());

    for entry in snapshot.terms.values() {
        builder = builder.add_term(convert_store_term(entry));
    }
    for rule in snapshot.rules.values() {
        builder = builder.add_rule(convert_store_rule(rule));
    }
    Ok(builder.build()?)
}

fn convert_store_term(entry: &I18nGlossaryTermEntry) -> GlossaryTermEntry {
    GlossaryTermEntry {
        term_id: entry.term_id.clone(),
        source_locale: entry.source_locale.clone(),
        source_text: entry.source_text.clone(),
        target_translations: entry.target_translations.clone(),
        lock_policy: convert_lock_policy(entry.lock_policy),
        forbidden_terms: entry.forbidden_terms.clone(),
        ambiguous_terms: entry.ambiguous_terms.clone(),
        domain_tags: entry.domain_tags.clone(),
        notes: entry.notes.clone(),
    }
}

fn convert_store_rule(rule: &I18nGlossaryConsistencyRule) -> GlossaryConsistencyRule {
    GlossaryConsistencyRule {
        rule_id: rule.rule_id.clone(),
        kind: convert_rule_kind(rule.kind),
        severity: convert_rule_severity(rule.severity),
        enabled: rule.enabled,
        target_locales: rule.target_locales.clone(),
        domain_tags: rule.domain_tags.clone(),
        description: rule.description.clone(),
    }
}

const fn convert_lock_policy(policy: I18nGlossaryLockPolicy) -> GlossaryTermLockPolicy {
    match policy {
        I18nGlossaryLockPolicy::StrictLocked => GlossaryTermLockPolicy::StrictLocked,
        I18nGlossaryLockPolicy::Preferred => GlossaryTermLockPolicy::Preferred,
        I18nGlossaryLockPolicy::DoNotTranslate => GlossaryTermLockPolicy::DoNotTranslate,
        I18nGlossaryLockPolicy::ContextualReview => GlossaryTermLockPolicy::ContextualReview,
    }
}

const fn convert_rule_kind(kind: I18nGlossaryRuleKind) -> GlossaryRuleKind {
    match kind {
        I18nGlossaryRuleKind::ExactMatch => GlossaryRuleKind::ExactMatch,
        I18nGlossaryRuleKind::ForbidTerms => GlossaryRuleKind::ForbidTerms,
        I18nGlossaryRuleKind::PreservePlaceholders => GlossaryRuleKind::PreservePlaceholders,
        I18nGlossaryRuleKind::CaseSensitivity => GlossaryRuleKind::CaseSensitivity,
        I18nGlossaryRuleKind::DoNotTranslateMatch => GlossaryRuleKind::DoNotTranslateMatch,
        I18nGlossaryRuleKind::DisambiguateAmbiguous => GlossaryRuleKind::DisambiguateAmbiguous,
    }
}

const fn convert_rule_severity(severity: I18nGlossaryRuleSeverity) -> GlossaryRuleSeverity {
    match severity {
        I18nGlossaryRuleSeverity::Info => GlossaryRuleSeverity::Info,
        I18nGlossaryRuleSeverity::Warning => GlossaryRuleSeverity::Warning,
        I18nGlossaryRuleSeverity::Error => GlossaryRuleSeverity::Error,
        I18nGlossaryRuleSeverity::Blocking => GlossaryRuleSeverity::Blocking,
    }
}

fn wrap_delta_error(err: GlossaryTermDeltaError) -> I18nGlossaryTermRuntimeBridgeError {
    match err {
        GlossaryTermDeltaError::SelfDigestMismatch {
            subject,
            expected_hex,
            actual_hex,
        } => I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot {
            context: subject.to_owned(),
            expected_hex,
            actual_hex,
        },
        GlossaryTermDeltaError::LockedTermMutationUnapproved {
            term_id,
            lock_policy,
            op,
            reason,
        } => I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
            code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
            error_count: 1,
            first_detail: format!(
                "locked term `{term_id}` ({}) cannot be {} without approval: {reason}",
                lock_policy.as_str(),
                op.as_str()
            ),
        },
        GlossaryTermDeltaError::ForbiddenTermViolation {
            term_id,
            locale,
            forbidden_term,
        } => I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
            code: GlossaryTermDeltaDiagnosticCode::ForbiddenTermViolation,
            error_count: 1,
            first_detail: format!(
                "term `{term_id}` locale `{locale}` matched forbidden term `{forbidden_term}`"
            ),
        },
        GlossaryTermDeltaError::InvalidLocale { locale, reason } => {
            I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                code: GlossaryTermDeltaDiagnosticCode::InvalidLocale,
                error_count: 1,
                first_detail: format!("invalid BCP-47 locale `{locale}`: {reason}"),
            }
        }
        other => I18nGlossaryTermRuntimeBridgeError::DeltaPatch(other),
    }
}

fn map_delta_diag_code(code: GlossaryTermDeltaDiagnosticCode) -> I18nGlossaryTermDiagnosticCode {
    match code {
        GlossaryTermDeltaDiagnosticCode::ForbiddenTermViolation => {
            I18nGlossaryTermDiagnosticCode::ForbiddenTermViolation
        }
        GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved => {
            I18nGlossaryTermDiagnosticCode::LockedTermMutationUnapproved
        }
        GlossaryTermDeltaDiagnosticCode::InvalidLocale => {
            I18nGlossaryTermDiagnosticCode::InvalidLocale
        }
        GlossaryTermDeltaDiagnosticCode::TermConflict => {
            I18nGlossaryTermDiagnosticCode::TermConflict
        }
        GlossaryTermDeltaDiagnosticCode::InvalidConsistencyRule => {
            I18nGlossaryTermDiagnosticCode::InvalidConsistencyRule
        }
        GlossaryTermDeltaDiagnosticCode::LimitExceeded => {
            I18nGlossaryTermDiagnosticCode::LimitExceeded
        }
        GlossaryTermDeltaDiagnosticCode::PreconditionDrift => {
            I18nGlossaryTermDiagnosticCode::PreconditionDrift
        }
        GlossaryTermDeltaDiagnosticCode::SelfDigestMismatch
        | GlossaryTermDeltaDiagnosticCode::BaseDigestMismatch
        | GlossaryTermDeltaDiagnosticCode::TargetDigestMismatch => {
            I18nGlossaryTermDiagnosticCode::TamperDetected
        }
        _ => I18nGlossaryTermDiagnosticCode::InvalidPayload,
    }
}

fn map_delta_error_to_diag_code(err: &GlossaryTermDeltaError) -> I18nGlossaryTermDiagnosticCode {
    match err {
        GlossaryTermDeltaError::SelfDigestMismatch { .. }
        | GlossaryTermDeltaError::BaseDigestMismatch { .. }
        | GlossaryTermDeltaError::TargetDigestMismatch { .. } => {
            I18nGlossaryTermDiagnosticCode::TamperDetected
        }
        GlossaryTermDeltaError::ForbiddenTermViolation { .. } => {
            I18nGlossaryTermDiagnosticCode::ForbiddenTermViolation
        }
        GlossaryTermDeltaError::LockedTermMutationUnapproved { .. } => {
            I18nGlossaryTermDiagnosticCode::LockedTermMutationUnapproved
        }
        GlossaryTermDeltaError::InvalidLocale { .. } => {
            I18nGlossaryTermDiagnosticCode::InvalidLocale
        }
        GlossaryTermDeltaError::TermConflict { .. } => I18nGlossaryTermDiagnosticCode::TermConflict,
        GlossaryTermDeltaError::InvalidConsistencyRule { .. } => {
            I18nGlossaryTermDiagnosticCode::InvalidConsistencyRule
        }
        GlossaryTermDeltaError::LimitExceeded { .. } => {
            I18nGlossaryTermDiagnosticCode::LimitExceeded
        }
        GlossaryTermDeltaError::PreconditionDrift { .. } => {
            I18nGlossaryTermDiagnosticCode::PreconditionDrift
        }
        _ => I18nGlossaryTermDiagnosticCode::InvalidPayload,
    }
}

fn map_store_error_to_diag_code(
    err: &I18nGlossaryTermStoreError,
) -> I18nGlossaryTermDiagnosticCode {
    match err {
        I18nGlossaryTermStoreError::IntegrityMismatch { .. }
        | I18nGlossaryTermStoreError::InvalidDigestHex { .. } => {
            I18nGlossaryTermDiagnosticCode::TamperDetected
        }
        I18nGlossaryTermStoreError::ForbiddenTermViolation { .. } => {
            I18nGlossaryTermDiagnosticCode::ForbiddenTermViolation
        }
        I18nGlossaryTermStoreError::InvalidLocale { .. } => {
            I18nGlossaryTermDiagnosticCode::InvalidLocale
        }
        I18nGlossaryTermStoreError::TermConflict { .. } => {
            I18nGlossaryTermDiagnosticCode::TermConflict
        }
        I18nGlossaryTermStoreError::InvalidConsistencyRule { .. } => {
            I18nGlossaryTermDiagnosticCode::InvalidConsistencyRule
        }
        I18nGlossaryTermStoreError::LimitExceeded { .. } => {
            I18nGlossaryTermDiagnosticCode::LimitExceeded
        }
        I18nGlossaryTermStoreError::RolledBack { .. }
        | I18nGlossaryTermStoreError::CrashSimulated { .. } => {
            I18nGlossaryTermDiagnosticCode::FaultInjectedRollback
        }
        _ => I18nGlossaryTermDiagnosticCode::StoreLoadFailed,
    }
}

fn compute_tx_digest(runtime_generation: u64, input: &HistoryRecordInput<'_>) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_BRIDGE_TX_DIGEST_DOMAIN);
    hasher.write_u64(input.tx_seq);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&[input.kind.tag(), input.status.tag()]);
    hash_opt_str(&mut hasher, input.glossary_id.as_deref());
    hash_opt_u64(&mut hasher, input.store_snapshot_seq);
    hasher.write_str(input.from_digest);
    hasher.write_str(input.to_digest);
    hasher.write_u64(input.active_term_count as u64);
    hasher.write_u64(input.active_rule_count as u64);
    hasher.write_u64(input.diagnostic_count as u64);
    hasher.finalize()
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_str(v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &I18nGlossaryTermRuntimePolicy) {
    hasher.write_bool(policy.allow_locked_term_mutation);
    hasher.write_u64(policy.approved_locked_term_ids.len() as u64);
    for id in &policy.approved_locked_term_ids {
        hasher.write_str(id);
    }
    hasher.write_u64(policy.max_active_terms as u64);
    hasher.write_u64(policy.max_active_rules as u64);
    hasher.write_bytes(&[
        policy.compliance_gate_policy.tag(),
        policy.store_load_mode.tag(),
    ]);
    hasher.write_bool(policy.reject_blocking_violations);
    hasher.write_bool(policy.reject_store_writes_during_pie);
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
    hasher.write_u64(policy.max_events_len as u64);
    hasher.write_u64(policy.max_rollback_stack_len as u64);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &I18nGlossaryTermRuntimeStats) {
    hasher.write_u64(stats.total_transactions);
    hasher.write_u64(stats.committed_hot_swaps);
    hasher.write_u64(stats.noop_hot_swaps);
    hasher.write_u64(stats.rejected_hot_swaps);
    hasher.write_u64(stats.fault_rollbacks);
    hasher.write_u64(stats.explicit_rollbacks);
    hasher.write_u64(stats.store_loads);
    hasher.write_u64(stats.store_recoveries);
    hasher.write_u64(stats.pie_sessions_entered);
    hasher.write_u64(stats.pie_sessions_exited);
    hasher.write_u64(stats.pie_resets);
}

fn hash_active_term_summary(hasher: &mut Blake3Hasher, summary: &I18nGlossaryActiveTermSummary) {
    hasher.write_str(&summary.term_id);
    hasher.write_str(&summary.source_locale);
    hasher.write_str(&summary.source_text);
    hasher.write_str(&summary.lock_policy);
    hasher.write_u64(summary.target_translations.len() as u64);
    for (locale, text) in &summary.target_translations {
        hasher.write_str(locale);
        hasher.write_str(text);
    }
    hasher.write_u64(summary.forbidden_terms.len() as u64);
    for (locale, set) in &summary.forbidden_terms {
        hasher.write_str(locale);
        hasher.write_u64(set.len() as u64);
        for item in set {
            hasher.write_str(item);
        }
    }
    hasher.write_u64(summary.ambiguous_terms.len() as u64);
    for item in &summary.ambiguous_terms {
        hasher.write_str(item);
    }
    hasher.write_u64(summary.domain_tags.len() as u64);
    for tag in &summary.domain_tags {
        hasher.write_str(tag);
    }
}

fn hash_active_rule_summary(hasher: &mut Blake3Hasher, summary: &I18nGlossaryActiveRuleSummary) {
    hasher.write_str(&summary.rule_id);
    hasher.write_str(&summary.kind);
    hasher.write_str(&summary.severity);
    hasher.write_bool(summary.enabled);
    hasher.write_u64(summary.target_locales.len() as u64);
    for locale in &summary.target_locales {
        hasher.write_str(locale);
    }
    hasher.write_u64(summary.domain_tags.len() as u64);
    for tag in &summary.domain_tags {
        hasher.write_str(tag);
    }
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &I18nGlossaryTermTxHistoryEntry) {
    hasher.write_u64(entry.tx_seq);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_bytes(&[entry.kind.tag(), entry.status.tag()]);
    hash_opt_str(hasher, entry.glossary_id.as_deref());
    hash_opt_u64(hasher, entry.store_snapshot_seq);
    hasher.write_str(&entry.from_manifest_digest_hex);
    hasher.write_str(&entry.to_manifest_digest_hex);
    hasher.write_u64(entry.active_term_count as u64);
    hasher.write_u64(entry.active_rule_count as u64);
    hasher.write_u64(entry.diagnostic_count as u64);
    hasher.write_bytes(&entry.tx_digest_blake3);
}

fn hash_event_entry(hasher: &mut Blake3Hasher, event: &I18nGlossaryTermRuntimeEvent) {
    hasher.write_u64(event.event_seq);
    hasher.write_u64(event.runtime_generation);
    hasher.write_u64(event.tx_seq);
    hasher.write_bytes(&[event.kind.tag()]);
    hash_opt_str(hasher, event.glossary_id.as_deref());
    hasher.write_str(&event.from_manifest_digest_hex);
    hasher.write_str(&event.to_manifest_digest_hex);
    hasher.write_str(&event.detail);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &I18nGlossaryTermRuntimeDiagnostic) {
    hasher.write_u64(diag.diag_seq);
    hasher.write_u64(diag.runtime_generation);
    hasher.write_u64(diag.tx_seq);
    hasher.write_bytes(&[diag.severity.tag(), diag.code.tag()]);
    hash_opt_str(hasher, diag.subject.as_deref());
    hasher.write_str(&diag.detail);
}

fn check_size_limit(bytes: usize) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
    if bytes > MAX_SERIALIZED_BYTES {
        return Err(I18nGlossaryTermRuntimeBridgeError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn parse_err(
    format: &'static str,
    message: impl Into<String>,
) -> I18nGlossaryTermRuntimeBridgeError {
    I18nGlossaryTermRuntimeBridgeError::Deserialize {
        format,
        message: message.into(),
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out, indent: 0 }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn write_str_lit(&mut self, value: &str) {
        write_escaped_string(self.out, value);
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_str_lit(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                let _ = write!(self.out, "Some({v})");
            }
            None => self.out.push_str("None"),
        }
    }

    fn finish_lf(&mut self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
}

fn write_snapshot_ron(w: &mut RonWriter<'_>, snap: &I18nGlossaryTermRuntimeSnapshot) {
    w.out.push_str("(\n");
    w.indent += 1;

    write_ron_field_u64(w, "schema_version", u64::from(snap.schema_version));
    write_ron_field_u64(w, "runtime_generation", snap.runtime_generation);
    write_ron_field_u64(w, "tx_sequence", snap.tx_sequence);
    write_ron_field_u64(w, "event_sequence", snap.event_sequence);
    write_ron_field_u64(w, "diagnostic_sequence", snap.diagnostic_sequence);
    write_ron_field_bool(w, "pie_session_active", snap.pie_session_active);
    write_ron_field_str(w, "active_glossary_id", &snap.active_glossary_id);
    write_ron_field_str(w, "active_base_locale", &snap.active_base_locale);
    write_ron_field_str(
        w,
        "active_manifest_digest_hex",
        &snap.active_manifest_digest_hex,
    );
    write_ron_field_opt_u64(
        w,
        "active_store_snapshot_seq",
        snap.active_store_snapshot_seq,
    );
    write_ron_field_opt_str(
        w,
        "active_store_glossary_id",
        snap.active_store_glossary_id.as_deref(),
    );
    write_ron_field_opt_str(
        w,
        "active_store_content_digest_hex",
        snap.active_store_content_digest_hex.as_deref(),
    );

    w.write_indent();
    w.out.push_str("active_terms: {");
    if snap.active_terms.is_empty() {
        w.out.push_str("},\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for (term_id, summary) in &snap.active_terms {
            w.write_indent();
            w.write_str_lit(term_id);
            w.out.push_str(": (\n");
            w.indent += 1;
            write_ron_field_str(w, "term_id", &summary.term_id);
            write_ron_field_str(w, "source_locale", &summary.source_locale);
            write_ron_field_str(w, "source_text", &summary.source_text);
            write_ron_field_str(w, "lock_policy", &summary.lock_policy);
            write_ron_field_str_map(w, "target_translations", &summary.target_translations);
            write_ron_field_str_set_map(w, "forbidden_terms", &summary.forbidden_terms);
            write_ron_field_str_set(w, "ambiguous_terms", &summary.ambiguous_terms);
            write_ron_field_str_set(w, "domain_tags", &summary.domain_tags);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("},\n");
    }

    w.write_indent();
    w.out.push_str("active_rules: {");
    if snap.active_rules.is_empty() {
        w.out.push_str("},\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for (rule_id, summary) in &snap.active_rules {
            w.write_indent();
            w.write_str_lit(rule_id);
            w.out.push_str(": (\n");
            w.indent += 1;
            write_ron_field_str(w, "rule_id", &summary.rule_id);
            write_ron_field_str(w, "kind", &summary.kind);
            write_ron_field_str(w, "severity", &summary.severity);
            write_ron_field_bool(w, "enabled", summary.enabled);
            write_ron_field_str_set(w, "target_locales", &summary.target_locales);
            write_ron_field_str_set(w, "domain_tags", &summary.domain_tags);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("},\n");
    }

    write_ron_field_u64(w, "rollback_stack_depth", snap.rollback_stack_depth as u64);

    w.write_indent();
    w.out.push_str("policy: (\n");
    w.indent += 1;
    write_ron_field_bool(
        w,
        "allow_locked_term_mutation",
        snap.policy.allow_locked_term_mutation,
    );
    write_ron_field_str_set(
        w,
        "approved_locked_term_ids",
        &snap.policy.approved_locked_term_ids,
    );
    write_ron_field_u64(w, "max_active_terms", snap.policy.max_active_terms as u64);
    write_ron_field_u64(w, "max_active_rules", snap.policy.max_active_rules as u64);
    write_ron_field_str(
        w,
        "compliance_gate_policy",
        snap.policy.compliance_gate_policy.as_str(),
    );
    write_ron_field_bool(
        w,
        "reject_blocking_violations",
        snap.policy.reject_blocking_violations,
    );
    write_ron_field_bool(
        w,
        "reject_store_writes_during_pie",
        snap.policy.reject_store_writes_during_pie,
    );
    write_ron_field_str(w, "store_load_mode", snap.policy.store_load_mode.as_str());
    write_ron_field_u64(w, "max_history_len", snap.policy.max_history_len as u64);
    write_ron_field_u64(
        w,
        "max_diagnostics_len",
        snap.policy.max_diagnostics_len as u64,
    );
    write_ron_field_u64(w, "max_events_len", snap.policy.max_events_len as u64);
    write_ron_field_u64(
        w,
        "max_rollback_stack_len",
        snap.policy.max_rollback_stack_len as u64,
    );
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");

    w.write_indent();
    w.out.push_str("stats: (\n");
    w.indent += 1;
    write_ron_field_u64(w, "total_transactions", snap.stats.total_transactions);
    write_ron_field_u64(w, "committed_hot_swaps", snap.stats.committed_hot_swaps);
    write_ron_field_u64(w, "noop_hot_swaps", snap.stats.noop_hot_swaps);
    write_ron_field_u64(w, "rejected_hot_swaps", snap.stats.rejected_hot_swaps);
    write_ron_field_u64(w, "fault_rollbacks", snap.stats.fault_rollbacks);
    write_ron_field_u64(w, "explicit_rollbacks", snap.stats.explicit_rollbacks);
    write_ron_field_u64(w, "store_loads", snap.stats.store_loads);
    write_ron_field_u64(w, "store_recoveries", snap.stats.store_recoveries);
    write_ron_field_u64(w, "pie_sessions_entered", snap.stats.pie_sessions_entered);
    write_ron_field_u64(w, "pie_sessions_exited", snap.stats.pie_sessions_exited);
    write_ron_field_u64(w, "pie_resets", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");

    w.write_indent();
    w.out.push_str("history: [");
    if snap.history.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for entry in &snap.history {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "tx_seq", entry.tx_seq);
            write_ron_field_u64(w, "runtime_generation", entry.runtime_generation);
            write_ron_field_str(w, "kind", entry.kind.as_str());
            write_ron_field_str(w, "status", entry.status.as_str());
            write_ron_field_opt_str(w, "glossary_id", entry.glossary_id.as_deref());
            write_ron_field_opt_u64(w, "store_snapshot_seq", entry.store_snapshot_seq);
            write_ron_field_str(
                w,
                "from_manifest_digest_hex",
                &entry.from_manifest_digest_hex,
            );
            write_ron_field_str(w, "to_manifest_digest_hex", &entry.to_manifest_digest_hex);
            write_ron_field_u64(w, "active_term_count", entry.active_term_count as u64);
            write_ron_field_u64(w, "active_rule_count", entry.active_rule_count as u64);
            write_ron_field_u64(w, "diagnostic_count", entry.diagnostic_count as u64);
            write_ron_field_str(w, "tx_digest_hex", &entry.tx_digest_hex());
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    w.write_indent();
    w.out.push_str("events: [");
    if snap.events.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for event in &snap.events {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "event_seq", event.event_seq);
            write_ron_field_u64(w, "runtime_generation", event.runtime_generation);
            write_ron_field_u64(w, "tx_seq", event.tx_seq);
            write_ron_field_str(w, "kind", event.kind.as_str());
            write_ron_field_opt_str(w, "glossary_id", event.glossary_id.as_deref());
            write_ron_field_str(
                w,
                "from_manifest_digest_hex",
                &event.from_manifest_digest_hex,
            );
            write_ron_field_str(w, "to_manifest_digest_hex", &event.to_manifest_digest_hex);
            write_ron_field_str(w, "detail", &event.detail);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    w.write_indent();
    w.out.push_str("diagnostics: [");
    if snap.diagnostics.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for diag in &snap.diagnostics {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "diag_seq", diag.diag_seq);
            write_ron_field_u64(w, "runtime_generation", diag.runtime_generation);
            write_ron_field_u64(w, "tx_seq", diag.tx_seq);
            write_ron_field_str(w, "severity", diag.severity.as_str());
            write_ron_field_str(w, "code", diag.code.as_str());
            write_ron_field_opt_str(w, "subject", diag.subject.as_deref());
            write_ron_field_str(w, "detail", &diag.detail);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    write_ron_field_str(w, "state_digest_hex", &snap.state_digest_hex());
    write_ron_field_str(w, "snapshot_digest_hex", &snap.snapshot_digest_hex());

    w.indent -= 1;
    w.out.push_str(")\n");
}

fn write_ron_field_u64(w: &mut RonWriter<'_>, name: &str, value: u64) {
    w.write_indent();
    let _ = writeln!(w.out, "{name}: {value},");
}

fn write_ron_field_bool(w: &mut RonWriter<'_>, name: &str, value: bool) {
    w.write_indent();
    let _ = writeln!(w.out, "{name}: {value},");
}

fn write_ron_field_str(w: &mut RonWriter<'_>, name: &str, value: &str) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_str_lit(value);
    w.out.push_str(",\n");
}

fn write_ron_field_opt_str(w: &mut RonWriter<'_>, name: &str, value: Option<&str>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_opt_str(value);
    w.out.push_str(",\n");
}

fn write_ron_field_opt_u64(w: &mut RonWriter<'_>, name: &str, value: Option<u64>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_opt_u64(value);
    w.out.push_str(",\n");
}

fn write_ron_field_str_set(w: &mut RonWriter<'_>, name: &str, values: &BTreeSet<String>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": [");
    if values.is_empty() {
        w.out.push_str("],\n");
        return;
    }
    w.out.push('\n');
    w.indent += 1;
    for item in values {
        w.write_indent();
        w.write_str_lit(item);
        w.out.push_str(",\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("],\n");
}

fn write_ron_field_str_map(w: &mut RonWriter<'_>, name: &str, values: &BTreeMap<String, String>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": {");
    if values.is_empty() {
        w.out.push_str("},\n");
        return;
    }
    w.out.push('\n');
    w.indent += 1;
    for (k, v) in values {
        w.write_indent();
        w.write_str_lit(k);
        w.out.push_str(": ");
        w.write_str_lit(v);
        w.out.push_str(",\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("},\n");
}

fn write_ron_field_str_set_map(
    w: &mut RonWriter<'_>,
    name: &str,
    values: &BTreeMap<String, BTreeSet<String>>,
) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": {");
    if values.is_empty() {
        w.out.push_str("},\n");
        return;
    }
    w.out.push('\n');
    w.indent += 1;
    for (k, set) in values {
        w.write_indent();
        w.write_str_lit(k);
        w.out.push_str(": [");
        if set.is_empty() {
            w.out.push_str("],\n");
        } else {
            w.out.push('\n');
            w.indent += 1;
            for item in set {
                w.write_indent();
                w.write_str_lit(item);
                w.out.push_str(",\n");
            }
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("],\n");
        }
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("},\n");
}

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn write_newline_indent(&mut self) {
        if self.pretty {
            self.out.push('\n');
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn write_key(&mut self, key: &str, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        self.write_newline_indent();
        write_escaped_string(self.out, key);
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn write_str_val(&mut self, val: &str) {
        write_escaped_string(self.out, val);
    }

    fn write_opt_str_val(&mut self, val: Option<&str>) {
        match val {
            Some(v) => self.write_str_val(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_opt_u64_val(&mut self, val: Option<u64>) {
        match val {
            Some(v) => {
                let _ = write!(self.out, "{v}");
            }
            None => self.out.push_str("null"),
        }
    }

    fn finish_lf(&mut self) {
        if self.pretty && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
}

fn write_snapshot_json(w: &mut JsonWriter<'_>, snap: &I18nGlossaryTermRuntimeSnapshot) {
    w.out.push('{');
    w.indent += 1;
    let mut first = true;

    w.write_key("schema_version", &mut first);
    let _ = write!(w.out, "{}", snap.schema_version);
    w.write_key("runtime_generation", &mut first);
    let _ = write!(w.out, "{}", snap.runtime_generation);
    w.write_key("tx_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.tx_sequence);
    w.write_key("event_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.event_sequence);
    w.write_key("diagnostic_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.diagnostic_sequence);
    w.write_key("pie_session_active", &mut first);
    let _ = write!(w.out, "{}", snap.pie_session_active);
    w.write_key("active_glossary_id", &mut first);
    w.write_str_val(&snap.active_glossary_id);
    w.write_key("active_base_locale", &mut first);
    w.write_str_val(&snap.active_base_locale);
    w.write_key("active_manifest_digest_hex", &mut first);
    w.write_str_val(&snap.active_manifest_digest_hex);
    w.write_key("active_store_snapshot_seq", &mut first);
    w.write_opt_u64_val(snap.active_store_snapshot_seq);
    w.write_key("active_store_glossary_id", &mut first);
    w.write_opt_str_val(snap.active_store_glossary_id.as_deref());
    w.write_key("active_store_content_digest_hex", &mut first);
    w.write_opt_str_val(snap.active_store_content_digest_hex.as_deref());

    w.write_key("active_terms", &mut first);
    w.out.push('{');
    if !snap.active_terms.is_empty() {
        w.indent += 1;
        let mut term_first = true;
        for (term_id, summary) in &snap.active_terms {
            w.write_key(term_id, &mut term_first);
            w.out.push('{');
            w.indent += 1;
            let mut f = true;
            w.write_key("term_id", &mut f);
            w.write_str_val(&summary.term_id);
            w.write_key("source_locale", &mut f);
            w.write_str_val(&summary.source_locale);
            w.write_key("source_text", &mut f);
            w.write_str_val(&summary.source_text);
            w.write_key("lock_policy", &mut f);
            w.write_str_val(&summary.lock_policy);
            w.write_key("target_translations", &mut f);
            write_json_str_map(w, &summary.target_translations);
            w.write_key("forbidden_terms", &mut f);
            write_json_str_set_map(w, &summary.forbidden_terms);
            w.write_key("ambiguous_terms", &mut f);
            write_json_str_set(w, &summary.ambiguous_terms);
            w.write_key("domain_tags", &mut f);
            write_json_str_set(w, &summary.domain_tags);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');

    w.write_key("active_rules", &mut first);
    w.out.push('{');
    if !snap.active_rules.is_empty() {
        w.indent += 1;
        let mut rule_first = true;
        for (rule_id, summary) in &snap.active_rules {
            w.write_key(rule_id, &mut rule_first);
            w.out.push('{');
            w.indent += 1;
            let mut f = true;
            w.write_key("rule_id", &mut f);
            w.write_str_val(&summary.rule_id);
            w.write_key("kind", &mut f);
            w.write_str_val(&summary.kind);
            w.write_key("severity", &mut f);
            w.write_str_val(&summary.severity);
            w.write_key("enabled", &mut f);
            let _ = write!(w.out, "{}", summary.enabled);
            w.write_key("target_locales", &mut f);
            write_json_str_set(w, &summary.target_locales);
            w.write_key("domain_tags", &mut f);
            write_json_str_set(w, &summary.domain_tags);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');

    w.write_key("rollback_stack_depth", &mut first);
    let _ = write!(w.out, "{}", snap.rollback_stack_depth);

    w.write_key("policy", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut pf = true;
    w.write_key("allow_locked_term_mutation", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.allow_locked_term_mutation);
    w.write_key("approved_locked_term_ids", &mut pf);
    write_json_str_set(w, &snap.policy.approved_locked_term_ids);
    w.write_key("max_active_terms", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_active_terms);
    w.write_key("max_active_rules", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_active_rules);
    w.write_key("compliance_gate_policy", &mut pf);
    w.write_str_val(snap.policy.compliance_gate_policy.as_str());
    w.write_key("reject_blocking_violations", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocking_violations);
    w.write_key("reject_store_writes_during_pie", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_store_writes_during_pie);
    w.write_key("store_load_mode", &mut pf);
    w.write_str_val(snap.policy.store_load_mode.as_str());
    w.write_key("max_history_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_history_len);
    w.write_key("max_diagnostics_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_diagnostics_len);
    w.write_key("max_events_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_events_len);
    w.write_key("max_rollback_stack_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_rollback_stack_len);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');

    w.write_key("stats", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut sf = true;
    w.write_key("total_transactions", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.total_transactions);
    w.write_key("committed_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.committed_hot_swaps);
    w.write_key("noop_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.noop_hot_swaps);
    w.write_key("rejected_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.rejected_hot_swaps);
    w.write_key("fault_rollbacks", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.fault_rollbacks);
    w.write_key("explicit_rollbacks", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.explicit_rollbacks);
    w.write_key("store_loads", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_loads);
    w.write_key("store_recoveries", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_recoveries);
    w.write_key("pie_sessions_entered", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_entered);
    w.write_key("pie_sessions_exited", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_exited);
    w.write_key("pie_resets", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');

    w.write_key("history", &mut first);
    w.out.push('[');
    if !snap.history.is_empty() {
        w.indent += 1;
        for (idx, entry) in snap.history.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut hf = true;
            w.write_key("tx_seq", &mut hf);
            let _ = write!(w.out, "{}", entry.tx_seq);
            w.write_key("runtime_generation", &mut hf);
            let _ = write!(w.out, "{}", entry.runtime_generation);
            w.write_key("kind", &mut hf);
            w.write_str_val(entry.kind.as_str());
            w.write_key("status", &mut hf);
            w.write_str_val(entry.status.as_str());
            w.write_key("glossary_id", &mut hf);
            w.write_opt_str_val(entry.glossary_id.as_deref());
            w.write_key("store_snapshot_seq", &mut hf);
            w.write_opt_u64_val(entry.store_snapshot_seq);
            w.write_key("from_manifest_digest_hex", &mut hf);
            w.write_str_val(&entry.from_manifest_digest_hex);
            w.write_key("to_manifest_digest_hex", &mut hf);
            w.write_str_val(&entry.to_manifest_digest_hex);
            w.write_key("active_term_count", &mut hf);
            let _ = write!(w.out, "{}", entry.active_term_count);
            w.write_key("active_rule_count", &mut hf);
            let _ = write!(w.out, "{}", entry.active_rule_count);
            w.write_key("diagnostic_count", &mut hf);
            let _ = write!(w.out, "{}", entry.diagnostic_count);
            w.write_key("tx_digest_hex", &mut hf);
            w.write_str_val(&entry.tx_digest_hex());
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("events", &mut first);
    w.out.push('[');
    if !snap.events.is_empty() {
        w.indent += 1;
        for (idx, event) in snap.events.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut ef = true;
            w.write_key("event_seq", &mut ef);
            let _ = write!(w.out, "{}", event.event_seq);
            w.write_key("runtime_generation", &mut ef);
            let _ = write!(w.out, "{}", event.runtime_generation);
            w.write_key("tx_seq", &mut ef);
            let _ = write!(w.out, "{}", event.tx_seq);
            w.write_key("kind", &mut ef);
            w.write_str_val(event.kind.as_str());
            w.write_key("glossary_id", &mut ef);
            w.write_opt_str_val(event.glossary_id.as_deref());
            w.write_key("from_manifest_digest_hex", &mut ef);
            w.write_str_val(&event.from_manifest_digest_hex);
            w.write_key("to_manifest_digest_hex", &mut ef);
            w.write_str_val(&event.to_manifest_digest_hex);
            w.write_key("detail", &mut ef);
            w.write_str_val(&event.detail);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("diagnostics", &mut first);
    w.out.push('[');
    if !snap.diagnostics.is_empty() {
        w.indent += 1;
        for (idx, diag) in snap.diagnostics.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut df = true;
            w.write_key("diag_seq", &mut df);
            let _ = write!(w.out, "{}", diag.diag_seq);
            w.write_key("runtime_generation", &mut df);
            let _ = write!(w.out, "{}", diag.runtime_generation);
            w.write_key("tx_seq", &mut df);
            let _ = write!(w.out, "{}", diag.tx_seq);
            w.write_key("severity", &mut df);
            w.write_str_val(diag.severity.as_str());
            w.write_key("code", &mut df);
            w.write_str_val(diag.code.as_str());
            w.write_key("subject", &mut df);
            w.write_opt_str_val(diag.subject.as_deref());
            w.write_key("detail", &mut df);
            w.write_str_val(&diag.detail);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("state_digest_hex", &mut first);
    w.write_str_val(&snap.state_digest_hex());
    w.write_key("snapshot_digest_hex", &mut first);
    w.write_str_val(&snap.snapshot_digest_hex());

    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');
}

fn write_json_str_set(w: &mut JsonWriter<'_>, values: &BTreeSet<String>) {
    w.out.push('[');
    if !values.is_empty() {
        w.indent += 1;
        for (idx, item) in values.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.write_str_val(item);
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');
}

fn write_json_str_map(w: &mut JsonWriter<'_>, values: &BTreeMap<String, String>) {
    w.out.push('{');
    if !values.is_empty() {
        w.indent += 1;
        let mut first = true;
        for (k, v) in values {
            w.write_key(k, &mut first);
            w.write_str_val(v);
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');
}

fn write_json_str_set_map(w: &mut JsonWriter<'_>, values: &BTreeMap<String, BTreeSet<String>>) {
    w.out.push('{');
    if !values.is_empty() {
        w.indent += 1;
        let mut first = true;
        for (k, set) in values {
            w.write_key(k, &mut first);
            write_json_str_set(w, set);
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');
}

fn write_escaped_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    List(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct StrCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    format: &'static str,
}

impl<'a> StrCursor<'a> {
    fn new(raw: &'a str, format: &'static str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            format,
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
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nGlossaryTermRuntimeBridgeError> {
        self.skip_ws();
        match self.bump() {
            Some(ch) if ch == expected => Ok(()),
            Some(other) => Err(parse_err(
                self.format,
                format!(
                    "expected `{}` at byte {}, found `{}`",
                    expected as char, self.pos, other as char
                ),
            )),
            None => Err(parse_err(
                self.format,
                format!("unexpected EOF expecting `{}`", expected as char),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nGlossaryTermRuntimeBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| parse_err(self.format, "unterminated string escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                parse_err(self.format, format!("invalid unicode scalar 0x{code:x}"))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(parse_err(
                                self.format,
                                format!("unsupported escape `\\{}`", other as char),
                            ));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|err| parse_err(self.format, format!("invalid UTF-8: {err}")))?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| parse_err(self.format, "unexpected empty UTF-8 char"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(parse_err(self.format, "unterminated string literal"))
    }

    fn parse_hex4(&mut self) -> Result<u32, I18nGlossaryTermRuntimeBridgeError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(parse_err(self.format, "truncated \\uXXXX escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| parse_err(self.format, "non-ASCII \\uXXXX escape"))?;
        self.pos += 4;
        u32::from_str_radix(hex, 16)
            .map_err(|_| parse_err(self.format, format!("invalid hex escape `{hex}`")))
    }

    fn parse_u64(&mut self) -> Result<u64, I18nGlossaryTermRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(parse_err(self.format, "expected unsigned integer"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| parse_err(self.format, "invalid integer bytes"))?;
        raw.parse::<u64>()
            .map_err(|err| parse_err(self.format, format!("invalid u64 `{raw}`: {err}")))
    }

    fn parse_ident(&mut self) -> Result<String, I18nGlossaryTermRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(parse_err(self.format, "expected identifier"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| parse_err(self.format, "invalid identifier bytes"))
    }
}

fn parse_json_value(raw: &str) -> Result<ParsedValue, I18nGlossaryTermRuntimeBridgeError> {
    let mut cursor = StrCursor::new(raw, "JSON");
    let value = parse_json_recursive(&mut cursor, 0)?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(parse_err("JSON", "trailing characters after JSON root"));
    }
    Ok(value)
}

fn parse_json_recursive(
    c: &mut StrCursor<'_>,
    depth: usize,
) -> Result<ParsedValue, I18nGlossaryTermRuntimeBridgeError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(parse_err("JSON", "nesting depth exceeded"));
    }
    c.skip_ws();
    let ch = c
        .peek()
        .ok_or_else(|| parse_err("JSON", "unexpected EOF in JSON value"))?;
    match ch {
        b'"' => Ok(ParsedValue::Str(c.parse_string()?)),
        b'0'..=b'9' => Ok(ParsedValue::U64(c.parse_u64()?)),
        b'{' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b'}') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                let key = c.parse_string()?;
                c.expect_byte(b':')?;
                let val = parse_json_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("JSON", format!("duplicate JSON key `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b'}') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("JSON", "expected `,` or `}` in JSON object")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'[' => {
            c.bump();
            let mut items = Vec::new();
            c.skip_ws();
            if c.peek() == Some(b']') {
                c.bump();
                return Ok(ParsedValue::List(items));
            }
            loop {
                items.push(parse_json_recursive(c, depth + 1)?);
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b']') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("JSON", "expected `,` or `]` in JSON array")),
                }
            }
            Ok(ParsedValue::List(items))
        }
        _ => {
            let ident = c.parse_ident()?;
            match ident.as_str() {
                "true" => Ok(ParsedValue::Bool(true)),
                "false" => Ok(ParsedValue::Bool(false)),
                "null" => Ok(ParsedValue::Null),
                other => Err(parse_err(
                    "JSON",
                    format!("unexpected JSON token `{other}`"),
                )),
            }
        }
    }
}

fn parse_ron_value(raw: &str) -> Result<ParsedValue, I18nGlossaryTermRuntimeBridgeError> {
    let mut cursor = StrCursor::new(raw, "RON");
    let value = parse_ron_recursive(&mut cursor, 0)?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(parse_err("RON", "trailing characters after RON root"));
    }
    Ok(value)
}

fn parse_ron_recursive(
    c: &mut StrCursor<'_>,
    depth: usize,
) -> Result<ParsedValue, I18nGlossaryTermRuntimeBridgeError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(parse_err("RON", "nesting depth exceeded"));
    }
    c.skip_ws();
    let ch = c
        .peek()
        .ok_or_else(|| parse_err("RON", "unexpected EOF in RON value"))?;
    match ch {
        b'"' => Ok(ParsedValue::Str(c.parse_string()?)),
        b'0'..=b'9' => Ok(ParsedValue::U64(c.parse_u64()?)),
        b'(' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b')') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b')') {
                    c.bump();
                    break;
                }
                let key = c.parse_ident()?;
                c.expect_byte(b':')?;
                let val = parse_ron_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("RON", format!("duplicate RON field `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b')') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `)` in RON struct")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'{' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b'}') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b'}') {
                    c.bump();
                    break;
                }
                let key = c.parse_string()?;
                c.expect_byte(b':')?;
                let val = parse_ron_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("RON", format!("duplicate RON map key `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b'}') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `}` in RON map")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'[' => {
            c.bump();
            let mut items = Vec::new();
            c.skip_ws();
            if c.peek() == Some(b']') {
                c.bump();
                return Ok(ParsedValue::List(items));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b']') {
                    c.bump();
                    break;
                }
                items.push(parse_ron_recursive(c, depth + 1)?);
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b']') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `]` in RON list")),
                }
            }
            Ok(ParsedValue::List(items))
        }
        _ => {
            let ident = c.parse_ident()?;
            match ident.as_str() {
                "true" => Ok(ParsedValue::Bool(true)),
                "false" => Ok(ParsedValue::Bool(false)),
                "None" => Ok(ParsedValue::Null),
                "Some" => {
                    c.expect_byte(b'(')?;
                    let inner = parse_ron_recursive(c, depth + 1)?;
                    c.expect_byte(b')')?;
                    Ok(inner)
                }
                other => Err(parse_err("RON", format!("unexpected RON token `{other}`"))),
            }
        }
    }
}

fn as_map<'a>(
    value: &'a ParsedValue,
    format: &'static str,
    context: &str,
) -> Result<&'a BTreeMap<String, ParsedValue>, I18nGlossaryTermRuntimeBridgeError> {
    match value {
        ParsedValue::Map(m) => Ok(m),
        _ => Err(parse_err(format, format!("expected map for {context}"))),
    }
}

fn req_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<&'a ParsedValue, I18nGlossaryTermRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| parse_err(format, format!("missing required field `{key}`")))
}

fn req_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<u64, I18nGlossaryTermRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::U64(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected u64 for `{key}`"))),
    }
}

fn req_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<u64>, I18nGlossaryTermRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::U64(v) => Ok(Some(*v)),
        _ => Err(parse_err(
            format,
            format!("expected Option<u64> for `{key}`"),
        )),
    }
}

fn req_bool(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<bool, I18nGlossaryTermRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Bool(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected bool for `{key}`"))),
    }
}

fn req_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<String, I18nGlossaryTermRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Str(v) => Ok(v.clone()),
        _ => Err(parse_err(format, format!("expected string for `{key}`"))),
    }
}

fn req_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<String>, I18nGlossaryTermRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(v) => Ok(Some(v.clone())),
        _ => Err(parse_err(
            format,
            format!("expected Option<String> for `{key}`"),
        )),
    }
}

fn req_hash32(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<[u8; 32], I18nGlossaryTermRuntimeBridgeError> {
    let raw = req_str(map, key, format)?;
    hex_to_hash(&raw)
        .ok_or_else(|| parse_err(format, format!("invalid 64-char hex digest for `{key}`")))
}

fn req_str_set(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeSet<String>, I18nGlossaryTermRuntimeBridgeError> {
    let ParsedValue::List(items) = req_field(map, key, format)? else {
        return Err(parse_err(format, format!("expected list for `{key}`")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let ParsedValue::Str(s) = item else {
            return Err(parse_err(
                format,
                format!("expected string item in `{key}`"),
            ));
        };
        out.insert(s.clone());
    }
    Ok(out)
}

fn req_str_map(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeMap<String, String>, I18nGlossaryTermRuntimeBridgeError> {
    let inner = as_map(req_field(map, key, format)?, format, key)?;
    let mut out = BTreeMap::new();
    for (k, v) in inner {
        let ParsedValue::Str(s) = v else {
            return Err(parse_err(
                format,
                format!("expected string value in `{key}.{k}`"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn req_str_set_map(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeMap<String, BTreeSet<String>>, I18nGlossaryTermRuntimeBridgeError> {
    let inner = as_map(req_field(map, key, format)?, format, key)?;
    let mut out = BTreeMap::new();
    for (k, v) in inner {
        let ParsedValue::List(items) = v else {
            return Err(parse_err(
                format,
                format!("expected list value in `{key}.{k}`"),
            ));
        };
        let mut set = BTreeSet::new();
        for item in items {
            let ParsedValue::Str(s) = item else {
                return Err(parse_err(
                    format,
                    format!("expected string item in `{key}.{k}`"),
                ));
            };
            set.insert(s.clone());
        }
        out.insert(k.clone(), set);
    }
    Ok(out)
}

fn decode_snapshot_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nGlossaryTermRuntimeSnapshot, I18nGlossaryTermRuntimeBridgeError> {
    let root = as_map(value, format, "snapshot root")?;

    let schema_version = u32::try_from(req_u64(root, "schema_version", format)?)
        .map_err(|_| parse_err(format, "schema_version out of u32 range"))?;
    let runtime_generation = req_u64(root, "runtime_generation", format)?;
    let tx_sequence = req_u64(root, "tx_sequence", format)?;
    let event_sequence = req_u64(root, "event_sequence", format)?;
    let diagnostic_sequence = req_u64(root, "diagnostic_sequence", format)?;
    let pie_session_active = req_bool(root, "pie_session_active", format)?;
    let active_glossary_id = req_str(root, "active_glossary_id", format)?;
    let active_base_locale = req_str(root, "active_base_locale", format)?;
    let active_manifest_digest_hex = req_str(root, "active_manifest_digest_hex", format)?;
    let active_store_snapshot_seq = req_opt_u64(root, "active_store_snapshot_seq", format)?;
    let active_store_glossary_id = req_opt_str(root, "active_store_glossary_id", format)?;
    let active_store_content_digest_hex =
        req_opt_str(root, "active_store_content_digest_hex", format)?;

    let active_terms_raw = as_map(
        req_field(root, "active_terms", format)?,
        format,
        "active_terms",
    )?;
    let mut active_terms = BTreeMap::new();
    for (term_key, term_val) in active_terms_raw {
        let m = as_map(term_val, format, "active_terms entry")?;
        active_terms.insert(
            term_key.clone(),
            I18nGlossaryActiveTermSummary {
                term_id: req_str(m, "term_id", format)?,
                source_locale: req_str(m, "source_locale", format)?,
                source_text: req_str(m, "source_text", format)?,
                lock_policy: req_str(m, "lock_policy", format)?,
                target_translations: req_str_map(m, "target_translations", format)?,
                forbidden_terms: req_str_set_map(m, "forbidden_terms", format)?,
                ambiguous_terms: req_str_set(m, "ambiguous_terms", format)?,
                domain_tags: req_str_set(m, "domain_tags", format)?,
            },
        );
    }

    let active_rules_raw = as_map(
        req_field(root, "active_rules", format)?,
        format,
        "active_rules",
    )?;
    let mut active_rules = BTreeMap::new();
    for (rule_key, rule_val) in active_rules_raw {
        let m = as_map(rule_val, format, "active_rules entry")?;
        active_rules.insert(
            rule_key.clone(),
            I18nGlossaryActiveRuleSummary {
                rule_id: req_str(m, "rule_id", format)?,
                kind: req_str(m, "kind", format)?,
                severity: req_str(m, "severity", format)?,
                enabled: req_bool(m, "enabled", format)?,
                target_locales: req_str_set(m, "target_locales", format)?,
                domain_tags: req_str_set(m, "domain_tags", format)?,
            },
        );
    }

    let rollback_stack_depth = usize::try_from(req_u64(root, "rollback_stack_depth", format)?)
        .map_err(|_| parse_err(format, "rollback_stack_depth out of usize range"))?;

    let policy_map = as_map(req_field(root, "policy", format)?, format, "policy")?;
    let policy = I18nGlossaryTermRuntimePolicy {
        allow_locked_term_mutation: req_bool(policy_map, "allow_locked_term_mutation", format)?,
        approved_locked_term_ids: req_str_set(policy_map, "approved_locked_term_ids", format)?,
        max_active_terms: usize::try_from(req_u64(policy_map, "max_active_terms", format)?)
            .map_err(|_| parse_err(format, "max_active_terms out of usize range"))?,
        max_active_rules: usize::try_from(req_u64(policy_map, "max_active_rules", format)?)
            .map_err(|_| parse_err(format, "max_active_rules out of usize range"))?,
        compliance_gate_policy: I18nGlossaryComplianceGatePolicy::parse_str(&req_str(
            policy_map,
            "compliance_gate_policy",
            format,
        )?)?,
        reject_blocking_violations: req_bool(policy_map, "reject_blocking_violations", format)?,
        reject_store_writes_during_pie: req_bool(
            policy_map,
            "reject_store_writes_during_pie",
            format,
        )?,
        store_load_mode: I18nGlossaryStoreLoadMode::parse_str(&req_str(
            policy_map,
            "store_load_mode",
            format,
        )?)?,
        max_history_len: usize::try_from(req_u64(policy_map, "max_history_len", format)?)
            .map_err(|_| parse_err(format, "max_history_len out of usize range"))?,
        max_diagnostics_len: usize::try_from(req_u64(policy_map, "max_diagnostics_len", format)?)
            .map_err(|_| {
            parse_err(format, "max_diagnostics_len out of usize range")
        })?,
        max_events_len: usize::try_from(req_u64(policy_map, "max_events_len", format)?)
            .map_err(|_| parse_err(format, "max_events_len out of usize range"))?,
        max_rollback_stack_len: usize::try_from(req_u64(
            policy_map,
            "max_rollback_stack_len",
            format,
        )?)
        .map_err(|_| parse_err(format, "max_rollback_stack_len out of usize range"))?,
    };

    let stats_map = as_map(req_field(root, "stats", format)?, format, "stats")?;
    let stats = I18nGlossaryTermRuntimeStats {
        total_transactions: req_u64(stats_map, "total_transactions", format)?,
        committed_hot_swaps: req_u64(stats_map, "committed_hot_swaps", format)?,
        noop_hot_swaps: req_u64(stats_map, "noop_hot_swaps", format)?,
        rejected_hot_swaps: req_u64(stats_map, "rejected_hot_swaps", format)?,
        fault_rollbacks: req_u64(stats_map, "fault_rollbacks", format)?,
        explicit_rollbacks: req_u64(stats_map, "explicit_rollbacks", format)?,
        store_loads: req_u64(stats_map, "store_loads", format)?,
        store_recoveries: req_u64(stats_map, "store_recoveries", format)?,
        pie_sessions_entered: req_u64(stats_map, "pie_sessions_entered", format)?,
        pie_sessions_exited: req_u64(stats_map, "pie_sessions_exited", format)?,
        pie_resets: req_u64(stats_map, "pie_resets", format)?,
    };

    let ParsedValue::List(history_raw) = req_field(root, "history", format)? else {
        return Err(parse_err(format, "expected list for `history`"));
    };
    let mut history = Vec::with_capacity(history_raw.len());
    for item in history_raw {
        let h = as_map(item, format, "history entry")?;
        history.push(I18nGlossaryTermTxHistoryEntry {
            tx_seq: req_u64(h, "tx_seq", format)?,
            runtime_generation: req_u64(h, "runtime_generation", format)?,
            kind: I18nGlossaryTermTxKind::parse_str(&req_str(h, "kind", format)?)?,
            status: I18nGlossaryTermTxStatus::parse_str(&req_str(h, "status", format)?)?,
            glossary_id: req_opt_str(h, "glossary_id", format)?,
            store_snapshot_seq: req_opt_u64(h, "store_snapshot_seq", format)?,
            from_manifest_digest_hex: req_str(h, "from_manifest_digest_hex", format)?,
            to_manifest_digest_hex: req_str(h, "to_manifest_digest_hex", format)?,
            active_term_count: usize::try_from(req_u64(h, "active_term_count", format)?)
                .map_err(|_| parse_err(format, "active_term_count out of usize range"))?,
            active_rule_count: usize::try_from(req_u64(h, "active_rule_count", format)?)
                .map_err(|_| parse_err(format, "active_rule_count out of usize range"))?,
            diagnostic_count: usize::try_from(req_u64(h, "diagnostic_count", format)?)
                .map_err(|_| parse_err(format, "diagnostic_count out of usize range"))?,
            tx_digest_blake3: req_hash32(h, "tx_digest_hex", format)?,
        });
    }

    let ParsedValue::List(events_raw) = req_field(root, "events", format)? else {
        return Err(parse_err(format, "expected list for `events`"));
    };
    let mut events = Vec::with_capacity(events_raw.len());
    for item in events_raw {
        let e = as_map(item, format, "events entry")?;
        events.push(I18nGlossaryTermRuntimeEvent {
            event_seq: req_u64(e, "event_seq", format)?,
            runtime_generation: req_u64(e, "runtime_generation", format)?,
            tx_seq: req_u64(e, "tx_seq", format)?,
            kind: I18nGlossaryTermEventKind::parse_str(&req_str(e, "kind", format)?)?,
            glossary_id: req_opt_str(e, "glossary_id", format)?,
            from_manifest_digest_hex: req_str(e, "from_manifest_digest_hex", format)?,
            to_manifest_digest_hex: req_str(e, "to_manifest_digest_hex", format)?,
            detail: req_str(e, "detail", format)?,
        });
    }

    let ParsedValue::List(diags_raw) = req_field(root, "diagnostics", format)? else {
        return Err(parse_err(format, "expected list for `diagnostics`"));
    };
    let mut diagnostics = Vec::with_capacity(diags_raw.len());
    for item in diags_raw {
        let d = as_map(item, format, "diagnostics entry")?;
        diagnostics.push(I18nGlossaryTermRuntimeDiagnostic {
            diag_seq: req_u64(d, "diag_seq", format)?,
            runtime_generation: req_u64(d, "runtime_generation", format)?,
            tx_seq: req_u64(d, "tx_seq", format)?,
            severity: I18nGlossaryTermDiagnosticSeverity::parse_str(&req_str(
                d, "severity", format,
            )?)?,
            code: I18nGlossaryTermDiagnosticCode::parse_str(&req_str(d, "code", format)?)?,
            subject: req_opt_str(d, "subject", format)?,
            detail: req_str(d, "detail", format)?,
        });
    }

    let state_digest_blake3 = req_hash32(root, "state_digest_hex", format)?;
    let snapshot_digest_blake3 = req_hash32(root, "snapshot_digest_hex", format)?;

    Ok(I18nGlossaryTermRuntimeSnapshot {
        schema_version,
        runtime_generation,
        tx_sequence,
        event_sequence,
        diagnostic_sequence,
        pie_session_active,
        active_glossary_id,
        active_base_locale,
        active_manifest_digest_hex,
        active_store_snapshot_seq,
        active_store_glossary_id,
        active_store_content_digest_hex,
        active_terms,
        active_rules,
        rollback_stack_depth,
        policy,
        stats,
        history,
        events,
        diagnostics,
        state_digest_blake3,
        snapshot_digest_blake3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_persist::I18nGlossaryComplianceReview;

    fn make_term(
        term_id: &str,
        source_text: &str,
        zh_text: &str,
        lock_policy: GlossaryTermLockPolicy,
        forbidden_zh: &[&str],
    ) -> GlossaryTermEntry {
        let mut translations = BTreeMap::new();
        translations.insert(String::from("zh-Hans"), zh_text.to_owned());
        let mut forbidden = BTreeMap::new();
        if !forbidden_zh.is_empty() {
            forbidden.insert(
                String::from("zh-Hans"),
                forbidden_zh.iter().map(|s| (*s).to_owned()).collect(),
            );
        }
        GlossaryTermEntry::new(
            term_id,
            "en-US",
            source_text,
            translations,
            lock_policy,
            forbidden,
            BTreeSet::new(),
            [String::from("ui")].into_iter().collect(),
            "unit test term",
        )
        .expect("valid term entry")
    }

    fn make_rule(rule_id: &str) -> GlossaryConsistencyRule {
        GlossaryConsistencyRule::new(
            rule_id,
            GlossaryRuleKind::ForbidTerms,
            GlossaryRuleSeverity::Blocking,
            true,
            ["zh-Hans"],
            ["ui"],
            "forbid banned translations",
        )
        .expect("valid rule")
    }

    fn build_manifest(
        glossary_id: &str,
        terms: Vec<GlossaryTermEntry>,
        rules: Vec<GlossaryConsistencyRule>,
    ) -> GlossaryTermManifest {
        GlossaryTermManifest::builder()
            .with_glossary_id(glossary_id)
            .with_base_locale("en-US")
            .add_terms(terms)
            .add_rules(rules)
            .build()
            .expect("valid manifest")
    }

    fn build_store_snapshot(
        seq: u64,
        glossary_id: &str,
        verdict: I18nGlossaryComplianceVerdict,
        blocking_count: u32,
    ) -> I18nGlossaryTermSnapshot {
        let mut translations = BTreeMap::new();
        translations.insert(String::from("zh-Hans"), String::from("生命值"));
        let term = I18nGlossaryTermEntry::new(
            "hp_stat",
            "en-US",
            "Health Points",
            translations,
            I18nGlossaryLockPolicy::StrictLocked,
            BTreeMap::new(),
            BTreeSet::new(),
            [String::from("combat")].into_iter().collect(),
            "core stat",
        )
        .expect("valid store term");
        let rule = I18nGlossaryConsistencyRule::new(
            "forbid_slang",
            I18nGlossaryRuleKind::ForbidTerms,
            I18nGlossaryRuleSeverity::Blocking,
            true,
            [String::from("zh-Hans")].into_iter().collect(),
            [String::from("combat")].into_iter().collect(),
            "no slang",
        )
        .expect("valid store rule");
        let findings = if blocking_count > 0 {
            vec![String::from("forbidden term hit in zh-Hans")]
        } else {
            vec![]
        };
        let review = I18nGlossaryComplianceReview::new(
            "ci-reviewer",
            seq,
            verdict,
            0,
            u32::from(verdict == I18nGlossaryComplianceVerdict::CompliantWithWarnings),
            0,
            blocking_count,
            findings,
        )
        .expect("valid review");

        I18nGlossaryTermSnapshot::new(seq, glossary_id, "en-US", vec![term], vec![rule], review)
            .expect("valid store snapshot")
    }

    #[test]
    fn hot_swap_locked_term_guard_and_rollback() {
        let base = build_manifest(
            "core-glossary",
            vec![
                make_term(
                    "hp_stat",
                    "Health",
                    "生命值",
                    GlossaryTermLockPolicy::StrictLocked,
                    &["血条"],
                ),
                make_term(
                    "mana_stat",
                    "Mana",
                    "法力值",
                    GlossaryTermLockPolicy::Preferred,
                    &[],
                ),
            ],
            vec![make_rule("rule_forbid")],
        );

        let mut bridge = I18nGlossaryTermRuntimeBridge::new(
            base.clone(),
            I18nGlossaryTermRuntimePolicy::default(),
        )
        .expect("bootstrap");
        assert_eq!(bridge.runtime_generation(), 1);
        assert_eq!(
            bridge.resolve_translation("hp_stat", "zh-Hans"),
            Some("生命值")
        );
        assert!(bridge.is_term_locked("hp_stat"));
        assert!(!bridge.is_term_locked("mana_stat"));

        let locked_change = build_manifest(
            "core-glossary",
            vec![
                make_term(
                    "hp_stat",
                    "Health",
                    "体力",
                    GlossaryTermLockPolicy::StrictLocked,
                    &["血条"],
                ),
                make_term(
                    "mana_stat",
                    "Mana",
                    "法力值",
                    GlossaryTermLockPolicy::Preferred,
                    &[],
                ),
            ],
            vec![make_rule("rule_forbid")],
        );
        let err = bridge
            .apply_target_manifest(&locked_change, 1)
            .expect_err("unapproved locked term mutation must be rejected");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
                code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
                ..
            }
        ));
        assert_eq!(bridge.active_manifest(), &base);

        bridge
            .update_policy(
                I18nGlossaryTermRuntimePolicy::default().with_approved_locked_term_ids(["hp_stat"]),
            )
            .expect("approve hp_stat");
        let ok = bridge
            .apply_target_manifest(&locked_change, 2)
            .expect("approved locked term mutation succeeds");
        assert_eq!(ok.status, I18nGlossaryTermTxStatus::Committed);
        assert_eq!(
            bridge.resolve_translation("hp_stat", "zh-Hans"),
            Some("体力")
        );

        let rb = bridge.rollback_last_transaction().expect("rollback");
        assert_eq!(rb.status, I18nGlossaryTermTxStatus::Committed);
        assert_eq!(bridge.active_manifest(), &base);
        assert_eq!(bridge.rollback_stack_len(), 0);
    }

    #[test]
    fn fault_injection_rolls_back_atomically() {
        let base = build_manifest(
            "core-glossary",
            vec![make_term(
                "mana_stat",
                "Mana",
                "法力值",
                GlossaryTermLockPolicy::Preferred,
                &[],
            )],
            vec![],
        );
        let next = build_manifest(
            "core-glossary",
            vec![make_term(
                "mana_stat",
                "Mana",
                "魔力值",
                GlossaryTermLockPolicy::Preferred,
                &[],
            )],
            vec![],
        );
        let mut bridge = I18nGlossaryTermRuntimeBridge::new(
            base.clone(),
            I18nGlossaryTermRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let err = bridge
            .apply_target_manifest_with_fault(
                &next,
                1,
                I18nGlossaryTermHotSwapFault::FailBeforeCommit,
            )
            .expect_err("fault should abort commit");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::HotSwapRolledBack { .. }
        ));
        assert_eq!(bridge.active_manifest(), &base);
        assert_eq!(bridge.stats().fault_rollbacks, 1);
    }

    #[test]
    fn store_snapshot_tamper_and_compliance_gate_rejection() {
        let mut bridge = I18nGlossaryTermRuntimeBridge::empty(
            "core-glossary",
            "en-US",
            I18nGlossaryTermRuntimePolicy::default()
                .with_compliance_gate_policy(I18nGlossaryComplianceGatePolicy::StrictCompliantOnly),
        )
        .expect("empty bridge");

        let warning_snap = build_store_snapshot(
            1,
            "core-glossary",
            I18nGlossaryComplianceVerdict::CompliantWithWarnings,
            0,
        );
        let err = bridge
            .apply_store_snapshot(warning_snap, I18nGlossaryTermHotSwapFault::None)
            .expect_err("warnings blocked under StrictCompliantOnly");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::ComplianceVerdictRejected { .. }
        ));

        let blocked_snap = build_store_snapshot(
            2,
            "core-glossary",
            I18nGlossaryComplianceVerdict::Rejected,
            2,
        );
        let err = bridge
            .apply_store_snapshot(blocked_snap, I18nGlossaryTermHotSwapFault::None)
            .expect_err("rejected verdict must be blocked");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::ComplianceVerdictRejected { .. }
        ));

        let mut tampered = build_store_snapshot(
            3,
            "core-glossary",
            I18nGlossaryComplianceVerdict::Compliant,
            0,
        );
        tampered.base_locale = String::from("fr-FR");
        let err = bridge
            .apply_store_snapshot(tampered, I18nGlossaryTermHotSwapFault::None)
            .expect_err("tampered store snapshot must fail");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot { .. }
        ));
    }

    #[test]
    fn pie_session_isolates_mutations_and_restores_bit_exact_state() {
        let base = build_manifest(
            "core-glossary",
            vec![make_term(
                "mana_stat",
                "Mana",
                "法力值",
                GlossaryTermLockPolicy::Preferred,
                &[],
            )],
            vec![],
        );
        let pie_target = build_manifest(
            "core-glossary",
            vec![
                make_term(
                    "mana_stat",
                    "Mana",
                    "灵力",
                    GlossaryTermLockPolicy::Preferred,
                    &[],
                ),
                make_term(
                    "pie_only_term",
                    "Temporary",
                    "临时词条",
                    GlossaryTermLockPolicy::Preferred,
                    &[],
                ),
            ],
            vec![],
        );
        let mut bridge = I18nGlossaryTermRuntimeBridge::new(
            base.clone(),
            I18nGlossaryTermRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let pre_pie_hash = bridge.state_hash();
        let pre_pie_gen = bridge.runtime_generation();

        bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_pie_session_active());
        bridge
            .apply_target_manifest(&pie_target, 1)
            .expect("PIE hot-swap");
        assert!(bridge.is_term_active("pie_only_term"));
        assert_ne!(bridge.state_hash(), pre_pie_hash);

        bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), pre_pie_hash);
        assert_eq!(bridge.runtime_generation(), pre_pie_gen);
        assert_eq!(bridge.active_manifest(), &base);
        assert!(!bridge.is_term_active("pie_only_term"));
    }

    #[test]
    fn diagnostic_snapshot_ron_json_roundtrip_buffer_reuse_and_tamper_detection() {
        let base = build_manifest(
            "core-glossary",
            vec![make_term(
                "hp_stat",
                "Health",
                "生命值",
                GlossaryTermLockPolicy::StrictLocked,
                &["血条"],
            )],
            vec![make_rule("rule_forbid")],
        );
        let bridge =
            I18nGlossaryTermRuntimeBridge::new(base, I18nGlossaryTermRuntimePolicy::default())
                .expect("bootstrap");

        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::from("stale buffer contents");
        snap.to_canonical_ron_into(&mut ron_buf);
        assert_eq!(ron_buf, snap.to_canonical_ron());
        assert!(!ron_buf.contains('\r'));
        let parsed_ron =
            I18nGlossaryTermRuntimeSnapshot::from_ron_str(&ron_buf).expect("RON parse");
        assert_eq!(parsed_ron, snap);

        let mut json_buf = String::from("stale json contents");
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert_eq!(json_buf, snap.to_deterministic_json(true));
        let parsed_json =
            I18nGlossaryTermRuntimeSnapshot::from_json_str(&json_buf).expect("JSON parse");
        assert_eq!(parsed_json, snap);

        let tampered_json =
            json_buf.replace("\"runtime_generation\": 1", "\"runtime_generation\": 99");
        let err = I18nGlossaryTermRuntimeSnapshot::from_json_str(&tampered_json)
            .expect_err("tampered snapshot must fail digest check");
        assert!(matches!(
            err,
            I18nGlossaryTermRuntimeBridgeError::SelfDigestMismatch { .. }
        ));
    }
}
